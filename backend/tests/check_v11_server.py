"""V1.1 integration + performance + privacy check. Starts the V1.1 API locally (127.0.0.1 only), calls the endpoints with
synthetic texts, measures engine latency on the V1.1 dev texts (read-only), and inspects the exported model.
Run from backend_v1.1:  python tests/check_v11_server.py <path to dev_dataset_v1.1.csv>"""
import csv
import json
import re
import statistics
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app import engine_core as E  # noqa: E402
from app.privacy import mask_personal_data  # noqa: E402

PORT = 8765
R = {}


def post(path, body):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=10).read())


srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(PORT)], cwd=ROOT,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(60):
        try:
            h = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=1).read())
            break
        except Exception:
            time.sleep(0.5)
    R["health"] = h
    a = post("/analyze", {"message": "مطلوب موظفين عمل عن بعد، دخل يومي 700 ريال، الأماكن محدودة، تواصل تيليجرام"})
    R["analyze_keys_ok"] = {"verdict", "risk_score", "scam_type", "scam_dna", "protect_advice", "analysis_source", "kb_guidance"} <= set(a)
    R["analyze_sample"] = {k: a[k] for k in ("verdict", "risk_score", "scam_type", "analysis_source")} | {"kb_ids": [x["id"] for x in a["kb_guidance"]]}
    c = post("/analyze-conversation", {"turns": [{"role": "counterpart", "text": "مرحبا، معك فريق الدعم"},
                                                 {"role": "user", "text": "أهلا"},
                                                 {"role": "counterpart", "text": "أرسل رمز التحقق إلى هذه المحادثة وإلا سيتم إقفال حسابك"}]})
    R["conversation"] = {"verdict": c["verdict"], "turning_point": (c.get("turning_point") or {}).get("turn_index")}
    e = post("/explain", {"scam_dna": ["data_request", "urgency"]})
    R["explain_items"] = len(e["items"])
finally:
    srv.terminate()
    srv.wait(10)

rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8-sig")))
texts = [mask_personal_data(r["text"]) for r in rows]
E.analyze(texts[0])
lat = []
for t in texts:
    s = time.perf_counter()
    E.analyze(t)
    lat.append((time.perf_counter() - s) * 1000)
lat.sort()
R["latency_ms"] = dict(n=len(lat), mean=round(statistics.mean(lat), 2), p95=round(lat[int(0.95 * len(lat)) - 1], 2), max=round(lat[-1], 2))
m = E.model()
R["model"] = dict(version=m["model_version"], vocab=len(m["vocab"]),
                  vocab_with_5plus_digits=sum(1 for g in m["vocab"] if re.search(r"\d{5,}", g)),
                  vocab_with_tags_or_at=sum(1 for g in m["vocab"] if re.search(r"[<>@]", g)),
                  max_ngram_len=max(len(g) for g in m["vocab"]))
print(json.dumps(R, ensure_ascii=False, indent=1))
