"""خادم حصانة AI — نقطة الدخول.

التشغيل:  .venv\\Scripts\\python -m uvicorn app.main:app --reload --reload-dir app
التجربة:  http://127.0.0.1:8000/docs
"""


from dotenv import load_dotenv

load_dotenv()  # قبل استيراد ai_engine حتى يقرأ AI_MODE

from fastapi import FastAPI, File, HTTPException, UploadFile  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import RedirectResponse  # noqa: E402

from . import ai_engine, analyzer, knowledge, stats_store  # noqa: E402
from .schemas import AnalyzeRequest, ConversationRequest, ExplainRequest, RescueRequest  # noqa: E402

app = FastAPI(title="HISANA AI API", version="0.2.0",
              description="واجهة برمجية لحصانة AI — مبنية على قاعدة المعرفة hisana.db (القاموس v0.2.5)")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

MAX_IMAGE_BYTES = 5 * 1024 * 1024
ALLOWED_IMAGES = {"image/png", "image/jpeg", "image/webp"}


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/docs")


@app.get("/health")
def health() -> dict:
    k = knowledge.load()
    return {"status": "ok", "ai_mode": ai_engine.AI_MODE, "dictionary_version": k.version,
            "official_domains": len(k.official_domains), "entities": len(k.entities)}


@app.get("/meta")
def meta() -> dict:
    """القوائم المنسدلة للواجهة: حالات المستخدم، وأنواع الاحتيال، والجهات، وأساليب بصمة الخداع."""
    k = knowledge.load()
    return {
        "user_states": k.vocab.get("user_state", {}),
        "scam_types": k.scam_types,
        "scam_dna": {key: {"name_ar": v["name_ar"], "simple_name_ar": v["simple_name_ar"]} for key, v in k.scam_dna.items()},
        "entities": [{"entity_id": e["entity_id"], "name_ar": e["entity_name_ar"], "sector": e["entity_sector"]}
                     for e in k.entities.values()],
        "disclaimer": knowledge.DISCLAIMER_AR,
    }


@app.post("/analyze")
def analyze(req: AnalyzeRequest) -> dict:
    return analyzer.analyze_text(req.message)


@app.post("/analyze-conversation")
def analyze_conversation(req: ConversationRequest) -> dict:
    return analyzer.analyze_conversation([t.model_dump() for t in req.turns])


@app.post("/analyze-image")
async def analyze_image(file: UploadFile = File(...)) -> dict:
    if file.content_type not in ALLOWED_IMAGES:
        raise HTTPException(400, "الملف لازم يكون صورة PNG أو JPG أو WEBP")
    data = await file.read()
    if len(data) > MAX_IMAGE_BYTES:
        raise HTTPException(413, "حجم الصورة أكبر من 5 ميجا")
    try:
        return analyzer.analyze_image(data, file.content_type)
    except Exception:
        raise HTTPException(503, "تعذر تحليل الصورة الآن. الصق نص الرسالة بدلًا منها")


@app.post("/explain")
def explain(req: ExplainRequest) -> dict:
    return analyzer.explain_simply(req.scam_dna)


@app.post("/rescue")
def rescue(req: RescueRequest) -> dict:
    result = analyzer.rescue(req.scam_type, req.user_states)
    result["steps"] = knowledge.filter_entity_specific(result["steps"], req.claimed_entity)
    return result


@app.get("/stats")
def stats() -> dict:
    return stats_store.summary()
