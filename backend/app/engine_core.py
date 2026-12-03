"""HISANA AI engine V1.1.0 — local hybrid model: rules (+ V1.1 composite rules) + character TF-IDF logistic regression.

V1.1 changes (2026-12-03): eight composite rules V11-R01..R08 and ten knowledge entries V11-KB01..KB10 derived from the
context material of HISANA_Real_Fraud_Collection_v1.0 (data/v1.1/kb_rules_v1.1.json); text model retrained on the
V1.1 development set (338). Everything else is unchanged from 1.0.0.

Written from scratch for HISANA (2026-12). No external service, no network, deterministic.
Inputs  : text already masked by the backend (privacy.py), and the claimed entity id (entity_detector).
Outputs : risk_score 0-100 (a SUSPICION SCORE, not a calibrated probability), scam_type, scam_dna with
          verbatim evidence taken from the message itself (never generated).

Components
  1. indicators  : lexicon of the data track (kb/indicator_lexicon.json) matched on normalised text; every hit
                   is mapped back to the exact original substring -> evidence.
  2. links       : dictionary 9.3-9.5 rules on hosts (official / impersonation_suspect / unknown), knowledge from
                   db/hisana.db (read-only). Used for evidence and for images; for text the backend adds the link
                   boost itself, so links are NOT part of the text score (no double counting).
  3. text model  : character n-grams (2-5, sklearn 'char_wb' compatible) + logistic regression, parameters in
                   engine_model.json (trained on the development set only by src/ai_train.py).
  4. hybrid      : mean of the percentile of the rules score and of the text-model score against out-of-fold
                   reference distributions -> piecewise mapping to 0-100 with thresholds from the dev set.
"""
import bisect
import json
import math
import re
import sqlite3
from collections import Counter
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "db" / "hisana.db"
LEXICON_PATH = ROOT / "kb" / "indicator_lexicon.json"
KB_PATH = ROOT / "kb" / "kb_v1.1.json"
MODEL_PATH = Path(__file__).resolve().parent / "engine_model.json"

RISK_CATS = ["urgency", "threat", "reward", "credential_request", "payment_request", "secrecy",
             "link_call_to_action", "contact_redirect"]
CAT_TO_DNA = {"urgency": "urgency", "threat": "fear", "reward": "reward", "credential_request": "data_request",
              "payment_request": "payment_request", "secrecy": "secrecy", "link_call_to_action": "lure_link"}
STRONG_DNA = {"data_request", "payment_request", "fear", "lure_link"}

# ------------------------------------------------------------------ normalisation (with index map)
_DROP = set("ًٌٍَُِّْٰـ") | {chr(c) for c in range(0x0610, 0x061B)} | {chr(c) for c in range(0x06D6, 0x06EE)}
_MAP = {"أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ى": "ي", "ئ": "ي", "ؤ": "و", "ة": "ه"}


def norm_map(text: str):
    """Normalised lower-case text + list mapping each normalised char to its original index."""
    out, idx = [], []
    for i, ch in enumerate(text or ""):
        if ch in _DROP:
            continue
        if ch.isspace():                      # V1.1: any whitespace run (incl. OCR line breaks) -> one space
            if out and out[-1] == " ":
                continue
            ch = " "
        out.append(_MAP.get(ch, ch).lower())
        idx.append(i)
    return "".join(out), idx


def norm(text: str) -> str:
    return norm_map(text)[0]


# ------------------------------------------------------------------ links (dictionary 9.3-9.5)
URL_RE = re.compile(
    r"(?:(?:https?|hxxps?)://|www\.)[^\s<>\"'،]+"
    r"|(?<![\w@.-])[a-z0-9][a-z0-9-]*(?:(?:\.|\[\.\])[a-z0-9-]+)*(?:\.|\[\.\])"
    r"(?:com|net|org|sa|info|top|xyz|live|online|site|shop|link|click|co|me|io|ly|at|do|be|ai|im|gov|app|stc|cyou|"
    r"example|test|invalid)\b(?:/[^\s<>\"'،]*)?",
    re.IGNORECASE)


def _refang(s: str) -> str:
    return re.sub(r"^hxxp", "http", s, flags=re.I).replace("[.]", ".")


def extract_hosts(text: str):
    hosts = []
    for m in URL_RE.finditer(text or ""):
        raw = m.group(0).rstrip(".,;:!?)]}")
        u = _refang(raw)
        u = re.sub(r"^[a-z]+://", "", u, flags=re.I)
        host = re.split(r"[/?#:]", u)[0].lower().rstrip(".")
        if host.startswith("www."):
            host = host[4:]
        if "." in host and host not in [h for _, h in hosts]:
            hosts.append((raw, host))
    return hosts


def defang_host(host: str) -> str:
    return host.replace(".", "[.]")


# ------------------------------------------------------------------ resources (read-only)
@lru_cache(maxsize=1)
def resources() -> dict:
    con = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    r = dict(official={}, brand={}, third=set(), imp={}, verified=set(), aliases={})
    for d, e, sub in con.execute("SELECT official_domain, entity_id, allow_subdomains FROM official_domains"):
        r["official"][d] = (e, sub == "yes")
    r["brand"] = dict(con.execute("SELECT token, entity_id FROM brand_tokens").fetchall())
    r["third"] = {h for (h,) in con.execute("SELECT host FROM third_party_hosts")}
    r["imp"] = {d.replace("[.]", "."): e for d, e in con.execute("SELECT domain_defanged, impersonated_entity_id FROM impersonation_domains")}
    for eid, ar, en, toks, has in con.execute("SELECT entity_id, entity_name_ar, entity_name_en, brand_tokens, has_verified_domain FROM entities"):
        if has:
            r["verified"].add(eid)
        names = {ar, en.split("(")[0].strip()} | {p.strip() for p in ar.split(" - ")} | {t for t in (toks or "").split("|") if t}
        names |= {ar[len(p):] for p in ("منصة ", "بوابة ", "مصرف ") if ar.startswith(p)}
        r["aliases"][eid] = sorted({norm(n) for n in names if n and len(n) >= 2}, key=len, reverse=True)
    con.close()
    lex = json.loads(LEXICON_PATH.read_text(encoding="utf-8-sig"))["indicators"]
    r["lexicon"] = {cat: [_word_rx(norm(w)) for w in sorted(set(words), key=len, reverse=True)] for cat, words in lex.items()}
    return r


def _word_rx(w: str):
    # left boundary, allowing Arabic proclitics (و ف ب ل ك) and the article; the right side is open (suffixes)
    return re.compile(rf"(?<!\w)(?:[وفبلك])?(?:ال)?({re.escape(w)})")


def classify_host(host: str, entity_id) -> str:
    r = resources()
    for d, (e, sub) in r["official"].items():
        if host == d or (sub and host.endswith("." + d)):
            return "official"
    if host in r["imp"]:
        return "impersonation_suspect"
    if any(tok in host for tok in r["brand"]):
        return "impersonation_suspect"
    if entity_id and entity_id in r["verified"] and host not in r["third"]:
        return "impersonation_suspect"
    return "unknown"


def link_status(text: str, entity_id):
    links = [(raw, h, classify_host(h, entity_id)) for raw, h in extract_hosts(text)]
    if not links:
        return "no_url", []
    rank = {"impersonation_suspect": 0, "unknown": 1, "official": 2}
    return min((c for _, _, c in links), key=rank.get), links


# ------------------------------------------------------------------ indicators with verbatim evidence
def find_indicators(text: str) -> dict:
    """category -> verbatim evidence (first match in the ORIGINAL text)."""
    n, idx = norm_map(text)
    found = {}
    for cat, rxs in resources()["lexicon"].items():
        for rx in rxs:
            m = rx.search(n)
            if m:
                a, b = m.start(1), m.end(1)
                found[cat] = text[idx[a]: idx[b - 1] + 1]
                break
    return found


def entity_evidence(text: str, entity_id):
    if not entity_id:
        return None
    n, idx = norm_map(text)
    for alias in resources()["aliases"].get(entity_id, []):
        m = re.search(rf"(?<!\w){re.escape(alias)}", n)
        if m:
            return text[idx[m.start()]: idx[m.end() - 1] + 1]
    return None


def rules_score(ind: dict, comp: dict | None = None) -> int:
    """V1.0 indicator count; V1.1 adds the weights of the composite rules that fired (comp)."""
    base = sum(1 for c in RISK_CATS if c in ind)
    if "protective_phrase" in ind and not (comp and "V11-R01" in comp):   # R02: protective notice lowers risk
        base -= 1
    return base + sum(w for w, _ in (comp or {}).values())


# ------------------------------------------------------------------ V1.1 composite rules (normalised text)
_CODE = r"(?:الرمز|رمز|الكود|كود|code|otp)"
_SEND = r"(?:ارسال|ارسل|ارسلي|ارسله|شارك|شاركنا|زودنا|زودني|اعطني|ابعث|send|share)"
_SUPPORT_OR_THREAT = r"(?:دعم|الدعم|support|فريق|بنك|البنك|حسابك|اقفال|ايقاف|حظر|اغلاق|سيتم)"
_DELIV = r"(?:شحنه|شحنتك|الشحن|طرد|الطرد|البريد|سبل|spl|parcel|package|shipment|التوصيل|التسليم)"
_FEE_ADDR = r"(?:رسوم|تكلفه|تكاليف|دفع|سداد|الدفعه|العنوان|عنوان|address|fee)"
_REPLY_ACT = r"(?:الرد ب|رد ب|الرد \d|reply)"
_OFFICIAL_CLAIM = r"(?:official website|official site|الموقع الرسمي|موقعنا الرسمي)"
_RECOVER = r"(?:استرجاع|استرداد|استعاده|ارجاع)"
_MONEY_OBJ = r"(?:اموال|امواله|اموالك|فلوس|مبالغ|حقوق|حقك)"
_VICTIM = r"(?:ضحيه|ضحايا|نصاب|نصابين|النصابين|نصب|احتيال|انسرق|سرق)"
_JOB = r"(?:عمل|وظيف|توظيف|دوام|مهام|job|work|hiring|part.time)"
_DAILY = r"(?:يومي|يوميا|كل يوم|اليوم الواحد|في اليوم|daily|per day|a day)"
_CHAN_SCARCE = r"(?:تيليجرام|تليجرام|تلغرام|telegram|واتساب|whatsapp|محدود|محدوده|فقط|فتحات|مقاعد|slots|limited)"
_WARN = r"(?:انتبهوا|انتبه من|احذروا|احذر من|تحذير|كلها نصب|توعيه|حملات توعويه)"
_CAP_TOPIC = r"(?:تبرع|صدقه|ساهم|كفاله|سقيا|وقف|بحوث|البحوث|واجبات|الواجبات|رسائل الماجستير|رسائل ماستر|مشاريع التخرج|اعذار|الاعذار|سكليف|سكاليف|اجازه مرضيه|اجازتك المرضيه)"


def _ev(text, idx, m):
    a, b = m.start(), m.end()
    return text[idx[a]: idx[b - 1] + 1] if b > a else ""


def composite_rules(text: str, ind: dict | None = None) -> dict:
    """V11-R01..R07 -> {rule_id: (weight, verbatim evidence)}. R08 is a cap applied in analyze()."""
    ind = find_indicators(text) if ind is None else ind
    n, idx = norm_map(text)
    has_link = bool(URL_RE.search(text or ""))
    out = {}
    # R01 request to SEND/SHARE a code (not «لا تشارك») + support/bank impersonation or lock threat
    for m in re.finditer(rf"{_SEND}[^.\n]{{0,40}}{_CODE}|{_CODE}[^.\n]{{0,25}}(?:الي|الى) (?:هذه المحادثه|المحادثه|هنا|الرقم)", n):
        if not re.search(r"(?:لا|عدم|ابدا|never|do not|don't)\s*$", n[max(0, m.start() - 8):m.start()]) and re.search(_SUPPORT_OR_THREAT, n):
            out["V11-R01"] = (2, _ev(text, idx, m))
            break
    # R03 delivery + fee/address + (link or 'reply X to activate')
    d, f = re.search(_DELIV, n), re.search(_FEE_ADDR, n)
    if d and f and (has_link or re.search(_REPLY_ACT, n) or "link_call_to_action" in ind):
        out["V11-R03"] = (2, _ev(text, idx, d))
    # R04 claims an official site while the link host is not an official domain
    oc = re.search(_OFFICIAL_CLAIM, n)
    if oc and any(classify_host(h, None) != "official" for _, h in extract_hosts(text)):
        out["V11-R04"] = (1, _ev(text, idx, oc))
    # R05 fund-recovery offer to victims
    rm = re.search(rf"{_RECOVER}[^.\n]{{0,30}}{_MONEY_OBJ}", n)
    if rm and re.search(_VICTIM, n):
        out["V11-R05"] = (2, _ev(text, idx, rm))
    # R06 task job: job + daily pay with a figure + private channel or scarcity
    dm = re.search(_DAILY, n)
    if re.search(_JOB, n) and dm and re.search(r"\d", n) and re.search(_CHAN_SCARCE, n):
        out["V11-R06"] = (2, _ev(text, idx, dm))
    # R07 awareness/warning wording without any request, link or contact -> not an incoming scam
    wm = re.search(_WARN, n)
    if wm and not out and not has_link and not ({"credential_request", "payment_request", "link_call_to_action", "contact_redirect"} & set(ind)):
        out["V11-R07"] = (-2, _ev(text, idx, wm))
    return out


def cap_applies(text: str, comp: dict, dna_keys: set) -> bool:
    """V11-R08: donation / academic / medical-excuse offers stay 'suspicious' at most without a strong indicator."""
    strong = {k for k, (w, _) in comp.items() if w >= 2} or (dna_keys & {"data_request", "fear"})
    return bool(re.search(_CAP_TOPIC, norm(text))) and not strong


def rules_total(text: str) -> int:
    ind = find_indicators(text)
    return rules_score(ind, composite_rules(text, ind))


@lru_cache(maxsize=1)
def kb() -> dict:
    return json.loads(KB_PATH.read_text(encoding="utf-8"))


def kb_guidance(text: str, scam_type, verdict_positive: bool) -> list:
    """V11-KB01..KB10 tips selected by the composite rules that fired and by the scam type (additive field)."""
    if not verdict_positive:
        return []
    k = kb()
    ids = []
    for rid in composite_rules(text):
        ids += k["rule_to_kb"].get(rid, [])
    ids += k["type_to_kb"].get(scam_type or "", [])
    ids += [i for i, rx in k["topic_rx"].items() if re.search(rx, norm(text))]
    ids.append("V11-KB09")
    seen = list(dict.fromkeys(ids))
    by = {e["id"]: e for e in k["entries"]}
    return [{"id": i, "topic": by[i]["topic"], "guidance_ar": by[i]["guidance"]} for i in seen if i in by][:4]


# ------------------------------------------------------------------ text model (sklearn char_wb compatible)
_WS = re.compile(r"\s\s+")


def neutralize(text: str) -> str:
    """Links (incl. defanged / reserved test domains) and PII tags are removed so the model cannot learn them."""
    t = URL_RE.sub(" رابط ", text or "")
    return re.sub(r"<[A-Z]+>", " ", t)


def char_wb_ngrams(text: str, lo: int = 2, hi: int = 5):
    text = _WS.sub(" ", text.lower())
    grams = []
    for w in text.split():
        w = f" {w} "
        wl = len(w)
        for n in range(lo, hi + 1):
            off = 0
            grams.append(w[off:off + n])
            while off + n < wl:
                off += 1
                grams.append(w[off:off + n])
            if off == 0:
                break
    return grams


@lru_cache(maxsize=1)
def model() -> dict:
    m = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
    m["_vocab"] = {g: i for i, g in enumerate(m["vocab"])}
    return m


def text_prob(text: str) -> float:
    m = model()
    voc, idf, coef = m["_vocab"], m["idf"], m["coef"]
    counts = Counter(g for g in char_wb_ngrams(neutralize(text), *m["ngram_range"]) if g in voc)
    w = {voc[g]: (1.0 + math.log(c)) * idf[voc[g]] for g, c in counts.items()}
    nrm = math.sqrt(sum(v * v for v in w.values())) or 1.0
    z = m["intercept"] + sum(coef[i] * v / nrm for i, v in w.items())
    return 1.0 / (1.0 + math.exp(-z))


# ------------------------------------------------------------------ hybrid score
def _pct(ref, x) -> float:
    lo, hi = bisect.bisect_left(ref, x), bisect.bisect_right(ref, x)
    return (lo + 0.5 * (hi - lo)) / len(ref)


def hybrid(rules: int, prob: float) -> float:
    m = model()
    a, b = _pct(m["ref_rules"], rules), _pct(m["ref_text"], prob)
    return max(a, b) if m.get("fusion") == "max" else (a + b) / 2


def to_risk(h: float, a30: float, a60: float) -> int:
    if h < a30:
        s = 30 * h / a30
    elif h < a60:
        s = 30 + 30 * (h - a30) / (a60 - a30)
    else:
        s = 60 + 40 * (h - a60) / max(1 - a60, 1e-9)
    return int(max(0, min(100, math.floor(s))))


# ------------------------------------------------------------------ scam type (dictionary 4.4), keyword evidence
TYPE_WORDS = {  # dictionary 4.4 scenarios -> normalised keywords (whole words; type choice only, not new indicators)
    "account_suspension": ["ايقاف", "تعليق", "حظر", "محظوره", "تجميد", "تعطيل", "تحديث بيانات", "حدث بيانات", "توثيق",
                           "انتهت صلاحيه", "suspended", "closure"],
    "otp_theft": ["رمز التحقق", "رمز تحقق", "رمز التاكيد", "رمز التفعيل", "الرمز", "كود", "otp"],
    "fake_fee_payment": ["رسوم التوصيل", "رسوم الشحن", "رسوم الجمارك", "رسوم", "شحنتك", "شحنه", "طردك", "الجمارك", "اعاده الجدوله"],
    "fake_refund": ["استرداد", "مسترد", "مبلغ زايد", "تعويض", "تعويضات"],
    "fine_violation": ["مخالفه مروريه", "مخالفه", "غرامه", "ساهر", "المرور", "رصد الي", "حجز المركبه"],
    "prize_lottery": ["مبروك", "ربحت", "فزت", "فاز", "جايزه", "جايزتك", "الفايزين", "سحب", "قسيمه", "هديه"],
    "job_offer": ["وظيفه", "وظايف", "توظيف", "راتب", "دخل", "فرصه عمل", "عمل", "فريق", "مطلوب", "دوام"],
    "investment": ["استثمار", "ارباح", "ربح", "تداول", "محفظه", "عملات", "فوركس", "عايد"],
    "donation": ["تبرع", "ساهم", "حاله انسانيه", "المعسرين", "كسوه"],
    "family_emergency": ["يمه", "يبه", "خوي", "اختي", "اخوي", "عمي", "حادث", "بالمستشفي", "رقمي الجديد", "جوالي خرب"],
}
TYPE_PRIORITY = ["otp_theft", "fake_fee_payment", "fine_violation", "fake_refund", "prize_lottery", "account_suspension",
                 "family_emergency", "donation", "investment", "job_offer"]   # tie-break only


def guess_type(text: str, dna: set):
    """Scenario with the most distinct keyword hits (whole words); priority breaks ties; otp_theft needs a
    data_request reason. 'other' when nothing matches."""
    n = norm(text)
    hits = {}
    for st, words in TYPE_WORDS.items():
        k = sum(1 for w in words if re.search(rf"(?<!\w)(?:[وفبلك])?(?:ال)?{re.escape(w)}(?:ك|ه|ها|كم|كي|نا|ي)?(?!\w)", n))
        if k and not (st == "otp_theft" and "data_request" not in dna):
            hits[st] = k
    if not hits:
        return "other"
    best = max(hits.values())
    return next(st for st in TYPE_PRIORITY if hits.get(st) == best)


# ------------------------------------------------------------------ analysis
def _dna(ind: dict, ent_ev):
    out = [{"dna": CAT_TO_DNA[c], "evidence": ind[c]} for c in CAT_TO_DNA if c in ind]
    if "protective_phrase" in ind:           # «لا تشارك الرمز» is a protective notice, not a request
        out = [d for d in out if d["dna"] != "data_request"]
    if ent_ev and any(d["dna"] in STRONG_DNA for d in out):
        out.insert(0, {"dna": "impersonation", "evidence": ent_ev})
    return out


def analyze(text: str, entity_id=None, with_links: bool = False) -> dict:
    m = model()
    ind = find_indicators(text)
    comp = composite_rules(text, ind)
    rs = rules_score(ind, comp)
    p = text_prob(text)
    h = hybrid(rs, p)
    score = to_risk(h, m["anchors"]["s30"], m["anchors"]["s60"])
    dna = _dna(ind, entity_evidence(text, entity_id))
    if cap_applies(text, comp, {d["dna"] for d in dna}):
        score = min(score, 59)                # V11-R08
    status, links = "no_url", []
    if with_links:                            # images only: the backend does not analyse links for images
        status, links = link_status(text, entity_id)
        if status == "impersonation_suspect":
            bad = next(h_ for _, h_, c in links if c == "impersonation_suspect")
            score = min(100, score + 35)       # same rule as the backend for text (dictionary 9.4: strong indicator)
            keys = {d["dna"] for d in dna}
            if "impersonation" not in keys:
                dna.insert(0, {"dna": "impersonation", "evidence": defang_host(bad)})
            if "lure_link" not in keys:
                dna.append({"dna": "lure_link", "evidence": defang_host(bad)})
        elif status == "unknown" and dna:
            score = min(100, score + 5)
    if score < 30:                            # no clear signs: indicators are not shown as reasons
        dna = []
    keys = {d["dna"] for d in dna}
    return {"risk_score": score, "scam_type": guess_type(text, keys) if score >= 30 else None, "scam_dna": dna,
            "_debug": {"rules_score": rs, "text_prob": round(p, 4), "hybrid": round(h, 4), "indicators": sorted(ind),
                       "composite_rules": sorted(comp), "link_status": status}}


def rules_only(text: str, entity_id=None) -> dict:
    """Fallback (text model unavailable) and per-turn scan for the conversation radar: indicators always returned."""
    ind = find_indicators(text)
    comp = composite_rules(text, ind)
    rs = rules_score(ind, comp)
    try:
        a = model()["anchors"]
        r30, r60 = a["rules_r30"], a["rules_r60"]          # integer thresholds (dev-calibrated, r60 > r30)
    except Exception:
        r30, r60 = 2, 4
    if rs < r30:
        score = int(29 * max(rs, 0) / r30)
    elif rs < r60:
        score = 30 + int(29 * (rs - r30) / (r60 - r30))
    else:
        score = min(100, 60 + 10 * (rs - r60))
    dna = _dna(ind, entity_evidence(text, entity_id))
    keys = {d["dna"] for d in dna}
    if cap_applies(text, comp, keys):
        score = min(score, 59)                # V11-R08
    return {"risk_score": score, "scam_type": guess_type(text, keys) if score >= 30 else None, "scam_dna": dna}
