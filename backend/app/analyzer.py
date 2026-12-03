"""منطق التحليل الكامل (بدون FastAPI حتى يمكن اختباره مباشرة).

الترتيب: إخفاء البيانات ← الجهة المدّعاة ← الروابط (قواعد) ← الذكاء الاصطناعي ← الدمج ← الإرشادات ← إحصائية مجهولة.
"""

from . import ai_engine, knowledge, stats_store
from .entity_detector import detect_claimed_entity
from .link_analyzer import analyze_links
from .privacy import mask_personal_data
from .text_utils import defang_text, normalize_ar

VERDICTS = {"scam": "احتيال مرجّح", "suspicious": "مشبوهة", "no_clear_signs": "لا توجد مؤشرات واضحة"}
LEVELS = {"high": "مرتفع", "medium": "متوسط", "low": "منخفض"}
DOMAIN_NOTES = {  # القاموس 9.6
    "official": "الرابط من نطاق رسمي موثق، لكن هذا وحده لا يعني أن الرسالة سليمة.",
    "unknown": "الرابط غير مسجل في قاعدتنا. هذا ليس حكمًا بالاحتيال ولا بالسلامة.",
    "impersonation_suspect": "الرابط يُشتبه بانتحاله جهة موثوقة. لا تفتحه.",
    "no_url": None,
}
TURNING_POINT_DNA = {"data_request", "payment_request", "lure_link"}  # القاموس 11.3


def _run_ai(masked: str, entity_id: str | None) -> tuple[dict, bool]:
    try:
        return ai_engine.analyze_with_ai(masked, entity_id), True
    except Exception:
        return ai_engine.safe_fallback(masked, entity_id), False


def _combine(ai: dict, links: list[dict], status: str, entity_id: str | None, ai_ok: bool) -> dict:
    k = knowledge.load()
    score, dna = ai["risk_score"], list(ai["scam_dna"])
    claimed = knowledge.entity_name(entity_id)

    if status == "impersonation_suspect":
        bad = next(l for l in links if l["domain_class"] == "impersonation_suspect")
        score += 35  # مؤشر قوي لا حكم نهائي (القاموس 9.4)
        claimed = claimed or bad["matched_entity"]
        if not any(d["dna"] == "impersonation" for d in dna):
            dna.insert(0, {"dna": "impersonation", "evidence": f"الرابط {bad['host_display']}"})
        if not any(d["dna"] == "lure_link" for d in dna):
            dna.append({"dna": "lure_link", "evidence": bad["host_display"]})
    elif status == "unknown" and dna:
        score += 5
    score = max(0, min(100, score))

    verdict = "scam" if score >= 60 else "suspicious" if score >= 30 else "no_clear_signs"
    level = {"scam": "high", "suspicious": "medium", "no_clear_signs": "low"}[verdict]  # aligned with the verdict (AI-3)
    scam_type = ai["scam_type"] if verdict != "no_clear_signs" else None
    if verdict != "no_clear_signs" and not scam_type:
        scam_type = "other"

    dna_out = []
    for d in sorted(dna, key=lambda x: k.scam_dna[x["dna"]]["display_order"]):
        row = k.scam_dna[d["dna"]]
        dna_out.append({"dna": d["dna"], "name_ar": row["name_ar"], "evidence": defang_text(d["evidence"]),
                        "simple_name_ar": row["simple_name_ar"], "you_do_ar": row["you_do_ar"]})

    notes = [n for n in [DOMAIN_NOTES[status]] if n]
    if not ai_ok:
        notes.append("التحليل الذكي غير متاح الآن، وهذه نتيجة مبدئية بالقواعد.")

    result = {
        "verdict": verdict, "verdict_ar": VERDICTS[verdict],
        "analysis_source": "local_hybrid" if ai_ok else "rules_fallback",  # additive field (AI-3)
        "risk_score": score, "risk_level": level, "risk_level_ar": LEVELS[level],
        "scam_type": scam_type, "scam_type_ar": k.scam_types.get(scam_type) if scam_type else None,
        "claimed_entity": claimed,
        "scam_dna": dna_out,
        "domain_status": status,
        "links": links,
        "protect_advice": knowledge.protect_advice(scam_type),
        "notes": notes,
        "disclaimer": knowledge.DISCLAIMER_AR,
    }
    stats_store.save(verdict, score, scam_type, claimed, [d["dna"] for d in dna_out], status)
    return result


def analyze_text(text: str) -> dict:
    masked = mask_personal_data(text)
    entity_id = detect_claimed_entity(masked)
    links, status = analyze_links(masked, entity_id)
    ai, ok = _run_ai(masked, entity_id)
    result = _combine(ai, links, status, entity_id, ok)
    result["kb_guidance"] = ai_engine.kb_guidance(masked, result["scam_type"], result["verdict"] != "no_clear_signs")  # V1.1 additive
    return result


def analyze_image(data: bytes, mime: str) -> dict:
    """Screenshot: local OCR, then the same text pipeline (masking, claimed entity, links, engine). Unreadable -> raises."""
    from .ocr import image_to_text
    result = analyze_text(image_to_text(data))
    result["input_type"] = "image_ocr"  # additive field
    return result


def analyze_conversation(turns: list[dict]) -> dict:
    """رادار المحادثات: تحليل المحادثة كاملة + نقطة التحول (أول دور للطرف الآخر فيه طلب بيانات أو دفع أو رابط)."""
    joined = "\n".join(f"[{t['role']}] {t['text']}" for t in turns)
    result = analyze_text(joined)
    turning = None
    for i, t in enumerate(turns):
        if t["role"] != "counterpart":
            continue
        found = ai_engine._mock_analyze(mask_personal_data(t["text"]), None)["scam_dna"]
        hit = next((d for d in found if d["dna"] in TURNING_POINT_DNA), None)
        if hit:
            turning = {"turn_index": i, "dna": hit["dna"], "name_ar": knowledge.load().scam_dna[hit["dna"]]["name_ar"],
                       "evidence": hit["evidence"]}
            break
    result["turning_point"] = turning if result["verdict"] != "no_clear_signs" else None
    return result


def explain_simply(dna_keys: list[str]) -> dict:
    """اشرح لأهلي: نصوص معتمدة من القاموس (القسم 12)، بدون ذكاء اصطناعي."""
    k = knowledge.load()
    items = [{"dna": key, "simple_name_ar": k.scam_dna[key]["simple_name_ar"],
              "scammer_does_ar": k.scam_dna[key]["scammer_does_ar"], "you_do_ar": k.scam_dna[key]["you_do_ar"]}
             for key in dict.fromkeys(dna_keys) if key in k.scam_dna]
    return {"items": items, "disclaimer": knowledge.DISCLAIMER_AR}


def rescue(scam_type: str | None, states: list[str]) -> dict:
    k = knowledge.load()
    valid_states = [s for s in states if s in k.vocab.get("user_state", {})]
    st = scam_type if scam_type in k.scam_types else None
    rescue_states = [s for s in valid_states if s in knowledge.RESCUE_STATES]
    notes = []
    if rescue_states:
        steps, pillar = knowledge.rescue_plan(st, rescue_states), "rescue"
        if "installed_app" in rescue_states:
            notes.append("لا يوجد إرشاد رسمي معتمد بعد لحالة تثبيت تطبيق أو ملف. تواصل مع الجهة المعنية من قنواتها الرسمية.")
    else:
        steps, pillar = knowledge.protect_advice(st, limit=20), "protect"
    return {"pillar": pillar, "scam_type": st, "user_states": valid_states, "steps": steps,
            "notes": notes, "disclaimer": knowledge.DISCLAIMER_AR}
