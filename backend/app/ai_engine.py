"""HISANA AI engine interface — the module the Backend V2 analyzer calls (contract unchanged).

New engine (AI track, 2026-12): local hybrid model in engine_core.py + engine_model.json, local OCR in ocr.py.
No external API, no key, no network. The previous engine is archived outside the project and not used.

Contract kept for Backend V2:
  analyze_with_ai(masked_text, entity_id)  -> {"risk_score", "scam_type", "scam_dna": [{"dna", "evidence"}]}
  safe_fallback(masked_text, entity_id)    -> same shape, rules only (used if the text model fails)
  analyze_image_with_ai(bytes, mime)       -> same shape; raises if the screenshot cannot be read reliably
  _mock_analyze(text, entity_id)           -> rules-only scan, used per turn by the conversation radar
  validate_ai_output(raw)                  -> keeps only dictionary values
  AI_MODE                                  -> shown by /health
"""
from . import engine_core as E

AI_MODE = "local_hybrid"
ENGINE_VERSION = "1.1.1"  # V1.1.1: verified official domains added to db/hisana.db; text model and thresholds = V1.1.0


def _public(r: dict) -> dict:
    return {"risk_score": r["risk_score"], "scam_type": r["scam_type"], "scam_dna": r["scam_dna"]}


def validate_ai_output(raw: dict) -> dict:
    from .knowledge import load
    k = load()
    try:
        score = int(float(raw.get("risk_score", 0)))
    except (TypeError, ValueError):
        score = 0
    dna, seen = [], set()
    for item in raw.get("scam_dna") or []:
        key = (item or {}).get("dna")
        ev = str((item or {}).get("evidence", "")).strip()
        if key in k.scam_dna and key not in seen and ev:
            seen.add(key)
            dna.append({"dna": key, "evidence": ev[:200]})
    st = raw.get("scam_type")
    return {"risk_score": max(0, min(100, score)), "scam_type": st if st in k.scam_types else None, "scam_dna": dna}


def analyze_with_ai(masked_message: str, claimed_entity_id=None) -> dict:
    return validate_ai_output(_public(E.analyze(masked_message, claimed_entity_id)))


def safe_fallback(masked_message: str, claimed_entity_id=None) -> dict:
    return validate_ai_output(E.rules_only(masked_message, claimed_entity_id))


def _mock_analyze(message: str, claimed_entity_id=None) -> dict:
    return E.rules_only(message, claimed_entity_id)


def analyze_image_with_ai(image_bytes: bytes, mime: str) -> dict:
    from .entity_detector import detect_claimed_entity
    from .ocr import image_to_text
    from .privacy import mask_personal_data
    text = image_to_text(image_bytes)                     # raises OCRError -> backend answers "paste the text"
    masked = mask_personal_data(text)
    return validate_ai_output(_public(E.analyze(masked, detect_claimed_entity(masked), with_links=True)))


def kb_guidance(masked_message: str, scam_type, positive: bool) -> list:
    """V1.1 additive: up to 4 knowledge tips (V11-KB01..KB10) chosen by the composite rules and the scam type."""
    try:
        return E.kb_guidance(masked_message, scam_type, positive)
    except Exception:
        return []
