"""Engine tests (new local hybrid engine). Synthetic texts only.  Run:  python tests/test_engine.py"""
import io
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import ai_engine, analyzer, engine_core as E, knowledge  # noqa: E402
from app.ocr import OCRError  # noqa: E402

SCAM = "عميلنا العزيز، سيتم إيقاف حسابك في مصرف الراجحي اليوم. حدّث بياناتك وأرسل رمز التحقق عبر الرابط: http://alrajhi-verify.top"
JOB = "فرصة عمل من المنزل بدخل يومي ممتاز وساعات بسيطة، العدد محدود، للتواصل واتساب"
OTP_LEGIT = "رمز التحقق الخاص بك <OTP> صالح لمدة 5 دقائق. لا تشارك هذا الرمز مع أي شخص."
PURCHASE_LEGIT = "تم شراء بمبلغ <AMOUNT> عبر بطاقة مدى <ACCOUNT> من متجر نون في <ID>"
SAMPLES = [SCAM, JOB, OTP_LEGIT, PURCHASE_LEGIT]


def test_contract_shape_and_values():
    k = knowledge.load()
    for t in SAMPLES:
        r = ai_engine.analyze_with_ai(t, None)
        assert set(r) == {"risk_score", "scam_type", "scam_dna"}
        assert isinstance(r["risk_score"], int) and 0 <= r["risk_score"] <= 100
        assert r["scam_type"] is None or r["scam_type"] in k.scam_types
        assert all(d["dna"] in k.scam_dna and d["evidence"] for d in r["scam_dna"])
        if r["risk_score"] < 30:
            assert r["scam_type"] is None and r["scam_dna"] == []


def test_evidence_is_verbatim_from_message():
    for t in SAMPLES:
        for d in E.rules_only(t, "ENT-001")["scam_dna"]:
            assert d["evidence"] in t, (d, t)


def test_deterministic():
    assert all(ai_engine.analyze_with_ai(t, None) == ai_engine.analyze_with_ai(t, None) for t in SAMPLES)


def test_no_network():
    real = socket.socket

    def blocked(*a, **k):
        raise AssertionError("network access attempted")
    socket.socket = blocked
    try:
        for t in SAMPLES:
            ai_engine.analyze_with_ai(t, None)
    finally:
        socket.socket = real


def test_latency_under_200ms():
    ai_engine.analyze_with_ai(SCAM, None)                        # warm-up (loads model once)
    t0 = time.perf_counter()
    for _ in range(25):
        for t in SAMPLES:
            ai_engine.analyze_with_ai(t, None)
    per = (time.perf_counter() - t0) / (25 * len(SAMPLES)) * 1000
    assert per < 200, per


def test_three_classes_and_reasons():
    s = analyzer.analyze_text(SCAM)
    assert s["verdict"] == "scam" and s["risk_level"] == "high"
    assert {"impersonation", "fear", "data_request"} <= {d["dna"] for d in s["scam_dna"]}
    assert analyzer.analyze_text(JOB)["verdict"] in ("scam", "suspicious")
    for legit in (OTP_LEGIT, PURCHASE_LEGIT):
        assert analyzer.analyze_text(legit)["verdict"] == "no_clear_signs"


def test_protective_phrase_not_a_data_request():
    assert all(d["dna"] != "data_request" for d in E.rules_only(OTP_LEGIT)["scam_dna"])


def test_artifacts_neutralised():
    t = "ادفع الرسوم عبر hxxps://pay-fee[.]example/x <PHONE> <AMOUNT>"
    n = E.neutralize(t)
    assert "example" not in n and "<" not in n


def test_link_effect_counted_once():
    """Engine score ignores the domain (backend owns the link rule); backend adds +35 exactly once."""
    base = "مصرف الراجحي: يرجى تحديث بياناتك عبر الرابط "
    imp, off = base + "http://alrajhi-verify.top", base + "https://www.alrajhibank.com.sa"
    e_imp, e_off = ai_engine.analyze_with_ai(imp, "ENT-001"), ai_engine.analyze_with_ai(off, "ENT-001")
    assert e_imp["risk_score"] == e_off["risk_score"]
    r = analyzer.analyze_text(imp)
    assert r["domain_status"] == "impersonation_suspect" and r["risk_score"] == min(100, e_imp["risk_score"] + 35)


def test_rules_fallback_has_three_bands():
    a = E.model()["anchors"]
    assert a["rules_r60"] > a["rules_r30"]
    low, mid, high = (E.rules_only(t)["risk_score"] for t in (PURCHASE_LEGIT, JOB, SCAM))
    assert low < 30 <= high


def test_unreadable_image_is_refused_not_guessed():
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (400, 200), "white").save(buf, format="PNG")
    try:
        ai_engine.analyze_image_with_ai(buf.getvalue(), "image/png")
        raise AssertionError("a blank image must not produce a result")
    except OCRError:
        pass


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("✓", name)
    print("كل اختبارات المحرك نجحت")
