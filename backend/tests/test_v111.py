"""V1.1.1 tests: verified official domains (db/hisana.db), the four domain classes, and that the fix does not touch
the text engine. Synthetic texts only.  Run:  python tests/test_v111.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import ai_engine, analyzer, engine_core as E  # noqa: E402
from app.link_analyzer import analyze_links  # noqa: E402


def status(text, entity=None):
    return analyze_links(text, entity)[1]


def test_version_model_unchanged():
    assert ai_engine.ENGINE_VERSION == "1.1.1" and E.model()["model_version"] == "1.1.0"


def test_verified_domains_are_official():
    assert status("حدّث بياناتك عبر https://my.stc/profile", "ENT-035") == "official"
    assert status("ادفع عبر https://s.tabby.sa/x", "ENT-009") == "official"
    assert status("احجز موعدك عبر https://sehhaty.sa/", "ENT-016") == "official"
    assert status("تتبع شحنتك https://www.smsaexpress.com/track", "ENT-024") == "official"


def test_unverified_stay_not_official_and_no_blanket_gov_sa():
    assert status("حمّل التطبيق http://zat.ca/ZakatyApp", "ENT-017") != "official"       # not verified
    assert status("الاستبيان https://rai.sdaia.gov.sa/survey/", "ENT-018") != "official"  # no blanket gov.sa exception
    assert status("https://other.sdaia.gov.sa/x", None) == "unknown"                       # only verified subdomains


def test_unknown_is_not_impersonation_without_claim():
    assert status("تفاصيل العرض على https://example-shop.com/offer", None) == "unknown"


def test_lookalike_still_flagged():
    assert status("تم إيقاف شحنتك، ادفع الرسوم: https://smsa-express-pay.com/x", "ENT-024") == "impersonation_suspect"
    assert status("absher.com/login", None) == "impersonation_suspect"


def test_official_link_does_not_clear_a_scam():
    scam = "تم تعليق حسابك، أرسل رمز التحقق الذي وصلك الآن إلى هذا الرقم وإلا سيتم إقفال الحساب نهائيًا https://my.stc/profile"
    r = analyzer.analyze_text(scam)
    assert r["domain_status"] == "official" and r["verdict"] != "no_clear_signs"


def test_no_link_detection_unchanged():
    t = "مطلوب موظفين عمل عن بعد، دخل يومي 700 ريال لمهام بسيطة، الأماكن محدودة، تواصل تيليجرام"
    r = analyzer.analyze_text(t)
    assert r["domain_status"] == "no_url" and r["verdict"] != "no_clear_signs"


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("✓", t.__name__)
    print("كل اختبارات V1.1.1 نجحت")
