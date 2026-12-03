"""V1.1.0 tests: composite rules V11-R01..R08, knowledge tips V11-KB01..KB10, version and analyzer field.
Synthetic texts only (written for the tests, not taken from any dataset).  Run:  python tests/test_v11.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import ai_engine, analyzer, engine_core as E  # noqa: E402

OTP_REQ = "عزيزي المستخدم، تم إرسال رمز التحقق إلى جوالك، فضلاً أرسل الرمز إلى هذه المحادثة وإلا سيتم إقفال حسابك. فريق الدعم"
OTP_OK = "رمز التحقق الخاص بك <OTP> صالح لمدة 5 دقائق. لا تشارك هذا الرمز مع أي شخص."
DELIVERY = "تعذر تسليم الطرد بسبب نقص العنوان. حدّث العنوان عبر hxxps://short[.]example/x والرد ب Y لتفعيل الرابط"
OFFICIAL = "Claim your free reward now. Official website: reward-portal[.]example"
RECOVERY = "هل كنت ضحية للنصابين؟ نساعدك في استرجاع أموالك خلال أيام، تواصل معنا على الخاص"
JOB = "مطلوب موظفين عمل عن بعد، دخل يومي 700 ريال لمهام بسيطة، الأماكن محدودة، تواصل تيليجرام"
WARNING = "انتبهوا من النصابين: الجوائز الوهمية والوظائف بدخل يومي وحل الواجبات كلها نصب"
DONATION = "ساهم في سقيا الماء للمحتاجين وأجرك عند الله"


def test_version():
    assert ai_engine.ENGINE_VERSION == "1.1.1" and E.model()["model_version"] == "1.1.0"  # model unchanged in 1.1.1


def test_r01_otp_share_request_vs_r02_protective():
    assert "V11-R01" in E.composite_rules(OTP_REQ)
    assert "V11-R01" not in E.composite_rules(OTP_OK)
    assert E.rules_total(OTP_OK) <= 0                       # protective notice lowers risk
    assert E.analyze(OTP_REQ)["risk_score"] > E.analyze(OTP_OK)["risk_score"]


def test_r03_r04_r05_r06_fire():
    assert "V11-R03" in E.composite_rules(DELIVERY)
    assert "V11-R04" in E.composite_rules(OFFICIAL)
    assert "V11-R05" in E.composite_rules(RECOVERY)
    assert "V11-R06" in E.composite_rules(JOB)


def test_r07_warning_text_not_flagged():
    assert "V11-R07" in E.composite_rules(WARNING)
    assert E.analyze(WARNING)["risk_score"] < 30


def test_r08_cap_keeps_donation_below_scam():
    assert E.analyze(DONATION)["risk_score"] < 60


def test_evidence_verbatim():
    for t in [OTP_REQ, DELIVERY, OFFICIAL, RECOVERY, JOB, WARNING]:
        for rid, (w, ev) in E.composite_rules(t).items():
            assert ev and ev in t, (rid, ev)


def test_kb_guidance_and_analyzer_field():
    tips = E.kb_guidance(OTP_REQ, "otp_theft", True)
    assert tips and tips[0]["id"] == "V11-KB01" and len(tips) <= 4
    assert E.kb_guidance(OTP_REQ, "otp_theft", False) == []
    r = analyzer.analyze_text(JOB)
    assert "kb_guidance" in r and isinstance(r["kb_guidance"], list)
    assert analyzer.analyze_text(OTP_OK)["kb_guidance"] == []


def test_ocr_line_break_matching():
    assert "credential_request" in E.find_indicators("Please verify your\nidentity today")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("✓", t.__name__)
    print("كل اختبارات V1.1 نجحت")
