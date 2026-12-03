"""اختبارات بدون FastAPI.  التشغيل:  python tests/test_logic.py"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import analyzer, knowledge  # noqa: E402
from app.entity_detector import detect_claimed_entity  # noqa: E402
from app.link_analyzer import analyze_links, extract_urls, get_host  # noqa: E402
from app.privacy import mask_personal_data  # noqa: E402
from app.text_utils import defang, refang  # noqa: E402


def test_kb_loaded():
    k = knowledge.load()
    assert k.version == "v0.2.5" and len(k.official_domains) == 56 and len(k.scam_dna) == 9


def test_refang_defang():
    assert refang("hxxps://abshir[.]sa/x") == "https://abshir.sa/x"
    assert defang("https://abshir.sa/x") == "hxxps://abshir[.]sa/x"


def test_host_not_path():  # 9.3: اسم البنك في المسار لا يُحتسب
    assert get_host("hxxps://verify-now[.]com/absher.sa".replace("hxxps", "https").replace("[.]", ".")) == "verify-now.com"


def test_official_and_subdomain_dot_rule():
    links, status = analyze_links("ادخل https://www.absher.sa و https://fakeabsher.sa")
    assert links[0]["domain_class"] == "official"
    assert links[1]["domain_class"] == "impersonation_suspect"  # كلمة العلامة absher
    assert status == "impersonation_suspect"  # الأسوأ يغلب
    assert "[.]" in links[1]["url_display"]  # غير الرسمي يُعرض معطّلًا


def test_rule_a_prime_claimed_entity():
    links, status = analyze_links("منصة أبشر: http://abshr-sa.top", detect_claimed_entity("منصة أبشر"))
    assert status == "impersonation_suspect"


def test_unknown_not_fraud():
    links, status = analyze_links("موعدك على https://example-clinic.com")
    assert status == "unknown"


def test_shortener_is_third_party():
    links, status = analyze_links("مصرف الراجحي: https://bit.ly/abc", detect_claimed_entity("مصرف الراجحي"))
    assert status == "unknown" and any("مختصر" in f for f in links[0]["flags"])


def test_documented_impersonation():
    links, status = analyze_links("hxxps://absher[.]com/login")
    assert status == "impersonation_suspect"


def test_entity_detection():
    assert detect_claimed_entity("رسالة من الراجحي") == "ENT-001"
    assert detect_claimed_entity("البريد السعودي: شحنتك معلقة") == "ENT-019"
    assert detect_claimed_entity("هلا والله") is None


def test_mask():
    out = mask_personal_data("جوالي 0551234567 وبطاقتي 4111 1111 1111 1111 وايميلي a.b@test.com ورمز التحقق 4821")
    for s in ["0551234567", "4111", "a.b@test.com", "4821"]:
        assert s not in out
    assert "<PHONE>" in out and "<ACCOUNT>" in out and "<EMAIL>" in out and "<OTP>" in out


def test_analyze_scam():
    r = analyzer.analyze_text("عزيزي العميل سيتم إيقاف حسابك في أبشر خلال ساعتين، حدّث بياناتك فورًا: http://abshr-sa.top")
    keys = [d["dna"] for d in r["scam_dna"]]
    assert r["verdict"] == "scam" and r["risk_score"] >= 70
    assert {"impersonation", "urgency", "fear", "lure_link"} <= set(keys)
    assert r["claimed_entity"] == "منصة أبشر" and r["domain_status"] == "impersonation_suspect"
    assert r["disclaimer"] == knowledge.DISCLAIMER_AR and r["protect_advice"]
    assert "abshr-sa.top" not in str(r)  # لا رابط قابل للنقر


def test_protective_otp_message_not_flagged():
    r = analyzer.analyze_text("رمز التحقق الخاص بك 4821 صالح لمدة 5 دقائق. لا تشارك هذا الرمز مع أي شخص.")
    assert r["verdict"] == "no_clear_signs"


def test_official_link_not_called_safe():
    r = analyzer.analyze_text("تم تحديث الخدمة، للمزيد https://www.absher.sa")
    assert r["verdict_ar"] != "آمنة" and any("لا يعني" in n for n in r["notes"])


def test_conversation_turning_point():
    r = analyzer.analyze_conversation([
        {"role": "counterpart", "text": "هلا والله، شلونك؟ تعرفت عليك من القروب"},
        {"role": "user", "text": "هلا"},
        {"role": "counterpart", "text": "عندي استثمار أرباحه مضمونة، حوّل 500 ريال الحين ولا تخبر أحد"},
    ])
    assert r["turning_point"] and r["turning_point"]["turn_index"] == 2


def test_rescue_merge():
    r = analyzer.rescue("otp_theft", ["clicked_link", "shared_otp"])
    keys = [s["action_key"] for s in r["steps"]]
    assert r["pillar"] == "rescue" and len(keys) == len(set(keys))  # بدون تكرار
    assert r["steps"][0]["urgency"] == "immediate"
    assert "911" not in str(r) and "999" not in str(r)


def test_rescue_installed_app_note():
    r = analyzer.rescue(None, ["installed_app"])
    assert r["steps"] == [] and r["notes"]


def test_explain():
    r = analyzer.explain_simply(["urgency", "fear", "bogus"])
    assert [i["dna"] for i in r["items"]] == ["urgency", "fear"]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("✓", name)
    print("كل الاختبارات نجحت")
