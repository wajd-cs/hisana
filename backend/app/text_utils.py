"""أدوات نصية مشتركة: توحيد العربي، وتعطيل الروابط وإعادتها (القاموس، القسم 7)."""

import re

_DIACRITICS = re.compile(r"[ؐ-ًؚ-ٰٟۖ-ۭـ]")


def normalize_ar(text: str) -> str:
    """نفس توحيد معجم المؤشرات: أشكال الألف ← ا، ى ← ي، ئ ← ي، ؤ ← و، ة ← ه، وحذف التشكيل والتطويل."""
    t = _DIACRITICS.sub("", text or "")
    t = re.sub("[إأآٱ]", "ا", t)
    t = t.replace("ى", "ي").replace("ئ", "ي").replace("ؤ", "و").replace("ة", "ه")
    return t.lower()


def refang(text: str) -> str:
    """يعيد الرابط المُعطَّل لصيغته الأصلية — في الذاكرة فقط، ولا يُعرض للمستخدم."""
    t = re.sub(r"\bhxxp(s?)://", r"http\1://", text or "", flags=re.IGNORECASE)
    return t.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")


def defang(url: str) -> str:
    """يعطّل الرابط للعرض: http ← hxxp، والنقطة في النطاق ← [.]"""
    u = re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE)
    m = re.match(r"^(hxxps?://)?([^/?#]+)(.*)$", u, re.IGNORECASE)
    if not m:
        return u.replace(".", "[.]")
    scheme, host, rest = m.group(1) or "", m.group(2), m.group(3)
    return scheme + host.replace(".", "[.]") + rest


def defang_text(text: str) -> str:
    """يعطّل أي رابط يظهر داخل نص (مثل دليل بصمة الخداع)."""
    from .link_analyzer import URL_RE  # تجنّب الاستيراد الدائري
    return URL_RE.sub(lambda m: defang(m.group(0)), text or "")
