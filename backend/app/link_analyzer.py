"""كاشف الانتحال المحلي — تصنيف الروابط وفق القاموس 9.3–9.5 (قواعد ثابتة، بدون ذكاء اصطناعي).

لكل رابط: refang في الذاكرة ← استخراج المضيف ← المطابقة ← واحدة من ثلاث فئات:
official / impersonation_suspect / unknown.
وحالة الرسالة كلها: الأسوأ يغلب (no_url إذا ما فيه روابط).
ثابت أمني: لا يُفتح أي رابط، والتحليل على نص الرابط فقط.
"""

import re
from urllib.parse import urlparse

from .knowledge import Knowledge, entity_name, load
from .text_utils import defang, refang

URL_RE = re.compile(
    r"(?:(?:https?|hxxps?)://|www\.)[^\s<>\"'،]+"
    r"|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|sa|info|top|xyz|live|online|site|shop|link|click|co|me|io|ly|at|do|be|ai|im|gov)(?:/[^\s<>\"'،]*)?",
    re.IGNORECASE,
)
STATUS_RANK = {"impersonation_suspect": 1, "unknown": 2, "official": 3}


def extract_urls(text: str) -> list[str]:
    found: list[str] = []
    for m in URL_RE.findall(refang(text)):
        url = m.rstrip(".,;:!?)]}")
        if "@" in url.split("/")[0]:
            continue  # بريد إلكتروني وليس رابطًا
        if url not in found:
            found.append(url)
    return found


def get_host(url: str) -> str:
    """المضيف فقط (وليس المسار)، موحّدًا كما في 9.2."""
    if not re.match(r"^[a-z]+://", url, re.IGNORECASE):
        url = "http://" + url
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def match_official(host: str, k: Knowledge) -> str | None:
    """9.3: تطابق تام، أو نطاق فرعي بشرط النقطة قبل النطاق الرسمي."""
    for d, info in k.official_domains.items():
        if host == d or (info["allow_subdomains"] == "yes" and host.endswith("." + d)):
            return info["entity_id"]
    return None


def classify_host(host: str, claimed_entity_id: str | None, k: Knowledge) -> dict:
    official_entity = match_official(host, k)
    if official_entity:
        return {"domain_class": "official", "matched_entity_id": official_entity, "reason": None}

    if host in k.impersonation_domains:
        return {"domain_class": "impersonation_suspect", "matched_entity_id": k.impersonation_domains[host],
                "reason": "نطاق موثق رسميًا أنه ينتحل جهة"}

    # (ب) المضيف يحتوي كلمة علامة لجهة
    for token, ent in k.brand_tokens.items():
        if token not in k.blocklist and token in host:
            return {"domain_class": "impersonation_suspect", "matched_entity_id": ent,
                    "reason": f"النطاق يحتوي اسم «{entity_name(ent)}» لكنه ليس نطاقها الرسمي"}

    # (أ′) الرسالة تدّعي جهة لها نطاق رسمي متحقق، والمضيف ليس منها ولا من خدمات الطرف الثالث
    if claimed_entity_id and host not in k.third_party_hosts:
        ent = k.entities.get(claimed_entity_id)
        if ent and ent["has_verified_domain"] == 1:
            return {"domain_class": "impersonation_suspect", "matched_entity_id": claimed_entity_id,
                    "reason": f"الرسالة تدّعي أنها من «{ent['entity_name_ar']}» لكن الرابط ليس من نطاقاتها الرسمية"}

    return {"domain_class": "unknown", "matched_entity_id": None, "reason": None}


def _extra_flags(url: str, host: str, k: Knowledge) -> list[str]:
    flags = []
    if k.third_party_hosts.get(host) == "shortener":
        flags.append("رابط مختصر يخفي الوجهة الحقيقية، ولا يُفتح للتحقق منه")
    if host.startswith("xn--") or ".xn--" in host:
        flags.append("النطاق يستخدم أحرفًا متشابهة من لغات أخرى (مؤشر مشبوه)")
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        flags.append("الرابط رقم IP بدل اسم موقع")
    return flags


def analyze_links(text: str, claimed_entity_id: str | None = None) -> tuple[list[dict], str]:
    """يرجّع (قائمة الروابط، domain_status للرسالة)."""
    k = load()
    links = []
    for url in extract_urls(text):
        host = get_host(url)
        if not host:
            continue
        c = classify_host(host, claimed_entity_id, k)
        is_official = c["domain_class"] == "official"
        links.append({
            # الروابط غير الرسمية تُعرض معطّلة دائمًا (حزمة UX: قاعدة العرض 1)
            "url_display": url if is_official else defang(url),
            "host_display": host if is_official else host.replace(".", "[.]"),
            "domain_class": c["domain_class"],
            "domain_class_ar": k.domain_classes.get(c["domain_class"], c["domain_class"]),
            "matched_entity": entity_name(c["matched_entity_id"]),
            "reason": c["reason"],
            "flags": _extra_flags(url, host, k),
        })
    if not links:
        return [], "no_url"
    status = min((l["domain_class"] for l in links), key=STATUS_RANK.__getitem__)
    return links, status
