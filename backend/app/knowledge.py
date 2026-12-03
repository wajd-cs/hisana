"""قاعدة المعرفة — تُقرأ من db/hisana.db (حزمة مسؤولة البيانات R7) وتُحمَّل في الذاكرة مرة واحدة.

القاعدة تُفتح للقراءة فقط، فلا يغيّر الخادم شيئًا من بيانات الفريق.
الإحصائيات تُحفظ في ملف منفصل (stats_store.py).
"""

import json
import sqlite3
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .text_utils import normalize_ar

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "db" / "hisana.db"
LEXICON_PATH = ROOT / "kb" / "indicator_lexicon.json"

DISCLAIMER_AR = "هذه النصائح تساعدك على الانتباه، لكنها لا تضمن سلامة الرسالة. عند الشك، تواصل مع الجهة من قنواتها الرسمية."
URGENCY_RANK = {"immediate": 1, "soon": 2, "later": 3}
RESCUE_STATES = {"clicked_link", "entered_data", "shared_otp", "transferred_money", "installed_app"}


@dataclass
class Knowledge:
    entities: dict[str, dict] = field(default_factory=dict)              # entity_id → صف الجهة
    official_domains: dict[str, dict] = field(default_factory=dict)      # domain → {entity_id, allow_subdomains}
    brand_tokens: dict[str, str] = field(default_factory=dict)           # token → entity_id
    blocklist: set[str] = field(default_factory=set)
    third_party_hosts: dict[str, str] = field(default_factory=dict)      # host → kind
    impersonation_domains: dict[str, str] = field(default_factory=dict)  # host (refanged) → entity_id
    scam_dna: dict[str, dict] = field(default_factory=dict)              # dna → الاسم والشرح المبسط
    scam_types: dict[str, str] = field(default_factory=dict)
    domain_classes: dict[str, str] = field(default_factory=dict)         # class → المعنى
    vocab: dict[str, dict[str, str]] = field(default_factory=dict)
    entity_aliases: list[tuple[str, str]] = field(default_factory=list)  # (اسم موحّد، entity_id) الأطول أولًا
    lexicon: dict[str, list[str]] = field(default_factory=dict)          # مؤشر → ألفاظ موحّدة
    version: str = ""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _aliases(name_ar: str, name_en: str, tokens: str | None) -> set[str]:
    """أسماء يتعرّف بها الكود على الجهة المدّعاة داخل الرسالة."""
    out = {name_ar, name_en}
    for part in name_ar.split(" - "):
        out.add(part.strip())
    for prefix in ("منصة ", "بوابة ", "مصرف "):
        if name_ar.startswith(prefix):
            out.add(name_ar[len(prefix):])
    if "(" in name_en:
        out.add(name_en.split("(")[0].strip())
        out.add(name_en.split("(")[1].rstrip(")").split("/")[0].strip())
    out.update(t for t in (tokens or "").split("|") if t)
    return {normalize_ar(a) for a in out if a and len(a.strip()) >= 2}


@lru_cache(maxsize=1)
def load() -> Knowledge:
    k = Knowledge()
    with connect() as c:
        k.version = dict(c.execute("SELECT key, value FROM db_metadata").fetchall()).get("dictionary_version", "")
        for r in c.execute("SELECT * FROM entities"):
            k.entities[r["entity_id"]] = dict(r)
            for a in _aliases(r["entity_name_ar"], r["entity_name_en"], r["brand_tokens"]):
                k.entity_aliases.append((a, r["entity_id"]))
        for r in c.execute("SELECT official_domain, entity_id, allow_subdomains FROM official_domains"):
            k.official_domains[r["official_domain"]] = {"entity_id": r["entity_id"], "allow_subdomains": r["allow_subdomains"]}
        k.brand_tokens = {r[0]: r[1] for r in c.execute("SELECT token, entity_id FROM brand_tokens")}
        k.blocklist = {r[0] for r in c.execute("SELECT token FROM generic_token_blocklist")}
        k.third_party_hosts = {r[0]: r[1] for r in c.execute("SELECT host, kind FROM third_party_hosts")}
        k.impersonation_domains = {r[0].replace("[.]", "."): r[1]
                                   for r in c.execute("SELECT domain_defanged, impersonated_entity_id FROM impersonation_domains")}
        k.scam_dna = {r["dna"]: dict(r) for r in c.execute("SELECT * FROM scam_dna ORDER BY display_order")}
        k.scam_types = {r[0]: r[1] for r in c.execute("SELECT scam_type, meaning_ar FROM scam_types")}
        k.domain_classes = {r[0]: r[1] for r in c.execute("SELECT domain_class, meaning_ar FROM domain_classes")}
        for r in c.execute("SELECT vocab, value, meaning_ar FROM vocabularies"):
            k.vocab.setdefault(r[0], {})[r[1]] = r[2]
    k.entity_aliases.sort(key=lambda x: -len(x[0]))
    raw = json.loads(LEXICON_PATH.read_text(encoding="utf-8-sig"))["indicators"]
    k.lexicon = {key: [normalize_ar(w) for w in words] for key, words in raw.items()}
    return k


def entity_name(entity_id: str | None) -> str | None:
    if not entity_id:
        return None
    e = load().entities.get(entity_id)
    return e["entity_name_ar"] if e else None


# ---------- الإرشادات (القاموس 10.2) ----------
def _guidance_rows(pillar: str, states: list[str], scam_type: str) -> list[dict]:
    marks = ",".join("?" * len(states))
    sql = f"""
    WITH c AS (
      SELECT g.*, ROW_NUMBER() OVER (PARTITION BY action_key
             ORDER BY (scam_type = 'all'), urgency_rank, priority) rn
      FROM v_guidance_ordered g
      WHERE pillar = ? AND user_state IN ({marks}) AND scam_type IN (?, 'all'))
    SELECT guidance_id, action_key, urgency, action_ar, action_simple_ar,
           contact_entity, contact_channel, source_name, source_url
    FROM c WHERE rn = 1 ORDER BY urgency_rank, priority"""
    with connect() as conn:
        return [dict(r) for r in conn.execute(sql, (pillar, *states, scam_type))]


def protect_advice(scam_type: str | None, limit: int = 5) -> list[dict]:
    return _guidance_rows("protect", ["not_interacted"], scam_type or "all")[:limit]


def rescue_plan(scam_type: str | None, states: list[str]) -> list[dict]:
    rescue_states = [s for s in states if s in RESCUE_STATES]
    return _guidance_rows("rescue", rescue_states, scam_type or "all") if rescue_states else []


# ---------- خطوات خاصة بجهة واحدة (مثل رقم بلاغات الراجحي) ----------
_REGULATOR = "البنك المركزي السعودي"  # جهة رقابية لكل العملاء، وليست بنك عميل


def _resolve_entity(claimed: str | None) -> str | None:
    """يقبل رقم الجهة (ENT-001) أو اسمها كما يرجع في claimed_entity من /analyze."""
    if not claimed:
        return None
    k = load()
    if claimed in k.entities:
        return claimed
    for eid, e in k.entities.items():
        if e.get("entity_name_ar") == claimed:
            return eid
    return None


def filter_entity_specific(steps: list[dict], claimed: str | None) -> list[dict]:
    """يُخفي الخطوة التي قناتها بنك بعينه إلا إذا كانت الرسالة تدّعي هذا البنك نفسه."""
    k = load()
    banks = {e["entity_name_ar"]: eid for eid, e in k.entities.items()
             if e.get("entity_sector") == "bank" and e.get("entity_name_ar") != _REGULATOR}
    claimed_id = _resolve_entity(claimed)
    return [s for s in steps
            if s.get("contact_entity") not in banks or banks[s["contact_entity"]] == claimed_id]
