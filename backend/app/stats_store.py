"""إحصائيات مجهولة في ملف منفصل (data/stats.db) حتى تبقى قاعدة الفريق hisana.db كما هي.
لا يُحفظ نص الرسالة ولا أي بيانات شخصية: الحكم، والدرجة، والجهة المدّعاة، والأساليب، وحالة الروابط، والتاريخ فقط.
"""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

STATS_PATH = Path(__file__).resolve().parent.parent / "data" / "stats.db"


def _conn() -> sqlite3.Connection:
    STATS_PATH.parent.mkdir(exist_ok=True)
    c = sqlite3.connect(STATS_PATH)
    c.execute("""CREATE TABLE IF NOT EXISTS scan_stats (
        id INTEGER PRIMARY KEY AUTOINCREMENT, verdict TEXT NOT NULL, risk_score INTEGER NOT NULL,
        scam_type TEXT, claimed_entity TEXT, scam_dna TEXT, domain_status TEXT, created_at TEXT NOT NULL)""")
    return c


def save(verdict: str, score: int, scam_type: str | None, entity: str | None, dna: list[str], domain_status: str) -> None:
    with _conn() as c:
        c.execute("INSERT INTO scan_stats(verdict, risk_score, scam_type, claimed_entity, scam_dna, domain_status, created_at) "
                  "VALUES (?,?,?,?,?,?,?)",
                  (verdict, score, scam_type, entity, json.dumps(dna), domain_status, datetime.now(timezone.utc).isoformat()))


def summary() -> dict:
    with _conn() as c:
        total = c.execute("SELECT COUNT(*) FROM scan_stats").fetchone()[0]
        by_verdict = dict(c.execute("SELECT verdict, COUNT(*) FROM scan_stats GROUP BY verdict").fetchall())
        entities = [{"entity": e, "count": n} for e, n in c.execute(
            "SELECT claimed_entity, COUNT(*) n FROM scan_stats WHERE claimed_entity IS NOT NULL "
            "GROUP BY claimed_entity ORDER BY n DESC LIMIT 5")]
        dna_counts: dict[str, int] = {}
        for (d,) in c.execute("SELECT scam_dna FROM scan_stats"):
            for key in json.loads(d or "[]"):
                dna_counts[key] = dna_counts.get(key, 0) + 1
    return {"total_scans": total, "by_verdict": by_verdict, "top_claimed_entities": entities,
            "top_scam_dna": sorted(({"dna": k, "count": v} for k, v in dna_counts.items()), key=lambda x: -x["count"])[:5]}
