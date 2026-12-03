"""الجهة المدّعاة: يبحث في نص الرسالة عن اسم جهة من جدول entities (بالعربي أو الإنجليزي أو كلمة العلامة)."""

import re

from .knowledge import load
from .text_utils import normalize_ar


def detect_claimed_entity(text: str) -> str | None:
    t = normalize_ar(text)
    for alias, entity_id in load().entity_aliases:  # الأطول أولًا
        if len(alias) >= 4:
            if alias in t:
                return entity_id
        elif re.search(rf"(?<![\w]){re.escape(alias)}(?![\w])", t):
            return entity_id
    return None
