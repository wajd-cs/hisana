"""إخفاء البيانات الشخصية قبل التحليل، بنفس وسوم القاموس (القسم 6).

لا يُخزَّن نص الرسالة، ولا يُرسَل للذكاء الاصطناعي إلا بعد الإخفاء.
"""

import re

# الترتيب مهم: الأطول أولًا
_PATTERNS = [
    ("<IBAN>", re.compile(r"\bSA\d{2}[\s-]?(?:[0-9A-Z]{4}[\s-]?){4}[0-9A-Z]{2,4}\b", re.IGNORECASE)),
    ("<ACCOUNT>", re.compile(r"\b(?:\d{4}[\s-]?){3}\d{4}\b")),
    ("<EMAIL>", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")),
    ("<ID>", re.compile(r"\b[12]\d{9}\b")),
    ("<PHONE>", re.compile(r"(?:\+?966|00966|0)?5\d{8}\b")),
]
# رقم رمز التحقق: 4–6 أرقام بعد كلمة «رمز/كود/code»
_OTP = re.compile(r"((?:رمز|كود|code|otp)[^\d\n]{0,25})(\d{4,6})\b", re.IGNORECASE)


def mask_personal_data(text: str) -> str:
    masked = text
    for label, pattern in _PATTERNS:
        masked = pattern.sub(label, masked)
    return _OTP.sub(r"\1<OTP>", masked)
