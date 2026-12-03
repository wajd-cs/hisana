"""شكل الطلبات (المدخلات). المخرجات موثقة في README وتطلع في صفحة /docs."""

from typing import Literal

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    message: str = Field(..., min_length=3, max_length=5000, description="نص الرسالة أو الرابط المشبوه")


class Turn(BaseModel):
    role: Literal["user", "counterpart"] = Field(..., description="user = المستخدم، counterpart = الطرف الآخر")
    text: str = Field(..., min_length=1, max_length=2000)


class ConversationRequest(BaseModel):
    turns: list[Turn] = Field(..., min_length=1, max_length=60)


class ExplainRequest(BaseModel):
    scam_dna: list[str] = Field(..., description="مفاتيح بصمة الخداع من نتيجة /analyze، مثل [\"urgency\", \"fear\"]")


class RescueRequest(BaseModel):
    scam_type: str | None = Field(None, description="نوع الاحتيال من نتيجة /analyze (اختياري)")
    claimed_entity: str | None = Field(None, description="الجهة المدّعاة من نتيجة /analyze (اسمها أو رقمها، اختياري). "
                                       "خطوات بنك بعينه، مثل رقم بلاغات الراجحي، تظهر لعملاء هذا البنك فقط")
    user_states: list[str] = Field(..., min_length=1,
                                   description="clicked_link / entered_data / shared_otp / transferred_money / installed_app / not_interacted")
