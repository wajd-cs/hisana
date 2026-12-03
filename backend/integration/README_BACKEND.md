# HISANA — تكامل المحرك المحلي مع الـBackend (لمسؤول الباك إند)

> **حالة هذه الوثيقة:** سجل لتكامل المحرك عند V1.0.0. **التعديلات الثلاثة مطبّقة مسبقًا** في `app/analyzer.py` داخل `backend_v1.1.1`، فلا حاجة لتطبيق الملف `analyzer_ai3.patch`.
> **الإصدار الحالي:** V1.1.1. يضيف الحقل `kb_guidance` (إضافي، ولا يكسر العقد).
> **الاختبارات الحالية:** `test_logic` (17)، و`test_engine` (11)، و`test_v11` (8)، و`test_v111` (7).

**المحرك الجديد** محلي هجين، ويعمل دون مفتاح API ودون اتصال خارجي.
- **العقد بلا تغيير:** `app/ai_engine.py` يقدّم الدوال نفسها التي يستدعيها `analyzer.py`: `analyze_with_ai`، و`safe_fallback`، و`analyze_image_with_ai`، و`_mock_analyze`، و`validate_ai_output`، و`AI_MODE`.
- **الملفات الجديدة:** `app/engine_core.py`، و`app/engine_model.json`، و`app/ocr.py`، و`tests/test_engine.py`.

## التعديل المقترح على `app/analyzer.py`
الملف: `integration/analyzer_ai3.patch`، ويُطبَّق بالأمر `git apply integration/analyzer_ai3.patch`. يتكوّن من 3 تغييرات صغيرة، كلها **إضافية ولا تكسر العقد**:

| # | التغيير | السبب |
|---|---|---|
| 1 | `risk_level` يُشتق من الحكم: احتيال ← مرتفع، ومشبوه ← متوسط، ولا مؤشرات ← منخفض | العتبات الحالية (70 / 40) تختلف عن عتبات الحكم (60 / 30)، فقد يظهر «احتيال مرجّح» بخطورة «متوسطة» |
| 2 | حقل جديد `analysis_source`: `local_hybrid` أو `rules_fallback` | يميّز نتيجة المحرك عن نتيجة البديل بالقواعد دون الاعتماد على نص الملاحظة |
| 3 | `/analyze-image`: قراءة النص محليًا ثم `analyze_text` (إخفاء البيانات، والجهة، والروابط، والمحرك)، وحقل `input_type = image_ocr` | لتظهر قائمة الروابط وحالتها في نتيجة الصور كما في النص. والصورة غير المقروءة تعيد 503 «الصق النص» كما هو الآن |

**الاختبار:** طُبّق التعديل على نسخة مؤقتة، فنجحت `tests/test_logic.py` (17) و`tests/test_engine.py` (11).

**الواجهة:**
- لا يلزم أي تغيير.
- يمكنها اختياريًا عرض `analysis_source`.
- عند الرد 503 في الصور تعرض الرسالة كما هي.

## التشغيل
```
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m uvicorn app.main:app
```
- **لقطات الشاشة:** تحتاج Tesseract مثبتًا مع اللغة العربية. وإن لم يكن على المسار، تُضبط `TESSERACT_CMD` في `.env` (انظر `.env.example`).
- **أثر الروابط** يُحسب **في الخادم فقط** (+35 للانتحال): درجة المحرك النصية لا تتأثر بنطاق الرابط، والاختبار `test_link_effect_counted_once` يثبت ذلك.
