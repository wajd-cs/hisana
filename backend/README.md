# حصانة AI — الخادم والمحرك المحلي الهجين V1.1.1 (الإصدار النهائي، 2026-12-03)

- **المحرك:** محلي هجين V1.1.1، مجمّد ببصمات في `ENGINE_FREEZE.json`. يعمل **دون Gemini، ودون مفتاح API، ودون أي اتصال خارجي**.
- **قاعدة المعرفة:** `db/hisana.db` V1.1.1، فيها 56 نطاقًا رسميًا، و46 من 52 جهة متحققة.
- **تفاصيل المحرك:** `README_AI_ENGINE.md`.

## التشغيل (ويندوز، Python 3.12)

```
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m uvicorn app.main:app
```
ثم افتح http://127.0.0.1:8000 (يحوّلك تلقائيًا إلى صفحة /docs).

- **ملف `.env`:** اختياري. لا يلزم إلا لضبط `TESSERACT_CMD` (انظر `.env.example`).
- **الاختبارات:**
  ```
  .venv\Scripts\python tests\test_logic.py
  ```
  ثم `test_engine.py` و`test_v11.py` و`test_v111.py` و`test_ocr.py`.

## وضع التحليل
`AI_MODE = local_hybrid` ثابت في الكود، ويظهر في `/health`. **لا توجد أوضاع أخرى ولا اتصال بأي خدمة ذكاء اصطناعي خارجية.** البديل بالقواعد (`rules_fallback`) يعمل تلقائيًا فقط إن تعذّر المحرك، ويظهر في حقل `analysis_source`.

## الروابط (API)
| الرابط | الوظيفة | المدخل |
|---|---|---|
| `GET /health` | حالة الخادم، ووضع المحرك، وإصدار القاموس | — |
| `GET /meta` | القوائم المنسدلة: حالات المستخدم، وأنواع الاحتيال، والجهات، والأساليب | — |
| `POST /analyze` | اكتشف: الحكم، والمؤشر، وبصمة الخداع، والروابط، والجهة المدّعاة، ونصائح احمِ | `{"message": "..."}` |
| `POST /analyze-conversation` | رادار المحادثات + نقطة التحول | `{"turns": [{"role": "counterpart", "text": "..."}, {"role": "user", "text": "..."}]}` |
| `POST /analyze-image` | فحص لقطة الشاشة (قراءة محلية بـ Tesseract، ثم مسار النص نفسه) | ملف صورة |
| `POST /explain` | اشرح لأهلي (نصوص القاموس المعتمدة) | `{"scam_dna": ["urgency", "fear"]}` |
| `POST /rescue` | أنقذ: خطة مدمجة ومرتبة حسب الحالات | `{"scam_type": "otp_theft", "user_states": ["clicked_link", "shared_otp"], "claimed_entity": "مصرف الراجحي"}` (الحقل الأخير اختياري: رقم بلاغات بنك معيّن يظهر لعملائه فقط) |
| `GET /stats` | إحصائيات مجهولة | — |

## شكل نتيجة `/analyze`
| الحقل | المعنى |
|---|---|
| `verdict` | `scam` / `suspicious` / `no_clear_signs` (ومعه `verdict_ar`) |
| `risk_score`, `risk_level` | 0–100، و`high` / `medium` / `low` |
| `scam_type` | واحد من 11 نوعًا في القاموس (4.4)، أو `null` |
| `claimed_entity` | الجهة اللي تدّعيها الرسالة |
| `scam_dna[]` | `dna` (واحد من 9 مفاتيح)، و`name_ar`، و`evidence`، و`simple_name_ar`، و`you_do_ar` |
| `domain_status` | `no_url` / `official` / `unknown` / `impersonation_suspect` (الأسوأ يغلب) |
| `links[]` | `url_display` (**معطّل** إذا غير رسمي)، و`domain_class`، و`matched_entity`، و`reason`، و`flags` |
| `protect_advice[]` | إرشادات «احمِ» من جدول guidance مع المصدر |
| `notes[]` | تنبيهات التفسير (9.6) |
| `disclaimer` | التنبيه الإلزامي بنصه الحرفي |

## قواعد مطبّقة من حزمة البيانات
- تصنيف الروابط وفق القاموس 9.3–9.5: المضيف فقط، وشرط النقطة للنطاقات الفرعية، وكلمات العلامة، والشرط (أ′)، وخدمات الطرف الثالث.
- أي رابط غير رسمي يرجع **معطّلًا** (`hxxp`، `[.]`)، ولا يُفتح أي رابط.
- `official` لا يُعرض على أنه «آمن»، و`unknown` لا يُعرض على أنه «احتيال».
- خطة الإنقاذ وفق 10.2: دمج بـ`action_key`، والأخص قبل `all`، وترتيب بالتوقيت ثم الأولوية.
- أرقام الطوارئ المحجوزة (held_back) غير موجودة في جدول الإرشادات، فلا تُعرض.
- البيانات الشخصية تُستبدل بوسوم القاموس (`<PHONE>`، `<ACCOUNT>`، `<IBAN>`، `<ID>`، `<EMAIL>`، `<OTP>`) قبل أي تحليل.
- قاعدة الفريق تُفتح **للقراءة فقط**. والإحصائيات في ملف منفصل `data/stats.db` بدون نص الرسائل.

## مين يعدّل وش
| الملف | المسؤولة |
|---|---|
| `app/*.py` | البرمجة والربط |
| `app/ai_engine.py`، و`app/engine_core.py`، و`app/engine_model.json` | الذكاء الاصطناعي (مجمّدة؛ أي تعديل = إصدار جديد) |
| `db/hisana.db`، و`kb/indicator_lexicon.json`، و`kb/kb_v1.1.json` | البيانات (مجمّدة؛ تُستبدل كاملة عند كل إصدار جديد) |
