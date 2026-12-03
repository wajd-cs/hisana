# HISANA AI — صورة الخادم للاستضافة (Render أو أي منصة Docker)
FROM python:3.12-slim

# Tesseract مع العربية لفحص لقطات الشاشة (/analyze-image)
RUN apt-get update \
 && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-ara tesseract-ocr-eng \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
# الإصدارات المثبّتة أولًا، وإذا تعذّرت نثبّت آخر الإصدارات
RUN pip install --no-cache-dir -r requirements.txt \
 || pip install --no-cache-dir fastapi "uvicorn[standard]" python-dotenv python-multipart pillow pytesseract

COPY . .
ENV PYTHONUNBUFFERED=1
# Render يحدد المنفذ في PORT
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
