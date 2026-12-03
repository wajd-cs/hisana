"""Local OCR for screenshots (Tesseract, Arabic + English). Nothing leaves the machine.

Raises OCRError when Tesseract is missing or the text cannot be read reliably; the backend then answers
"تعذر تحليل الصورة الآن. الصق نص الرسالة بدلًا منها" instead of returning a misleading result.
"""
import io
import os


class OCRError(RuntimeError):
    pass


MIN_CHARS = 12          # fewer readable characters -> not enough text to judge
MIN_CONFIDENCE = 55     # mean Tesseract word confidence (0-100) below this -> unreliable


def image_to_text(data: bytes) -> str:
    try:
        import pytesseract
        from PIL import Image, ImageOps
    except ImportError as e:
        raise OCRError("OCR libraries are not installed") from e
    cmd = os.getenv("TESSERACT_CMD")
    if cmd:
        pytesseract.pytesseract.tesseract_cmd = cmd
    try:
        img = Image.open(io.BytesIO(data))
        img = ImageOps.exif_transpose(img).convert("L")
        if img.width < 1000:                       # small screenshots: upscale for better recognition
            f = 1000 / img.width
            img = img.resize((1000, int(img.height * f)))
        d = pytesseract.image_to_data(img, lang="ara+eng", output_type=pytesseract.Output.DICT)
    except pytesseract.TesseractNotFoundError as e:
        raise OCRError("Tesseract is not installed or not on PATH (set TESSERACT_CMD)") from e
    except Exception as e:
        raise OCRError(f"image could not be read: {type(e).__name__}") from e
    words = [(w, float(c)) for w, c in zip(d["text"], d["conf"]) if w.strip() and float(c) >= 0]
    if not words:
        raise OCRError("no text found in the image")
    conf = sum(c for _, c in words) / len(words)
    lines, last = [], None
    for w, b, p, ln in zip(d["text"], d["block_num"], d["par_num"], d["line_num"]):
        if not w.strip():
            continue
        key = (b, p, ln)
        if key != last:
            lines.append([])
            last = key
        lines[-1].append(w)
    text = "\n".join(" ".join(l) for l in lines)
    if len(text.replace(" ", "")) < MIN_CHARS or conf < MIN_CONFIDENCE:
        raise OCRError(f"text not readable reliably (chars={len(text)}, confidence={conf:.0f})")
    return text
