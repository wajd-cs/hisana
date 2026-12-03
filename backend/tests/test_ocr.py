"""OCR tests on SYNTHETIC screenshots only (tests/ocr_samples). Run:  python tests/test_ocr.py
Skips (exit 0, prints SKIP) when Tesseract with Arabic is not installed."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import ai_engine  # noqa: E402
from app.ocr import OCRError, image_to_text  # noqa: E402

S = Path(__file__).resolve().parent / "ocr_samples"


def available() -> bool:
    try:
        import os
        import pytesseract
        from dotenv import load_dotenv
        load_dotenv(Path(__file__).resolve().parent.parent / ".env")   # same TESSERACT_CMD as the server
        if os.getenv("TESSERACT_CMD"):
            pytesseract.pytesseract.tesseract_cmd = os.getenv("TESSERACT_CMD")
        return "ara" in pytesseract.get_languages(config="")
    except Exception:
        return False


def run():
    if not available():
        print("SKIP: Tesseract with Arabic ('ara') is not installed")
        return
    for name, expect_flag in [("ar_scam_synthetic.png", True), ("en_scam_synthetic.png", True),
                              ("ar_legit_otp_synthetic.png", False)]:
        data = (S / name).read_bytes()
        text = image_to_text(data)
        r = ai_engine.analyze_image_with_ai(data, "image/png")
        flagged = r["risk_score"] >= 30
        print(f"{name}: chars={len(text)} score={r['risk_score']} type={r['scam_type']} "
              f"dna={[d['dna'] for d in r['scam_dna']]} -> {'OK' if flagged == expect_flag else 'MISMATCH'}")
    try:
        image_to_text((S / "blank_synthetic.png").read_bytes())
        print("blank_synthetic.png: MISMATCH (should be refused)")
    except OCRError as e:
        print("blank_synthetic.png: refused ->", e)


if __name__ == "__main__":
    run()
