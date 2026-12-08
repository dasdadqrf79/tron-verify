"""Local OCR and descriptive image metadata, without sending screenshots outside."""

import base64
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ExifTags

Image.MAX_IMAGE_PIXELS = 16000000


def candidates(text):
    values = re.findall(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])", text)
    # Wallet screenshots often wrap a TxID across two or three lines.
    for group in re.findall(r"(?:\b[0-9a-fA-F]{8,64}[ \t]*\r?\n){1,2}[0-9a-fA-F]{8,64}\b", text):
        compact = re.sub(r"\s", "", group)
        if len(compact) == 64:
            values.append(compact)
    return list(dict.fromkeys(v.lower() for v in values))[:10]


def inspect_image(encoded):
    if not isinstance(encoded, str) or len(encoded) > 8 * 1024 * 1024:
        raise ValueError("Obraz przekracza limit 6 MiB")
    raw = base64.b64decode(encoded, validate=True)
    if len(raw) > 6 * 1024 * 1024:
        raise ValueError("Obraz przekracza limit 6 MiB")
    try:
        image = Image.open(io.BytesIO(raw))
        if image.format not in ("PNG", "JPEG", "WEBP") or image.width * image.height > 16000000:
            raise ValueError("Użyj PNG, JPEG lub WebP do 16 megapikseli")
        image.load()
    except Exception as exc:
        raise ValueError("Nie można odczytać obrazu: " + str(exc)) from None
    exif = image.getexif()
    metadata = {
        "format": image.format,
        "width": image.width,
        "height": image.height,
        "bytes": len(raw),
        "gps_present": 34853 in exif,
        "exif": {ExifTags.TAGS.get(k, str(k)): str(v)[:200] for k, v in exif.items() if k != 34853},
        "note": "Metadane można zmienić lub usunąć. Ich obecność albo brak nie dowodzi autentyczności obrazu.",
    }
    clean = image.convert("RGB")
    clean.thumbnail((2400, 2400))
    out = io.BytesIO()
    clean.save(out, "PNG")
    name = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as file:
            file.write(out.getvalue())
            name = file.name
        if os.name == "nt":
            command = (
                [sys.executable, "_ocr-worker", name]
                if getattr(sys, "frozen", False)
                else [sys.executable, str(Path(__file__).with_name("ocr_worker.py")), name]
            )
        elif shutil.which("tesseract"):
            command = ["tesseract", name, "stdout", "--psm", "6"]
        else:
            return {
                "text": "",
                "txids": [],
                "metadata": metadata,
                "available": False,
                "message": "OCR wymaga Windows OCR lub lokalnego Tesseract. Wklej TxID ręcznie.",
                "clean_image_base64": base64.b64encode(out.getvalue()).decode(),
            }
        process = subprocess.run(
            command, capture_output=True, timeout=40, creationflags=0x08000000 if os.name == "nt" else 0
        )
        if process.returncode:
            return {
                "text": "",
                "txids": [],
                "metadata": metadata,
                "available": False,
                "message": "Lokalny OCR niedostępny. Wklej TxID ręcznie; analiza metadanych działa.",
                "clean_image_base64": base64.b64encode(out.getvalue()).decode(),
            }
        output = process.stdout.decode("utf-8-sig", errors="replace").strip()
        result = json.loads(output) if os.name == "nt" else {"text": output, "engine": "Tesseract"}
        return {
            **result,
            "available": True,
            "txids": candidates(result["text"]),
            "metadata": metadata,
            "clean_image_base64": base64.b64encode(out.getvalue()).decode(),
            "message": "Sprawdź rozpoznany TxID przed zapytaniem do sieci. Obraz przetworzono lokalnie i usunięto plik tymczasowy.",
        }
    finally:
        if name:
            Path(name).unlink(missing_ok=True)
