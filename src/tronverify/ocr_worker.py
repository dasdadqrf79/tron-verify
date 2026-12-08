"""Isolated Windows OCR worker; the parent enforces a timeout and removes the image."""

import asyncio
import json
import sys


async def recognize(path):
    from PIL import Image
    from winrt.windows.storage.streams import DataWriter
    from winrt.windows.graphics.imaging import SoftwareBitmap, BitmapPixelFormat, BitmapAlphaMode
    from winrt.windows.media.ocr import OcrEngine
    from winrt.windows.globalization import Language

    languages = [l.language_tag for l in OcrEngine.available_recognizer_languages]
    engine = (
        OcrEngine.try_create_from_language(Language("en-US"))
        if "en-US" in languages
        else OcrEngine.try_create_from_user_profile_languages()
    )
    if engine is None:
        raise RuntimeError("No Windows OCR language is installed")
    image = Image.open(path).convert("RGBA")
    writer = DataWriter()
    writer.write_bytes(image.tobytes("raw", "BGRA"))
    buffer = writer.detach_buffer()
    bitmap = SoftwareBitmap(BitmapPixelFormat.BGRA8, image.width, image.height, BitmapAlphaMode.IGNORE)
    try:
        bitmap.copy_from_buffer(buffer)
        result = await engine.recognize_async(bitmap)
        return {
            "text": "\n".join(line.text for line in result.lines),
            "engine": "Windows.Media.Ocr / PyWinRT",
            "language": engine.recognizer_language.language_tag,
        }
    finally:
        bitmap.close()
        writer.close()


if __name__ == "__main__":
    print(json.dumps(asyncio.run(recognize(sys.argv[1])), ensure_ascii=True))
