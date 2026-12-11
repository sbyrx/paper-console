import io
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("pymupdf")

from PIL import Image

from app import cups_printing
from app.config import PRINTER_WIDTH
from app.modules import print_webhook
from scripts.cups import pc1_cups
from testing.render_all_prints import CapturePrinter

IMAGE_REFERENCE = re.compile(r"!\[[^\]]*\]\((data:image/[^)]+)\)")

SAMPLE_PDF = Path(__file__).parent / "fixtures" / "chocolate_chip_recipe.pdf"
PREVIEW_JPEG = (
    Path(__file__).parent
    / "artifacts"
    / "debug"
    / "chocolate_chip_recipe_pymupdf.jpg"
)


def _save_rendered_jpeg(printer: CapturePrinter, output_path: Path) -> None:
    if not printer.captured_bitmaps:
        raise AssertionError("Receipt renderer did not produce a printer bitmap.")

    pages = [bitmap.rotate(180) for bitmap in printer.captured_bitmaps]
    width = max(page.width for page in pages)
    height = sum(page.height for page in pages)
    receipt = Image.new("1", (width, height), 1)
    y = 0
    for page in pages:
        receipt.paste(page, ((width - page.width) // 2, y))
        y += page.height

    output_path.parent.mkdir(parents=True, exist_ok=True)
    receipt.convert("L").save(output_path, format="JPEG", quality=92)


def test_sample_pdf_flows_through_cups_and_renders_embedded_images(monkeypatch):
    poppler_calls = []

    def fake_poppler(command, _description):
        poppler_calls.append(command[0])
        if command[0] == "pdfinfo":
            return SimpleNamespace(stdout=b"Pages: 3\n")
        if command[0] == "pdftotext":
            return SimpleNamespace(stdout=b"Chocolate chip cookies\n")
        if command[0] == "pdfimages":
            return SimpleNamespace(
                stdout=(
                    b"page num type width height\n"
                    b"1 0 image 600 400 rgb 3 8 jpeg no 5 0 300 300 12K 2%\n"
                    b"2 0 image 600 400 rgb 3 8 jpeg no 6 0 300 300 12K 2%\n"
                )
            )
        raise AssertionError(f"Unexpected Poppler command: {command}")

    monkeypatch.setattr(pc1_cups, "_run_poppler", fake_poppler)
    markdown = pc1_cups.pdf_to_markdown(SAMPLE_PDF.read_bytes(), "COMPUTER PRINT")
    markdown_text = markdown.decode("utf-8")

    assert poppler_calls == ["pdfinfo", "pdftotext", "pdfimages"]
    assert "Ingredients" in markdown_text
    assert "Instructions" in markdown_text
    assert len(IMAGE_REFERENCE.findall(markdown_text)) == 2

    printer = CapturePrinter(width=PRINTER_WIDTH)
    printer.reset_buffer(max_lines=2000)
    printed_images = []
    original_print_image = printer.print_image

    def capture_image(image):
        printed_images.append(image.size)
        original_print_image(image)

    monkeypatch.setattr(printer, "print_image", capture_image)
    result = cups_printing.print_markdown_job(printer, markdown_text, 2000)
    printer.flush_buffer()

    assert result["status"] == "printed"
    assert len(printed_images) == 2
    _save_rendered_jpeg(printer, PREVIEW_JPEG)

    with Image.open(PREVIEW_JPEG) as preview:
        assert preview.format == "JPEG"
        assert preview.width == print_webhook.INCOMING_WEBHOOK_MAX_WIDTH_DOTS
        assert preview.height > 0
