from __future__ import annotations

from src.models import ExtractionResult, FileRecord
from src.utils.text import normalize_text, truncate_text


def extract_with_docling(record: FileRecord) -> ExtractionResult:
    try:
        from docling.document_converter import DocumentConverter
    except Exception as exc:
        return ExtractionResult("", "skipped", warnings=[f"Docling unavailable: {exc.__class__.__name__}"])

    try:
        converter = DocumentConverter()
        converted = converter.convert(str(record.path))
        document = converted.document
        text = ""
        if hasattr(document, "export_to_markdown"):
            text = document.export_to_markdown()
        elif hasattr(document, "export_to_text"):
            text = document.export_to_text()
        if not text:
            return ExtractionResult("", "skipped", metadata={"docling_used": True}, warnings=["Docling returned empty text"])
        return ExtractionResult(
            truncate_text(normalize_text(text)),
            "ok",
            metadata={"docling_used": True, "extractor": "docling"},
            warnings=[],
        )
    except Exception as exc:
        return ExtractionResult("", "skipped", metadata={"docling_used": False}, warnings=[f"Docling failed: {exc}"])
