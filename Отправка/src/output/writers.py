from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from src.models import FileRecord, PIIResult
from src.utils.file_id import safe_file_id


def write_extracted_text(output_dir: Path, record: FileRecord, text: str) -> Path:
    path = output_dir / f"{safe_file_id(record)}.txt"
    path.write_text(text or "", encoding="utf-8")
    return path


def write_pii_findings(output_dir: Path, record: FileRecord, pii_result: PIIResult) -> Path:
    path = output_dir / f"{safe_file_id(record)}.json"
    path.write_text(json.dumps(asdict(pii_result), ensure_ascii=False, indent=2), encoding="utf-8")
    return path
