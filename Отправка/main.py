from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.config import DEFAULT_OUTPUT_DIR, ensure_output_dirs
from src.models import ProcessingStats
from src.output.reports import write_reports
from src.output.writers import write_extracted_text, write_pii_findings
from src.pii_detection.detector import detect_pii
from src.pii_detection.table_analyzer import analyze_table_file
from src.risk.classifier import classify_risk
from src.risk.document_type import detect_document_type
from src.scanner import scan_files
from src.text_extraction.dispatcher import extract_text
from src.utils.logging import JsonlLogger


REPORT_FLUSH_EVERY_FILES = 10


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan a file storage, extract text, detect PII categories, and report high-risk files."
    )
    parser.add_argument("--input-dir", required=True, help="Directory to scan recursively.")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR), help="Directory for extracted data and reports.")
    parser.set_defaults(ocr=True)
    parser.add_argument("--ocr", dest="ocr", action="store_true", help="Enable OCR for images and scanned PDFs. Enabled by default.")
    parser.add_argument("--no-ocr", dest="ocr", action="store_false", help="Disable OCR for images and scanned PDFs.")
    parser.add_argument(
        "--max-file-size-mb",
        type=float,
        default=100.0,
        help="Skip files larger than this size. Default: 100 MB.",
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=50000,
        help="Maximum rows to read from large tabular files. Default: 50000.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    input_dir = Path(args.input_dir).expanduser().resolve()
    output_dir = Path(args.output_dir).expanduser().resolve()

    if not input_dir.exists() or not input_dir.is_dir():
        print(f"Input directory does not exist or is not a directory: {input_dir}", file=sys.stderr)
        return 2

    dirs = ensure_output_dirs(output_dir)
    logger = JsonlLogger(dirs.logs / "processing_log.jsonl")
    stats = ProcessingStats()
    report_rows = []
    write_reports(dirs.reports, report_rows, stats)

    try:
        for record in scan_files(input_dir, args.max_file_size_mb):
            stats.total_files += 1
            should_flush_report = stats.total_files % REPORT_FLUSH_EVERY_FILES == 0
            if record.status == "skipped":
                stats.skipped_files += 1
                logger.write(record.path, "scan", "skipped", record.error or "Skipped by scanner")
                if should_flush_report:
                    write_reports(dirs.reports, report_rows, stats)
                continue

            try:
                extraction = extract_text(record, use_ocr=args.ocr, max_rows=args.max_rows)
                if extraction.status == "skipped":
                    stats.skipped_files += 1
                    logger.write(record.path, "text_extraction", "skipped", "; ".join(extraction.warnings))
                    if should_flush_report:
                        write_reports(dirs.reports, report_rows, stats)
                    continue
                if extraction.status == "error":
                    stats.error_files += 1
                    logger.write(record.path, "text_extraction", "error", "; ".join(extraction.warnings))
                    if should_flush_report:
                        write_reports(dirs.reports, report_rows, stats)
                    continue

                stats.processed_files += 1
                text_path = write_extracted_text(dirs.extracted_texts, record, extraction.text)
                pii_result = detect_pii(record, extraction.text, extraction.metadata)
                table_analysis = analyze_table_file(record, max_rows=args.max_rows)
                if table_analysis:
                    pii_result.metadata["table_analysis"] = table_analysis
                findings_path = write_pii_findings(dirs.pii_findings, record, pii_result)
                doc_type = detect_document_type(record, extraction.text, extraction.metadata, pii_result)
                risk = classify_risk(record, extraction.text, extraction.metadata, pii_result, doc_type)

                if risk.include_in_report:
                    report_rows.append(
                        {
                            "path": str(record.path),
                            "relative_path": record.relative_path,
                            "file_format": record.extension,
                            "document_type": doc_type,
                            "pii_categories": sorted(pii_result.categories.keys()),
                            "finding_counts": {name: item.count for name, item in pii_result.categories.items()},
                            "features": pii_result.features,
                            "risk_level": risk.level,
                            "risk_score": risk.score,
                            "reasons": risk.reasons,
                            "recommendation": risk.recommendation,
                            "table_analysis": pii_result.metadata.get("table_analysis"),
                            "extracted_text_path": str(text_path),
                            "pii_findings_path": str(findings_path),
                        }
                    )
                    should_flush_report = True

                logger.write(record.path, "pipeline", "ok", f"risk={risk.level}; score={risk.score}")
                if should_flush_report:
                    write_reports(dirs.reports, report_rows, stats)
            except Exception as exc:
                stats.error_files += 1
                logger.write(record.path, "pipeline", "error", repr(exc))
                if should_flush_report:
                    write_reports(dirs.reports, report_rows, stats)
    finally:
        write_reports(dirs.reports, report_rows, stats)

    print(f"Done. Processed: {stats.processed_files}; skipped: {stats.skipped_files}; errors: {stats.error_files}")
    print(f"Reports: {dirs.reports}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
