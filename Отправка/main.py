from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.config import DEFAULT_OUTPUT_DIR, OutputDirs, ensure_output_dirs
from src.models import FileRecord, ProcessingStats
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


@dataclass
class FileProcessingOutcome:
    stats_bucket: str
    log_stage: str
    log_status: str
    log_message: str
    report_row: dict[str, Any] | None = None


def default_worker_count() -> int:
    return max(1, min(4, os.cpu_count() or 1))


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
    parser.add_argument(
        "--workers",
        type=int,
        default=default_worker_count(),
        help="Number of files to process in parallel. Use 1 for sequential processing.",
    )
    return parser.parse_args()


def process_file(record: FileRecord, dirs: OutputDirs, use_ocr: bool, max_rows: int) -> FileProcessingOutcome:
    try:
        extraction = extract_text(record, use_ocr=use_ocr, max_rows=max_rows)
        if extraction.status == "skipped":
            return FileProcessingOutcome(
                stats_bucket="skipped",
                log_stage="text_extraction",
                log_status="skipped",
                log_message="; ".join(extraction.warnings),
            )
        if extraction.status == "error":
            return FileProcessingOutcome(
                stats_bucket="error",
                log_stage="text_extraction",
                log_status="error",
                log_message="; ".join(extraction.warnings),
            )

        text_path = write_extracted_text(dirs.extracted_texts, record, extraction.text)
        pii_result = detect_pii(record, extraction.text, extraction.metadata)
        table_analysis = analyze_table_file(record, max_rows=max_rows)
        if table_analysis:
            pii_result.metadata["table_analysis"] = table_analysis
        findings_path = write_pii_findings(dirs.pii_findings, record, pii_result)
        doc_type = detect_document_type(record, extraction.text, extraction.metadata, pii_result)
        risk = classify_risk(record, extraction.text, extraction.metadata, pii_result, doc_type)

        report_row = None
        if risk.include_in_report:
            report_row = {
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

        return FileProcessingOutcome(
            stats_bucket="processed",
            log_stage="pipeline",
            log_status="ok",
            log_message=f"risk={risk.level}; score={risk.score}",
            report_row=report_row,
        )
    except Exception as exc:
        return FileProcessingOutcome(
            stats_bucket="error",
            log_stage="pipeline",
            log_status="error",
            log_message=repr(exc),
        )


def report_rows_in_scan_order(report_rows_by_index: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    return [report_rows_by_index[index] for index in sorted(report_rows_by_index)]


def apply_outcome(
    *,
    index: int,
    record: FileRecord,
    outcome: FileProcessingOutcome,
    logger: JsonlLogger,
    stats: ProcessingStats,
    report_rows_by_index: dict[int, dict[str, Any]],
) -> bool:
    if outcome.stats_bucket == "processed":
        stats.processed_files += 1
    elif outcome.stats_bucket == "skipped":
        stats.skipped_files += 1
    else:
        stats.error_files += 1

    if outcome.report_row:
        report_rows_by_index[index] = outcome.report_row

    logger.write(record.path, outcome.log_stage, outcome.log_status, outcome.log_message)
    return bool(outcome.report_row)


def process_records_sequentially(
    *,
    records: list[tuple[int, FileRecord]],
    dirs: OutputDirs,
    use_ocr: bool,
    max_rows: int,
    logger: JsonlLogger,
    stats: ProcessingStats,
    report_rows_by_index: dict[int, dict[str, Any]],
    handled_files: int,
) -> int:
    for index, record in records:
        handled_files += 1
        outcome = process_file(record, dirs, use_ocr=use_ocr, max_rows=max_rows)
        should_flush_report = apply_outcome(
            index=index,
            record=record,
            outcome=outcome,
            logger=logger,
            stats=stats,
            report_rows_by_index=report_rows_by_index,
        )
        if should_flush_report or handled_files % REPORT_FLUSH_EVERY_FILES == 0:
            write_reports(dirs.reports, report_rows_in_scan_order(report_rows_by_index), stats)
    return handled_files


def main() -> int:
    args = parse_args()
    input_dir = Path(args.input_dir).expanduser().resolve()
    output_dir = Path(args.output_dir).expanduser().resolve()
    workers = max(1, args.workers)

    if not input_dir.exists() or not input_dir.is_dir():
        print(f"Input directory does not exist or is not a directory: {input_dir}", file=sys.stderr)
        return 2

    dirs = ensure_output_dirs(output_dir)
    logger = JsonlLogger(dirs.logs / "processing_log.jsonl")
    stats = ProcessingStats()
    report_rows_by_index: dict[int, dict[str, Any]] = {}

    records = scan_files(input_dir, args.max_file_size_mb)
    stats.total_files = len(records)
    write_reports(dirs.reports, report_rows_in_scan_order(report_rows_by_index), stats)

    try:
        pending_records: list[tuple[int, FileRecord]] = []
        handled_files = 0
        for index, record in enumerate(records):
            if record.status == "skipped":
                handled_files += 1
                stats.skipped_files += 1
                logger.write(record.path, "scan", "skipped", record.error or "Skipped by scanner")
                if handled_files % REPORT_FLUSH_EVERY_FILES == 0:
                    write_reports(dirs.reports, report_rows_in_scan_order(report_rows_by_index), stats)
            else:
                pending_records.append((index, record))

        if workers == 1 or len(pending_records) <= 1:
            handled_files = process_records_sequentially(
                records=pending_records,
                dirs=dirs,
                use_ocr=args.ocr,
                max_rows=args.max_rows,
                logger=logger,
                stats=stats,
                report_rows_by_index=report_rows_by_index,
                handled_files=handled_files,
            )
        else:
            max_workers = min(workers, len(pending_records))
            completed_indexes: set[int] = set()
            retry_records: list[tuple[int, FileRecord]] = []
            with ProcessPoolExecutor(max_workers=max_workers) as executor:
                futures = {
                    executor.submit(process_file, record, dirs, args.ocr, args.max_rows): (index, record)
                    for index, record in pending_records
                }
                for future in as_completed(futures):
                    index, record = futures[future]
                    if index in completed_indexes:
                        continue
                    try:
                        outcome = future.result()
                    except BrokenProcessPool as exc:
                        logger.write(record.path, "pipeline", "retry", f"process pool failed; retrying remaining files sequentially: {exc!r}")
                        retry_records = [
                            item
                            for item in pending_records
                            if item[0] not in completed_indexes
                        ]
                        for pending_future in futures:
                            pending_future.cancel()
                        break
                    except Exception as exc:
                        outcome = FileProcessingOutcome(
                            stats_bucket="error",
                            log_stage="pipeline",
                            log_status="error",
                            log_message=repr(exc),
                        )
                    handled_files += 1
                    completed_indexes.add(index)
                    should_flush_report = apply_outcome(
                        index=index,
                        record=record,
                        outcome=outcome,
                        logger=logger,
                        stats=stats,
                        report_rows_by_index=report_rows_by_index,
                    )
                    if should_flush_report or handled_files % REPORT_FLUSH_EVERY_FILES == 0:
                        write_reports(dirs.reports, report_rows_in_scan_order(report_rows_by_index), stats)
            if retry_records:
                handled_files = process_records_sequentially(
                    records=retry_records,
                    dirs=dirs,
                    use_ocr=args.ocr,
                    max_rows=args.max_rows,
                    logger=logger,
                    stats=stats,
                    report_rows_by_index=report_rows_by_index,
                    handled_files=handled_files,
                )
    finally:
        write_reports(dirs.reports, report_rows_in_scan_order(report_rows_by_index), stats)

    print(f"Done. Processed: {stats.processed_files}; skipped: {stats.skipped_files}; errors: {stats.error_files}")
    print(f"Reports: {dirs.reports}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
