from __future__ import annotations

from src.config import HIGH_RISK_THRESHOLD, MEDIUM_RISK_THRESHOLD, SENSITIVE_CATEGORIES
from src.models import FileRecord, PIIResult, RiskResult
from src.pii_detection.dictionaries import BUSINESS_CONTEXT_KEYWORDS, SUSPICIOUS_PATH_KEYWORDS


CATEGORY_POINTS = {
    "passport_rf": 5,
    "bank_card": 5,
    "cvv": 5,
    "snils": 4,
    "inn": 4,
    "mrz": 4,
    "health": 4,
    "religion": 4,
    "political_views": 4,
    "nationality": 4,
    "race": 4,
    "biometric": 4,
    "address": 3,
    "birth_date": 3,
    "birth_place": 3,
    "driver_license": 4,
    "phone": 2,
    "email": 2,
    "full_name": 2,
    "bank_account": 3,
    "bik": 2,
}


def classify_risk(record: FileRecord, text: str, metadata: dict, pii_result: PIIResult, document_type: str) -> RiskResult:
    score = 0
    reasons: list[str] = []
    categories = set(pii_result.categories)
    content = f"{record.relative_path} {text}".lower()

    for category, finding in pii_result.categories.items():
        points = CATEGORY_POINTS.get(category, 1)
        score += points
        reasons.append(f"{category}: {finding.count} found (+{points})")

    if any(keyword in record.relative_path.lower() for keyword in SUSPICIOUS_PATH_KEYWORDS):
        score += 3
        reasons.append("Suspicious file or directory name (+3)")

    if metadata.get("possible_scanned_pdf") or (
        record.extension in {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".gif"} and categories & SENSITIVE_CATEGORIES
    ):
        score += 4
        reasons.append("File looks like scan/image with sensitive PII (+4)")

    if any(word in content for word in ("dump", "backup", "выгрузка", "резервная копия")):
        score += 4
        reasons.append("Dump/backup/export context (+4)")

    total_findings = sum(item.count for item in pii_result.categories.values())
    text_len = max(len(text), 1)
    if total_findings >= 10 and text_len < 20000:
        score += 3
        reasons.append("High PII density (+3)")

    table_like = record.extension in {".csv", ".xlsx", ".xls", ".parquet", ".json"}
    if table_like and len(categories & {"full_name", "passport_rf", "snils", "inn", "phone", "address", "bank_card"}) >= 3:
        score += 4
        reasons.append("Structured file contains multiple identifier categories (+4)")

    table_analysis = pii_result.metadata.get("table_analysis") or {}
    if table_analysis.get("status") == "ok":
        rows_with_pii = int(table_analysis.get("rows_with_pii") or 0)
        rows_with_sensitive = int(table_analysis.get("rows_with_sensitive_pii") or 0)
        rows_with_combo = int(table_analysis.get("rows_with_sensitive_combo") or 0)
        sensitive_columns = table_analysis.get("sensitive_columns") or []

        if rows_with_pii >= 10:
            score += 3
            reasons.append(f"Table has {rows_with_pii} rows with PII (+3)")
        if rows_with_sensitive >= 3:
            score += 4
            reasons.append(f"Table has {rows_with_sensitive} rows with sensitive PII (+4)")
        if rows_with_combo:
            score += 5
            reasons.append(f"Table has {rows_with_combo} rows with sensitive PII combinations (+5)")
        if len(sensitive_columns) >= 3:
            score += 3
            reasons.append("Table has multiple PII-bearing columns (+3)")

    business_hits = [keyword for keyword in BUSINESS_CONTEXT_KEYWORDS if keyword in content]
    if business_hits and not (categories & {"bank_card", "cvv", "mrz", "health", "biometric"}):
        score -= 4
        reasons.append("Formal business context (-4)")

    if document_type in {"счет", "акт", "накладная", "договор", "приказ"} and categories <= {"full_name", "phone", "email", "address", "inn", "bik", "bank_account"}:
        score -= 3
        reasons.append("Likely legitimate business document (-3)")

    if score >= HIGH_RISK_THRESHOLD:
        level = "high"
    elif score >= MEDIUM_RISK_THRESHOLD:
        level = "medium"
    else:
        level = "low"

    has_sensitive = bool(categories & SENSITIVE_CATEGORIES)
    table_has_sensitive_combo = (pii_result.metadata.get("table_analysis") or {}).get("rows_with_sensitive_combo", 0) > 0
    suspicious_combo = len(categories & {"full_name", "phone", "email", "address", "birth_date"}) >= 3 and score >= MEDIUM_RISK_THRESHOLD
    has_sensitive = has_sensitive or table_has_sensitive_combo
    include = level in {"medium", "high"} and (has_sensitive or suspicious_combo)
    recommendation = build_recommendation(level, has_sensitive)
    return RiskResult(score=max(score, 0), level=level, include_in_report=include, reasons=reasons, recommendation=recommendation)


def build_recommendation(level: str, has_sensitive: bool) -> str:
    if level == "high" and has_sensitive:
        return "Ручная проверка в первую очередь; при подтверждении перенести в защищенный контур или удалить при отсутствии основания хранения."
    if level == "medium":
        return "Ручная проверка; уточнить основание хранения и необходимость маскирования или переноса."
    return "Не включать в приоритетный отчет; хранить только технические признаки анализа."
