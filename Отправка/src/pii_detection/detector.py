from __future__ import annotations

import hashlib
import re
from typing import Iterable

from src.models import CategoryFinding, FileRecord, PIIResult
from src.pii_detection.dictionaries import KEYWORDS
from src.pii_detection.name_filters import filter_full_name_matches
from src.pii_detection.patterns import BIRTH_DATE_CONTEXT_PATTERNS, PASSPORT_CONTEXT_PATTERNS, PATTERNS
from src.pii_detection.validators import luhn_check, validate_inn, validate_snils


def detect_pii(record: FileRecord, text: str, extraction_metadata: dict) -> PIIResult:
    result = PIIResult(
        file_path=str(record.path),
        relative_path=record.relative_path,
        file_format=record.extension,
        metadata={"extraction": extraction_metadata},
    )
    haystack = text or ""
    path_text = f"{record.relative_path} {record.path.name}"
    unique_full_names: set[str] = set()

    for category, pattern in PATTERNS.items():
        matches = [match.group(0) for match in pattern.finditer(haystack)]
        if category == "bank_card":
            matches = [item for item in matches if luhn_check(item)]
        elif category == "snils":
            valid = [item for item in matches if validate_snils(item)]
            add_validation_stats(result, "snils", len(matches), len(valid))
            matches = valid
        elif category == "inn":
            valid = [item for item in matches if validate_inn(item)]
            add_validation_stats(result, "inn", len(matches), len(valid))
            matches = valid
        elif category == "full_name":
            matches = filter_full_name_matches(matches)
            unique_full_names.update(normalize_person_name(item) for item in matches)
        add_matches(result, category, matches)

    passport_matches = find_contextual_passports(haystack)
    if passport_matches:
        add_matches(result, "passport_rf", passport_matches)
        result.metadata["passport_context_detected"] = True

    birth_date_matches = find_contextual_birth_dates(haystack)
    if birth_date_matches:
        add_matches(result, "birth_date", birth_date_matches)

    lower_text = haystack.lower()
    lower_path = path_text.lower()
    for category, keywords in KEYWORDS.items():
        count = 0
        samples = []
        for keyword in keywords:
            occurrences = lower_text.count(keyword.lower()) + lower_path.count(keyword.lower())
            if occurrences:
                count += occurrences
                samples.append(keyword)
        if count:
            add_matches(result, category, samples, count_override=count)

    result.features = build_pii_features(result, haystack, unique_full_names)
    return result


def find_contextual_passports(text: str) -> list[str]:
    matches: list[str] = []
    for pattern in PASSPORT_CONTEXT_PATTERNS:
        for match in pattern.finditer(text):
            series = re.sub(r"\D+", "", match.group(1))
            number = re.sub(r"\D+", "", match.group(2))
            if len(series) == 4 and len(number) == 6:
                matches.append(f"{series} {number}")
    return matches


def find_contextual_birth_dates(text: str) -> list[str]:
    matches: list[str] = []
    for pattern in BIRTH_DATE_CONTEXT_PATTERNS:
        for match in pattern.finditer(text):
            matches.append(match.group(1))
    return matches


def add_validation_stats(result: PIIResult, category: str, candidates: int, valid: int) -> None:
    if candidates <= 0:
        return
    result.metadata.setdefault("validation", {})[category] = {
        "candidates": candidates,
        "valid": valid,
        "rejected": candidates - valid,
    }


def build_pii_features(result: PIIResult, text: str, unique_full_names: set[str]) -> dict[str, object]:
    categories = set(result.categories)
    total_findings = sum(item.count for item in result.categories.values())
    text_kchars = max(len(text), 1) / 1000
    identity_categories = {"passport_rf", "snils", "inn", "birth_date", "address", "phone", "email", "bank_card"}
    has_strong_id = bool(categories & {"passport_rf", "snils", "inn"})
    has_contact_or_demographic = bool(categories & {"birth_date", "address", "phone", "email"})

    return {
        "has_passport_and_snils": {"passport_rf", "snils"} <= categories,
        "has_card_and_phone": {"bank_card", "phone"} <= categories,
        "has_full_identity_bundle": (
            "full_name" in categories
            and (
                {"passport_rf", "snils"} <= categories
                or (has_strong_id and has_contact_or_demographic)
                or len(categories & identity_categories) >= 4
            )
        ),
        "unique_persons": len(unique_full_names),
        "pdn_density": round(total_findings / text_kchars, 3),
    }


def normalize_person_name(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip().lower().replace("ё", "е")


def add_matches(result: PIIResult, category: str, matches: Iterable[str], count_override: int | None = None) -> None:
    unique = []
    seen = set()
    for value in matches:
        normalized = str(value).strip()
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        unique.append(normalized)

    count = count_override if count_override is not None else len(unique)
    if count <= 0:
        return

    samples = [mask_value(category, item) for item in unique[:3]]
    existing = result.categories.get(category)
    if existing:
        merged_samples = existing.samples_masked[:]
        for sample in samples:
            if sample not in merged_samples:
                merged_samples.append(sample)
        existing.count = max(existing.count, count)
        existing.samples_masked = merged_samples[:3]
        return

    result.categories[category] = CategoryFinding(count=count, samples_masked=samples)


def mask_value(category: str, value: str) -> str:
    value = str(value).strip()
    if category in {"email"}:
        left, _, domain = value.partition("@")
        return f"{left[:2]}***@{domain}" if domain else hash_value(value)
    if category in {"phone", "passport_rf", "snils", "inn", "bank_card", "bank_account", "bik", "cvv", "birth_date"}:
        digits = re.sub(r"\D+", "", value)
        if len(digits) <= 4:
            return "*" * len(digits)
        return f"{digits[:2]}***{digits[-2:]}"
    if category == "full_name":
        parts = value.split()
        return " ".join(part[:1] + "***" for part in parts)
    if len(value) <= 4:
        return "***"
    return value[:2] + "***" + value[-1:]


def hash_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:12]
