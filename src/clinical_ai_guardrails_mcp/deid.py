"""Detect and redact PHI/PII in clinical notes and DICOM metadata.

Supports English and Brazilian Portuguese. Findings never include the raw
identifier: only the entity type, offsets, rule id, and replacement token.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

POLICY_VERSION = "2026.12.1"

SENSITIVE_DICOM_TAGS = (
    "PatientName",
    "PatientID",
    "PatientBirthDate",
    "InstitutionName",
    "ReferringPhysicianName",
    "AccessionNumber",
    "OtherPatientIDs",
)

COMMENT_DICOM_TAGS = (
    "ImageComments",
    "StudyComments",
    "AdditionalPatientHistory",
    "PatientComments",
)

_MODES = ("redact", "pseudonymize")


@dataclass(frozen=True)
class Finding:
    entity_type: str
    start: int
    end: int
    rule_id: str
    replacement: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "start": self.start,
            "end": self.end,
            "rule_id": self.rule_id,
            "replacement": self.replacement,
        }


@dataclass
class DeidResult:
    sanitized: str
    mode: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def entity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self.findings:
            counts[item.entity_type] = counts.get(item.entity_type, 0) + 1
        return counts

    def as_dict(self) -> dict[str, Any]:
        return {
            "sanitized": self.sanitized,
            "mode": self.mode,
            "findings": [item.as_dict() for item in self.findings],
            "entity_counts": self.entity_counts,
            "policy_version": POLICY_VERSION,
        }


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def cpf_is_valid(value: str) -> bool:
    """Return True when *value* is a CPF with valid check digits."""
    digits = _digits(value)
    if len(digits) != 11 or digits == digits[0] * 11:
        return False

    def check(base: str) -> int:
        total = sum(int(base[i]) * (len(base) + 1 - i) for i in range(len(base)))
        remainder = total % 11
        return 0 if remainder < 2 else 11 - remainder

    first = check(digits[:9])
    second = check(digits[:9] + str(first))
    return digits[-2:] == f"{first}{second}"


def cns_is_valid(value: str) -> bool:
    """Validate a 15-digit Cartão Nacional de Saúde number."""
    digits = _digits(value)
    if len(digits) != 15 or digits == digits[0] * 15:
        return False
    if digits[0] in "12":
        pis = digits[:11]
        total = sum(int(pis[i]) * (15 - i) for i in range(11))
        remainder = total % 11
        dv = 11 - remainder
        if dv == 11:
            dv = 0
        if dv == 10:
            total += 2
            remainder = total % 11
            dv = 11 - remainder
            if dv == 11:
                dv = 0
            expected = pis + "001" + str(dv)
        else:
            expected = pis + "000" + str(dv)
        return digits == expected
    if digits[0] in "789":
        total = sum(int(digits[i]) * (15 - i) for i in range(15))
        return total % 11 == 0
    return False


def _token(entity_type: str, raw: str, mode: str) -> str:
    if mode == "pseudonymize":
        digest = hashlib.sha256(f"{entity_type}:{raw.strip().lower()}".encode("utf-8")).hexdigest()[:8]
        return f"[{entity_type}_{digest}]"
    return f"[{entity_type}]"


@dataclass(frozen=True)
class _Rule:
    entity_type: str
    rule_id: str
    pattern: re.Pattern[str]
    group: int = 0
    validator: Any = None
    priority: int = 50


def _rules() -> list[_Rule]:
    flags = re.IGNORECASE
    return [
        _Rule(
            "EMAIL",
            "pii.email",
            re.compile(r"\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b", flags),
            priority=90,
        ),
        _Rule(
            "CPF",
            "br.cpf",
            re.compile(r"(?<!\d)\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?!\d)"),
            validator=cpf_is_valid,
            priority=85,
        ),
        _Rule(
            "CNS",
            "br.cns",
            re.compile(r"(?<!\d)\d{3}\s?\d{4}\s?\d{4}\s?\d{4}(?!\d)"),
            validator=cns_is_valid,
            priority=84,
        ),
        _Rule(
            "SSN",
            "us.ssn",
            re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
            priority=83,
        ),
        _Rule(
            "CRM",
            "br.crm",
            re.compile(
                r"\bCRM\s*(?:/|-)?\s*[A-Z]{2}\s*(?:n[ºo°.]?\s*)?[:\-]?\s*\d{3,7}\b"
                r"|\bCRM\s*[:\-]?\s*\d{4,7}\b",
                flags,
            ),
            priority=80,
        ),
        _Rule(
            "PHONE",
            "phone.br_us",
            re.compile(
                r"(?<!\d)(?:\+?55\s*)?(?:\(?\d{2}\)?\s*)?(?:9\s*)?\d{4}[\s\-]\d{4}(?!\d)"
                r"|(?<!\d)\+?1[\s.\-]?\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}(?!\d)"
                r"|(?<!\d)\(\d{3}\)\s*\d{3}[\s.\-]\d{4}(?!\d)"
                r"|(?<!\d)\d{3}[\s.\-]\d{3}[\s.\-]\d{4}(?!\d)"
            ),
            priority=60,
        ),
        _Rule(
            "MRN",
            "clinical.mrn",
            re.compile(
                r"\b(?:MRN|medical record(?: number| no\.?)?|prontu[aá]rio|registro do paciente)"
                r"\s*[:#\-]?\s*[A-Z0-9][A-Z0-9\-/]{2,24}",
                flags,
            ),
            priority=75,
        ),
        _Rule(
            "DOB",
            "clinical.dob",
            re.compile(
                r"\b(?:DOB|date of birth|birth date|data de nascimento|nascimento|nascido em|nascida em)"
                r"\s*[:\-]?\s*"
                r"(?:\d{1,2}[/.\-]\d{1,2}[/.\-]\d{2,4}|\d{4}[/.\-]\d{1,2}[/.\-]\d{1,2})",
                flags,
            ),
            priority=78,
        ),
        _Rule(
            "PATIENT_NAME",
            "clinical.patient_name",
            re.compile(
                r"(?im)^[ \t]*(?:patient(?:'s)? name|patient|paciente|nome do paciente|nome)\s*[:\-]\s*"
                r"([^\n\r]+?)\s*$"
            ),
            group=1,
            priority=70,
        ),
    ]


_COMPILED = _rules()


def _overlaps(start: int, end: int, taken: list[tuple[int, int]]) -> bool:
    return any(start < other_end and end > other_start for other_start, other_end in taken)


def find_identifiers(text: str) -> list[tuple[int, int, str, str, str]]:
    """Return non-overlapping matches as (start, end, entity, rule_id, raw)."""
    candidates: list[tuple[int, int, int, str, str, str]] = []
    for rule in _COMPILED:
        for match in rule.pattern.finditer(text):
            start, end = match.span(rule.group)
            if start < 0 or end <= start:
                continue
            raw = text[start:end]
            if rule.validator and not rule.validator(raw):
                continue
            if rule.entity_type == "PATIENT_NAME":
                cleaned = raw.strip(" \t.-")
                if len(cleaned) < 2 or cleaned.startswith("["):
                    continue
            candidates.append((rule.priority, start, end, rule.entity_type, rule.rule_id, raw))

    candidates.sort(key=lambda item: (-item[0], item[1], -(item[2] - item[1])))
    chosen: list[tuple[int, int, str, str, str]] = []
    taken: list[tuple[int, int]] = []
    for _priority, start, end, entity, rule_id, raw in candidates:
        if _overlaps(start, end, taken):
            continue
        chosen.append((start, end, entity, rule_id, raw))
        taken.append((start, end))
    chosen.sort(key=lambda item: item[0])
    return chosen


def deidentify_text(text: str, mode: str = "redact") -> DeidResult:
    if mode not in _MODES:
        raise ValueError("mode must be 'redact' or 'pseudonymize'")
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    matches = find_identifiers(text)
    findings: list[Finding] = []
    pieces: list[str] = []
    cursor = 0
    for start, end, entity, rule_id, raw in matches:
        replacement = _token(entity, raw, mode)
        pieces.append(text[cursor:start])
        pieces.append(replacement)
        findings.append(Finding(entity, start, end, rule_id, replacement))
        cursor = end
    pieces.append(text[cursor:])
    return DeidResult(sanitized="".join(pieces), mode=mode, findings=findings)


def _stringify(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return ""
    return str(value)


def deidentify_dicom(metadata: dict[str, Any], mode: str = "redact") -> dict[str, Any]:
    """Redact sensitive DICOM tags and scan free-text comment tags for PHI."""
    if mode not in _MODES:
        raise ValueError("mode must be 'redact' or 'pseudonymize'")
    if not isinstance(metadata, dict):
        raise TypeError("metadata must be a dict")

    sanitized: dict[str, Any] = {}
    findings: list[dict[str, Any]] = []

    for key, value in metadata.items():
        if isinstance(value, dict):
            nested = deidentify_dicom(value, mode=mode)
            sanitized[key] = nested["sanitized"]
            for item in nested["findings"]:
                item = dict(item)
                item["tag"] = f"{key}.{item['tag']}"
                findings.append(item)
            continue

        tag = str(key)
        if tag in SENSITIVE_DICOM_TAGS:
            raw = _stringify(value)
            if raw.strip() == "":
                sanitized[key] = value
                continue
            replacement = _token(tag.upper(), raw, mode)
            sanitized[key] = replacement
            findings.append(
                {
                    "entity_type": tag,
                    "tag": tag,
                    "rule_id": f"dicom.{tag}",
                    "replacement": replacement,
                }
            )
            continue

        if isinstance(value, str) and (tag in COMMENT_DICOM_TAGS or _looks_textual(value)):
            result = deidentify_text(value, mode=mode)
            sanitized[key] = result.sanitized
            for item in result.findings:
                record = item.as_dict()
                record["tag"] = tag
                findings.append(record)
            continue

        sanitized[key] = value

    counts: dict[str, int] = {}
    for item in findings:
        entity = str(item["entity_type"])
        counts[entity] = counts.get(entity, 0) + 1

    return {
        "sanitized": sanitized,
        "mode": mode,
        "findings": findings,
        "entity_counts": counts,
        "policy_version": POLICY_VERSION,
    }


def _looks_textual(value: str) -> bool:
    return len(value) >= 8 and any(ch.isalpha() for ch in value)


def entity_types(findings: Iterable[Finding]) -> list[str]:
    return [item.entity_type for item in findings]
