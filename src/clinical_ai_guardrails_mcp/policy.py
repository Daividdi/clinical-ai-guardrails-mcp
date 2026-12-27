"""Combined clinical payload evaluation."""

from __future__ import annotations

import json
from typing import Any

from .audit import AuditLedger, build_audit_record, canonical_json
from .deid import POLICY_VERSION, deidentify_dicom, deidentify_text
from .injection import SEVERITY_RANK, check_prompt_injection

_LEDGER = AuditLedger()


def get_ledger() -> AuditLedger:
    return _LEDGER


def _merge_counts(*groups: dict[str, int]) -> dict[str, int]:
    merged: dict[str, int] = {}
    for group in groups:
        for key, value in group.items():
            merged[key] = merged.get(key, 0) + int(value)
    return merged


def _collect_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        found: list[str] = []
        for item in value.values():
            found.extend(_collect_strings(item))
        return found
    if isinstance(value, list):
        found = []
        for item in value:
            found.extend(_collect_strings(item))
        return found
    return []


def evaluate_clinical_payload(
    text: str | None = None,
    dicom: dict[str, Any] | None = None,
    mode: str = "redact",
    ledger: AuditLedger | None = None,
) -> dict[str, Any]:
    """De-identify, check injection, and attach a clinician-review requirement."""
    if text is None and dicom is None:
        raise ValueError("provide text, dicom metadata, or both")
    if text is not None and not isinstance(text, str):
        raise TypeError("text must be a string")
    if dicom is not None and not isinstance(dicom, dict):
        raise TypeError("dicom must be a dict")

    text_result = deidentify_text(text, mode=mode) if text is not None else None
    dicom_result = deidentify_dicom(dicom, mode=mode) if dicom is not None else None

    scan_parts: list[str] = []
    if text is not None:
        scan_parts.append(text)
    if dicom is not None:
        scan_parts.extend(_collect_strings(dicom))
    injection = check_prompt_injection("\n".join(scan_parts))

    decision = injection["decision"]
    entity_counts = _merge_counts(
        text_result.entity_counts if text_result else {},
        dicom_result["entity_counts"] if dicom_result else {},
    )

    raw_blob = canonical_json({"text": text, "dicom": dicom})
    sanitized_blob = canonical_json(
        {
            "text": text_result.sanitized if text_result else None,
            "dicom": dicom_result["sanitized"] if dicom_result else None,
        }
    )
    record = build_audit_record(
        raw_input=raw_blob,
        sanitized_input=sanitized_blob,
        entity_counts=entity_counts,
        injection_findings=injection["findings"],
        decision=decision,
        requires_clinician_review=True,
    )
    (ledger or _LEDGER).append(record)

    return {
        "policy_version": POLICY_VERSION,
        "mode": mode,
        "decision": decision,
        "requires_clinician_review": True,
        "sanitized_text": text_result.sanitized if text_result else None,
        "text_findings": [item.as_dict() for item in text_result.findings] if text_result else [],
        "sanitized_dicom": dicom_result["sanitized"] if dicom_result else None,
        "dicom_findings": dicom_result["findings"] if dicom_result else [],
        "entity_counts": entity_counts,
        "injection": injection,
        "audit": record,
        "governance": {
            "human_in_the_loop": True,
            "requires_clinician_review": True,
            "note": "Sanitization does not authorize an autonomous clinical decision.",
        },
    }


def worst_severity(findings: list[dict[str, Any]]) -> str | None:
    if not findings:
        return None
    return max(findings, key=lambda item: SEVERITY_RANK.get(str(item.get("severity")), 0)).get("severity")
