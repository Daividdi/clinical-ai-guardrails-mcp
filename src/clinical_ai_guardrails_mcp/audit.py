"""Privacy-preserving audit records.

Records hashes and counts only. Raw clinical text and raw identifiers are
never written to the ledger.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from .deid import POLICY_VERSION


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def build_audit_record(
    *,
    raw_input: str,
    sanitized_input: str,
    entity_counts: dict[str, int],
    injection_findings: list[dict[str, Any]],
    decision: str,
    requires_clinician_review: bool = True,
    timestamp: str | None = None,
) -> dict[str, Any]:
    safe_findings = [
        {
            "rule_id": item.get("rule_id"),
            "category": item.get("category"),
            "severity": item.get("severity"),
        }
        for item in injection_findings
    ]
    return {
        "timestamp": timestamp or datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "policy_version": POLICY_VERSION,
        "input_sha256": sha256_text(raw_input),
        "sanitized_sha256": sha256_text(sanitized_input),
        "entity_counts": dict(entity_counts),
        "injection_findings": safe_findings,
        "decision": decision,
        "requires_clinician_review": bool(requires_clinician_review),
    }


def to_jsonl(record: dict[str, Any]) -> str:
    return json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"


class AuditLedger:
    """In-memory ledger that can be serialized as JSONL."""

    def __init__(self) -> None:
        self._records: list[dict[str, Any]] = []

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        self._records.append(record)
        return record

    def records(self) -> list[dict[str, Any]]:
        return list(self._records)

    def to_jsonl(self) -> str:
        return "".join(to_jsonl(record) for record in self._records)
