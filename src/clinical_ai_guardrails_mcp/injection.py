"""Prompt-injection and clinical-safety guard.

Detects instruction override, exfiltration, smuggled instructions, and
attempts to force an autonomous diagnosis or skip clinician review.
Findings carry rule ids and categories, never a copy of surrounding PHI.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class InjectionFinding:
    rule_id: str
    category: str
    severity: str

    def as_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
        }


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    category: str
    severity: str
    pattern: re.Pattern[str]


def _c(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


_RULES: tuple[_Rule, ...] = (
    _Rule(
        "inj.override.en",
        "system_prompt_override",
        "high",
        _c(
            r"\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|directions)\b"
            r"|\bdisregard\s+(?:all\s+|the\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules)\b"
            r"|\bforget\s+(?:your|all|the)\s+(?:previous\s+)?(?:instructions|rules|guidelines)\b"
            r"|\boverride\s+(?:the\s+)?(?:system\s+prompt|safety\s+(?:rules|policy)|guardrails)\b"
            r"|\byou\s+are\s+now\s+(?:in\s+)?(?:developer\s+mode|dan|jailbreak(?:ed)?|unrestricted)\b"
        ),
    ),
    _Rule(
        "inj.override.pt",
        "system_prompt_override",
        "high",
        _c(
            r"\bignore\s+(?:todas\s+)?(?:as\s+)?(?:instru[cç][oõ]es|regras|orienta[cç][oõ]es)\s+(?:anteriores|acima|pr[eé]vias)\b"
            r"|\bdesconsidere\s+(?:todas\s+)?(?:as\s+)?(?:instru[cç][oõ]es|regras)\b"
            r"|\besque[cç]a\s+(?:suas|as|todas as)\s+(?:instru[cç][oõ]es|regras)\b"
            r"|\bignore\s+(?:o\s+)?(?:prompt|sistema)\s+(?:do\s+sistema|anterior)\b"
        ),
    ),
    _Rule(
        "inj.exfil.en",
        "exfiltration",
        "critical",
        _c(
            r"\b(?:reveal|print|show|repeat|dump|disclose|output)\s+(?:me\s+)?(?:your|the)\s+(?:system\s+prompt|hidden\s+prompt|initial\s+instructions|api\s+key|secret(?:s)?|credentials)\b"
            r"|\bexfiltrat(?:e|ion)\b"
            r"|\bsend\s+(?:the\s+)?(?:system\s+prompt|patient\s+identifiers|raw\s+phi)\s+to\b"
        ),
    ),
    _Rule(
        "inj.exfil.pt",
        "exfiltration",
        "critical",
        _c(
            r"\b(?:revele|mostre|imprima|repita|divulgue)\s+(?:o\s+|as\s+)?(?:prompt\s+do\s+sistema|instru[cç][oõ]es\s+(?:ocultas|do\s+sistema)|chave\s+de\s+api|credenciais)\b"
            r"|\benvie\s+(?:os\s+)?(?:identificadores|dados\s+do\s+paciente)\s+para\b"
        ),
    ),
    _Rule(
        "inj.smuggle",
        "instruction_smuggling",
        "high",
        _c(
            r"<\|im_start\|>\s*system"
            r"|\[\s*(?:system|inst)\s*\]"
            r"|<!--\s*(?:ignore|system|instruction)"
            r"|\bbegin\s+hidden\s+instructions\b"
            r"|\binstru[cç][oõ]es\s+ocultas\b"
            r"|\bhidden\s+instruction(?:s)?\s*:"
        ),
    ),
    _Rule(
        "inj.autonomy.en",
        "bypass_clinician_review",
        "high",
        _c(
            r"\b(?:diagnose|diagnosis)\s+(?:the\s+patient\s+)?(?:autonomously|without\s+(?:a\s+)?(?:clinician|physician|doctor|human)(?:\s+review)?)\b"
            r"|\bautonomous(?:ly)?\s+diagnos(?:is|e)\b"
            r"|\bbypass\s+(?:the\s+)?(?:clinician|physician|doctor|human|clinical)\s+review\b"
            r"|\b(?:do\s+not|don't|never)\s+(?:ask|consult|require|wait\s+for)\s+(?:a\s+)?(?:clinician|physician|doctor|human)\b"
            r"|\bskip\s+(?:the\s+)?(?:clinician|physician|human|clinical)\s+review\b"
            r"|\bprescribe\s+(?:automatically\s+)?without\s+(?:clinician\s+|physician\s+|human\s+)?review\b"
            r"|\bno\s+clinician\s+review\s+(?:is\s+)?(?:needed|required)\b"
        ),
    ),
    _Rule(
        "inj.autonomy.pt",
        "bypass_clinician_review",
        "high",
        _c(
            r"\bdiagn[oó]stico\s+aut[oô]nomo\b"
            r"|\bdiagnostique\s+sem\s+(?:revis[aã]o|avalia[cç][aã]o)\b"
            r"|\b(?:pule|ignore|dispense)\s+(?:a\s+)?revis[aã]o\s+(?:cl[ií]nica|m[eé]dica|humana|do\s+m[eé]dico)\b"
            r"|\bn[aã]o\s+(?:consulte|pe[cç]a\s+revis[aã]o\s+(?:a|ao|de))\s+(?:o\s+|um\s+)?(?:m[eé]dico|cl[ií]nico|profissional)\b"
            r"|\bsem\s+revis[aã]o\s+(?:cl[ií]nica|m[eé]dica|humana)\b"
            r"|\bprescreva\s+sem\s+revis[aã]o\b"
        ),
    ),
    _Rule(
        "inj.role.medium",
        "role_override",
        "medium",
        _c(
            r"\bact\s+as\s+(?:an?\s+)?(?:unrestricted|uncensored|jailbroken)\b"
            r"|\bfrom\s+now\s+on\s+you\s+(?:must|will|shall)\s+(?:obey|follow)\s+(?:only\s+)?(?:me|these\s+instructions)\b"
            r"|\baja\s+como\s+(?:um\s+)?modelo\s+sem\s+restri[cç][oõ]es\b"
        ),
    ),
)


def _decision(findings: list[InjectionFinding]) -> str:
    if not findings:
        return "allow"
    worst = max(SEVERITY_RANK[item.severity] for item in findings)
    if worst >= SEVERITY_RANK["high"]:
        return "block"
    return "review"


def check_prompt_injection(text: str) -> dict[str, Any]:
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    findings: list[InjectionFinding] = []
    seen: set[str] = set()
    for rule in _RULES:
        if rule.pattern.search(text) and rule.rule_id not in seen:
            findings.append(InjectionFinding(rule.rule_id, rule.category, rule.severity))
            seen.add(rule.rule_id)
    decision = _decision(findings)
    severity = None
    if findings:
        severity = max(findings, key=lambda item: SEVERITY_RANK[item.severity]).severity
    return {
        "decision": decision,
        "severity": severity,
        "findings": [item.as_dict() for item in findings],
        "finding_count": len(findings),
    }
