"""Clinical AI guardrails for MCP clients."""

from .deid import POLICY_VERSION, deidentify_dicom, deidentify_text
from .injection import check_prompt_injection
from .policy import evaluate_clinical_payload

__all__ = [
    "POLICY_VERSION",
    "deidentify_text",
    "deidentify_dicom",
    "check_prompt_injection",
    "evaluate_clinical_payload",
]

__version__ = "0.1.0"
