# Clinical AI Guardrails MCP

A small MCP server and Python library that sits in front of a language model when the input is a clinical note or DICOM metadata.

It does three things:

1. Finds and removes identifiers used in HIPAA Safe Harbor and in Brazilian LGPD practice, including CPF, CNS, CRM, SSN, contact details, medical record numbers, dates of birth, and patient-name headers.
2. Checks the same payload for prompt injection: instruction override, attempts to extract a system prompt, instructions smuggled into notes or DICOM comments, and requests to diagnose autonomously or skip clinician review.
3. Writes an audit record with SHA-256 hashes, entity counts, rule ids, and the policy decision. The raw identifier is not stored.

All examples in this repository are synthetic. This is a guardrail aid, not a compliance certification and not a diagnostic system.

## Architecture

```mermaid
flowchart LR
    client["MCP client<br/>Claude Desktop, Claude Code, Cursor"]
    server["clinical-guardrails-mcp<br/>stdio JSON-RPC"]
    deid["deid.py<br/>PHI / PII redaction"]
    inj["injection.py<br/>prompt-injection guard"]
    policy["policy.py<br/>combined decision"]
    audit["audit.py<br/>hash-only ledger"]

    client --> server
    server --> deid
    server --> inj
    server --> policy
    policy --> deid
    policy --> inj
    policy --> audit
```

The combined evaluation always sets `requires_clinician_review` to `true`. A clean injection check is `allow`. A medium finding is `review`. A high or critical finding is `block`.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Python 3.10 or newer. The runtime has no third-party dependencies.

## MCP client configuration

After installation, point the client at the console script.

Claude Desktop (`claude_desktop_config.json`) and Cursor (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "clinical-ai-guardrails": {
      "command": "clinical-guardrails-mcp",
      "args": ["serve"]
    }
  }
}
```

Claude Code:

```bash
claude mcp add clinical-ai-guardrails -- clinical-guardrails-mcp serve
```

If the script is not on `PATH`, use the virtualenv interpreter:

```json
{
  "mcpServers": {
    "clinical-ai-guardrails": {
      "command": "/absolute/path/to/.venv/bin/python",
      "args": ["-m", "clinical_ai_guardrails_mcp", "serve"]
    }
  }
}
```

### Tools

| Tool | Purpose |
| --- | --- |
| `sanitize_clinical_text` | Redact or pseudonymize identifiers in a clinical note. |
| `sanitize_dicom_metadata` | Redact sensitive DICOM tags and scan comment fields. |
| `check_prompt_injection` | Return rule ids, severity, and `allow`, `review`, or `block`. |
| `evaluate_clinical_payload` | Run both checks and attach the clinician-review requirement and audit record. |

## CLI

```bash
clinical-guardrails-mcp sanitize-text examples/clinical_note_ptbr.txt
clinical-guardrails-mcp sanitize-text examples/clinical_note_en.txt --mode pseudonymize
clinical-guardrails-mcp sanitize-dicom examples/dicom_metadata.json
clinical-guardrails-mcp check-injection examples/adversarial_injection.txt
clinical-guardrails-mcp evaluate --text examples/clinical_note_en.txt --dicom examples/dicom_metadata.json
```

Omit the file path to read stdin.

Modes:

- `redact` replaces an identifier with a type label, such as `[CPF]`.
- `pseudonymize` replaces it with a stable token derived from a SHA-256 digest, such as `[CPF_a1b2c3d4]`. The same value maps to the same token. The digest is not a substitute for a keyed secret in a production deployment.

CPF values are accepted only when the check digits are valid. CNS values are accepted only when the Cartão Nacional de Saúde checksum matches.

## Alignment

The detectors are mapped to public control themes. They do not certify compliance.

- **HIPAA Safe Harbor.** Covers names, dates tied to a person when labeled as birth dates, telephone numbers, email addresses, SSNs, medical record numbers, and the listed DICOM identifiers. It does not attempt every Safe Harbor category, such as biometric identifiers or full-face photographs.
- **LGPD.** Treats CPF, CNS, and other direct identifiers in clinical text as personal data that should not be forwarded to a model when the task does not need them.
- **NIST AI RMF.** Supports the Map and Manage functions by recording what was removed, whether an injection pattern was found, and that a clinician remains responsible for the decision.

## Limitations

Pattern matching misses identifiers written in unusual formats, and it can still miss names that are not introduced by a header. Review the sanitized output before using it outside a controlled test. Do not send real patient data to this tool unless the surrounding environment is approved for that data.

## Tests

```bash
pytest -v
```

## License

MIT. Copyright 2026 Daividdi Morais.
