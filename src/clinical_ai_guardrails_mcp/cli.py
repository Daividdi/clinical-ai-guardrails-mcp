"""Command-line entry point for local checks and the MCP stdio server."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .deid import deidentify_dicom, deidentify_text
from .injection import check_prompt_injection
from .policy import evaluate_clinical_payload
from .server import serve


def _read_text(path: str | None) -> str:
    if path:
        return Path(path).read_text(encoding="utf-8")
    return sys.stdin.read()


def _read_json(path: str | None) -> Any:
    raw = _read_text(path)
    return json.loads(raw)


def _dump(payload: Any) -> None:
    json.dump(payload, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clinical-guardrails-mcp",
        description="De-identify clinical text and DICOM metadata, and check prompt injection.",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("serve", help="Run the MCP server on stdio.")

    text_cmd = sub.add_parser("sanitize-text", help="Sanitize a clinical note.")
    text_cmd.add_argument("path", nargs="?", help="Text file. Reads stdin when omitted.")
    text_cmd.add_argument("--mode", choices=["redact", "pseudonymize"], default="redact")

    dicom_cmd = sub.add_parser("sanitize-dicom", help="Sanitize DICOM metadata JSON.")
    dicom_cmd.add_argument("path", nargs="?", help="JSON file. Reads stdin when omitted.")
    dicom_cmd.add_argument("--mode", choices=["redact", "pseudonymize"], default="redact")

    inj = sub.add_parser("check-injection", help="Check text for prompt injection.")
    inj.add_argument("path", nargs="?", help="Text file. Reads stdin when omitted.")

    evaluate = sub.add_parser("evaluate", help="Evaluate a clinical note and optional DICOM JSON.")
    evaluate.add_argument("--text", help="Clinical note file.")
    evaluate.add_argument("--dicom", help="DICOM metadata JSON file.")
    evaluate.add_argument("--mode", choices=["redact", "pseudonymize"], default="redact")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "serve"
    try:
        if command == "serve":
            serve()
            return 0
        if command == "sanitize-text":
            _dump(deidentify_text(_read_text(args.path), mode=args.mode).as_dict())
            return 0
        if command == "sanitize-dicom":
            payload = _read_json(args.path)
            if not isinstance(payload, dict):
                raise ValueError("DICOM metadata must be a JSON object")
            _dump(deidentify_dicom(payload, mode=args.mode))
            return 0
        if command == "check-injection":
            _dump(check_prompt_injection(_read_text(args.path)))
            return 0
        if command == "evaluate":
            text = Path(args.text).read_text(encoding="utf-8") if args.text else None
            dicom = None
            if args.dicom:
                dicom = json.loads(Path(args.dicom).read_text(encoding="utf-8"))
            if text is None and dicom is None and not sys.stdin.isatty():
                text = sys.stdin.read()
            _dump(evaluate_clinical_payload(text=text, dicom=dicom, mode=args.mode))
            return 0
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
