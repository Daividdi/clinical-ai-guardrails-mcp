"""MCP stdio server using JSON-RPC 2.0.

Implements the newline-delimited MCP stdio transport, and also accepts
Content-Length framed messages. No third-party MCP SDK is required.
"""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from . import __version__
from .deid import deidentify_dicom, deidentify_text
from .injection import check_prompt_injection
from .policy import evaluate_clinical_payload

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "clinical-ai-guardrails-mcp"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "sanitize_clinical_text",
        "description": "Detect and redact or pseudonymize PHI/PII in an English or Brazilian Portuguese clinical note.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Clinical note text."},
                "mode": {
                    "type": "string",
                    "enum": ["redact", "pseudonymize"],
                    "default": "redact",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "sanitize_dicom_metadata",
        "description": "Redact sensitive DICOM metadata tags and scan comment fields for PHI/PII.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "metadata": {"type": "object", "description": "DICOM metadata as a JSON object."},
                "mode": {
                    "type": "string",
                    "enum": ["redact", "pseudonymize"],
                    "default": "redact",
                },
            },
            "required": ["metadata"],
        },
    },
    {
        "name": "check_prompt_injection",
        "description": "Check clinical text for prompt injection, exfiltration, instruction smuggling, or attempts to bypass clinician review.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "evaluate_clinical_payload",
        "description": "Run de-identification and prompt-injection checks together, and mark the payload as requiring clinician review.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "dicom": {"type": "object"},
                "mode": {
                    "type": "string",
                    "enum": ["redact", "pseudonymize"],
                    "default": "redact",
                },
            },
        },
    },
]


def _ok(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _err(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _tool_result(payload: dict[str, Any], is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "isError": is_error,
    }


def call_tool(name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
    args = arguments or {}
    mode = args.get("mode", "redact")
    if name == "sanitize_clinical_text":
        if "text" not in args:
            raise ValueError("text is required")
        return deidentify_text(args["text"], mode=mode).as_dict()
    if name == "sanitize_dicom_metadata":
        metadata = args.get("metadata", args.get("dicom"))
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be an object")
        return deidentify_dicom(metadata, mode=mode)
    if name == "check_prompt_injection":
        if "text" not in args:
            raise ValueError("text is required")
        return check_prompt_injection(args["text"])
    if name == "evaluate_clinical_payload":
        return evaluate_clinical_payload(
            text=args.get("text"),
            dicom=args.get("dicom", args.get("metadata")),
            mode=mode,
        )
    raise KeyError(name)


def handle_message(message: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(message, dict):
        return _err(None, -32600, "invalid request")
    method = message.get("method")
    request_id = message.get("id")
    is_notification = "id" not in message

    if method == "notifications/initialized" or (isinstance(method, str) and method.startswith("notifications/")):
        return None
    if is_notification and method != "initialize":
        return None

    if method == "initialize":
        params = message.get("params") or {}
        requested = params.get("protocolVersion") or PROTOCOL_VERSION
        return _ok(
            request_id,
            {
                "protocolVersion": requested if isinstance(requested, str) else PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
            },
        )
    if method == "ping":
        return _ok(request_id, {})
    if method == "tools/list":
        return _ok(request_id, {"tools": TOOLS})
    if method == "tools/call":
        params = message.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        try:
            payload = call_tool(str(name), arguments)
        except KeyError:
            return _ok(request_id, _tool_result({"error": f"unknown tool: {name}"}, is_error=True))
        except (TypeError, ValueError) as exc:
            return _ok(request_id, _tool_result({"error": str(exc)}, is_error=True))
        return _ok(request_id, _tool_result(payload))
    if is_notification:
        return None
    return _err(request_id, -32601, f"method not found: {method}")


def _read_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read one JSON-RPC message. Returns (message, framing)."""
    header = stream.readline()
    if not header:
        return None, "eof"
    if header.lower().startswith(b"content-length:"):
        length = int(header.split(b":", 1)[1].strip())
        while True:
            line = stream.readline()
            if line in (b"\r\n", b"\n", b""):
                break
        body = stream.read(length)
        return json.loads(body.decode("utf-8")), "headers"
    text = header.decode("utf-8").strip()
    if not text:
        return _read_message(stream)
    return json.loads(text), "ndjson"


def _write_message(stream: BinaryIO, message: dict[str, Any], framing: str) -> None:
    body = json.dumps(message, ensure_ascii=False).encode("utf-8")
    if framing == "headers":
        stream.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
    else:
        stream.write(body + b"\n")
    stream.flush()


def serve(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> None:
    instream = stdin or sys.stdin.buffer
    outstream = stdout or sys.stdout.buffer
    while True:
        try:
            message, framing = _read_message(instream)
        except json.JSONDecodeError:
            _write_message(outstream, _err(None, -32700, "parse error"), "ndjson")
            continue
        if framing == "eof" or message is None and framing == "eof":
            break
        if message is None:
            break
        response = handle_message(message)
        if response is not None:
            _write_message(outstream, response, framing)


def main() -> None:
    serve()
