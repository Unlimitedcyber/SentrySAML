"""Disposable, resource-limited worker for untrusted SAML documents.

The parent process communicates through bounded JSON on stdin/stdout. This is
process isolation, not an OS network namespace or a complete sandbox.
"""
from __future__ import annotations

import base64
import json
import os
import sys
from datetime import datetime
from typing import Any

MAX_REQUEST_BYTES = 24 * 1024 * 1024
MAX_RESULT_BYTES = 32 * 1024 * 1024


def _set_resource_limits() -> None:
    if os.name != "posix":
        return
    import resource

    if hasattr(resource, "RLIMIT_CORE"):
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if hasattr(resource, "RLIMIT_CPU"):
        _, hard = resource.getrlimit(resource.RLIMIT_CPU)
        soft_limit = 60 if hard < 0 else min(60, hard)
        hard_limit = 65 if hard < 0 else min(65, hard)
        resource.setrlimit(resource.RLIMIT_CPU, (soft_limit, hard_limit))
    if hasattr(resource, "RLIMIT_NOFILE"):
        _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        limit = 64 if hard < 0 else min(64, hard)
        resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
    if hasattr(resource, "RLIMIT_AS"):
        _, hard = resource.getrlimit(resource.RLIMIT_AS)
        address_space = 1536 * 1024 * 1024
        limit = address_space if hard < 0 else min(address_space, hard)
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))


def _read_request() -> dict[str, Any]:
    encoded = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(encoded) > MAX_REQUEST_BYTES:
        raise ValueError("worker request exceeded its size limit")
    value = json.loads(encoded)
    if not isinstance(value, dict):
        raise TypeError("worker request must be a JSON object")
    return value


def main() -> int:
    _set_resource_limits()
    try:
        payload = _read_request()
        raw_b64 = payload.pop("raw_b64", None)
        if raw_b64 is not None:
            if not isinstance(raw_b64, str):
                raise ValueError("raw_b64 must be a string or null")
            raw = base64.b64decode(raw_b64, validate=True)
        else:
            raw = None
        now_text = payload.get("now")
        if now_text is not None:
            if not isinstance(now_text, str):
                raise ValueError("now must be a timezone-aware ISO-8601 string")
            payload["now"] = datetime.fromisoformat(now_text.replace("Z", "+00:00"))
        from samlprobe.core import run_probe

        report = run_probe(raw, payload.pop("certificate_path", None), **payload)
        output = json.dumps(report, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(output) > MAX_RESULT_BYTES:
            raise ValueError("worker report exceeded its output size limit")
        sys.stdout.buffer.write(output)
        sys.stdout.buffer.flush()
        return 0
    except Exception as exc:  # noqa: BLE001 - worker failure is reported to its parent, never continued.
        message = f"SentrySAML inspection worker failed: {type(exc).__name__}: {exc}"
        sys.stderr.write(message[:1000] + "\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
