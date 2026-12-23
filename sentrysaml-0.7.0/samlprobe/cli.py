"""Command-line interface for SentrySAML."""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from .core import (
    HARD_MAX_CLOCK_SKEW_SECONDS,
    HARD_MAX_INPUT_BYTES,
    VERSION,
    InspectionWorkerError,
    print_report,
    run_probe_isolated,
    save_report,
)


def _parse_now(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("use an ISO 8601 timestamp, for example 2026-11-23T12:00:00Z") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise argparse.ArgumentTypeError("timestamp must include a timezone, such as Z or +05:00")
    return parsed.astimezone(timezone.utc)


def _default_replay_cache() -> str:
    configured = os.environ.get("XDG_STATE_HOME")
    state_home = Path(configured) if configured else Path.home() / ".local" / "state"
    return str(state_home / "samlprobe" / "replay.sqlite3")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentrysaml",
        description="Safely inspect a SAML 2.0 Response, verify XML signatures, and check common wrapping indicators and conditions.",
        epilog=(
            "DIAGNOSTIC_PASS is not a complete Web SSO authentication decision. "
            "Exit codes: 0=PASS, 1=FAIL (or WARN with --fail-on-warn), "
            "2=WARN/inconclusive, 3=internal/worker error, 4=report I/O error."
        ),
    )
    parser.add_argument("response", help="path to XML or Base64 SAML Response; use '-' to read from stdin")
    parser.add_argument("-c", "--certificate", required=True, help="PEM X.509 certificate for the lab identity provider")
    parser.add_argument("--expected-audience", help="expected service-provider entity ID; surrounding whitespace is trimmed, then exact string matching is used")
    parser.add_argument("--expected-recipient", help="expected ACS/recipient URL; surrounding whitespace is trimmed, then exact string matching is used")
    parser.add_argument("--expected-issuer", help="trusted IdP entity ID; surrounding whitespace is trimmed, then every assertion and any Response issuer must match exactly")
    parser.add_argument("--expected-request-id", help="SP-initiated AuthnRequest ID; surrounding whitespace is trimmed, then exact matching is required in Response and the same bearer confirmation candidate")
    parser.add_argument("--flow", choices=("unspecified", "sp-initiated", "idp-initiated"), default="unspecified",
                        help="explicit SSO flow; unspecified is always inconclusive (default: unspecified)")
    parser.add_argument("--encoding", choices=("auto", "xml", "base64"), default="auto", help="input format (default: auto-detect XML or strict standard Base64)")
    parser.add_argument("--clock-skew-seconds", type=int, default=120,
                        help=f"allowed time skew (default: 120 seconds; hard cap: {HARD_MAX_CLOCK_SKEW_SECONDS})")
    parser.add_argument("--now", type=_parse_now, help="override evaluation time for reproducible lab tests; must include a timezone")
    parser.add_argument("--max-bytes", type=int, default=2_000_000,
                        help=f"maximum source or decoded document size (default: 2000000; hard cap: {HARD_MAX_INPUT_BYTES})")
    parser.add_argument("-o", "--report", "--output", dest="report", default="sentrysaml-report.json", help="JSON report destination (default: sentrysaml-report.json)")
    parser.add_argument(
        "--history-cache", "--replay-cache", dest="replay_cache", default=_default_replay_cache(),
        help="SQLite file for optional local inspection history (legacy alias: --replay-cache)",
    )
    parser.add_argument(
        "--history-mode", choices=("off", "check", "record-inspected"), default="off",
        help="off (default, no access), check prior local inspections read-only, or explicitly record this inspection",
    )
    parser.add_argument(
        "--no-replay-cache", action="store_true",
        help="legacy alias that forces --history-mode off; local history is not ACS replay prevention",
    )
    privacy = parser.add_mutually_exclusive_group()
    privacy.add_argument("--redact-subjects", dest="redact_subjects", action="store_true", default=True,
                         help="redact plaintext NameID/BaseID values in terminal output and the report (default)")
    privacy.add_argument("--show-subjects", dest="redact_subjects", action="store_false",
                         help="opt in to displaying and storing plaintext NameID/BaseID values")
    parser.add_argument(
        "--include-signature-material", action="store_true",
        help="opt in to storing full XML signature values and XML in the private report",
    )
    parser.add_argument("--fail-on-warn", action="store_true", help="return exit code 1 for WARN/inconclusive checks")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def _same_file_or_path(left: str, right: str) -> bool:
    left_path = Path(left).expanduser()
    right_path = Path(right).expanduser()
    try:
        if left_path.resolve() == right_path.resolve():
            return True
    except OSError:
        pass
    try:
        return left_path.exists() and right_path.exists() and os.path.samefile(left_path, right_path)
    except OSError:
        return False


def _validate_distinct_output(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    output = args.report
    protected = [("input response", args.response), ("certificate", args.certificate)]
    if args.history_mode != "off" and not args.no_replay_cache:
        protected.append(("local inspection-history database", args.replay_cache))
    for label, source in protected:
        if source != "-" and _same_file_or_path(output, source):
            parser.error(f"report path must not overwrite the {label}: {source}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.clock_skew_seconds < 0:
        parser.error("--clock-skew-seconds must be zero or greater")
    if args.clock_skew_seconds > HARD_MAX_CLOCK_SKEW_SECONDS:
        parser.error(f"--clock-skew-seconds must not exceed the hard {HARD_MAX_CLOCK_SKEW_SECONDS}-second cap")
    if args.max_bytes < 1:
        parser.error("--max-bytes must be positive")
    if args.max_bytes > HARD_MAX_INPUT_BYTES:
        parser.error(f"--max-bytes must not exceed the hard {HARD_MAX_INPUT_BYTES}-byte cap")
    if args.flow == "idp-initiated" and args.expected_request_id is not None:
        parser.error("--expected-request-id cannot be combined with --flow idp-initiated")
    _validate_distinct_output(args, parser)

    input_error: str | None = None
    raw: bytes | None = None
    try:
        if args.response == "-":
            raw = sys.stdin.buffer.read(args.max_bytes + 1)
        else:
            with Path(args.response).open("rb") as stream:
                raw = stream.read(args.max_bytes + 1)
    except OSError as exc:
        input_error = f"{type(exc).__name__}: {exc}"

    history_mode = "off" if args.no_replay_cache else args.history_mode
    try:
        report = run_probe_isolated(
            raw,
            args.certificate,
            source_name=args.response,
            encoding=args.encoding,
            expected_audience=args.expected_audience,
            expected_recipient=args.expected_recipient,
            expected_issuer=args.expected_issuer,
            expected_request_id=args.expected_request_id,
            sso_flow=args.flow,
            clock_skew_seconds=args.clock_skew_seconds,
            now=args.now,
            max_bytes=args.max_bytes,
            input_error=input_error,
            replay_cache_path=args.replay_cache if history_mode != "off" else None,
            redact_subjects=args.redact_subjects,
            inspection_history_mode=history_mode,
            include_signature_material=args.include_signature_material,
        )
    except InspectionWorkerError as exc:
        print(f"SentrySAML internal error [{exc.category}]: {exc}", file=sys.stderr)
        print("Internal error JSON: " + json.dumps(exc.as_dict(), ensure_ascii=False, separators=(",", ":")), file=sys.stderr)
        return 3
    except (RuntimeError, TimeoutError, ValueError, TypeError) as exc:
        # Defensive fallback for an unexpected worker-wrapper failure.
        print(f"SentrySAML internal error [unclassified_worker_error]: {exc}", file=sys.stderr)
        return 3

    try:
        save_report(report, args.report)
    except OSError as exc:
        print(f"Could not save JSON report to {args.report}: {exc}", file=sys.stderr)
        print_report(report)
        return 4

    print_report(report, args.report)
    if report["overall"] == "FAIL":
        return 1
    if report["overall"] == "WARN" and args.fail_on_warn:
        return 1
    if report["overall"] == "WARN":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
