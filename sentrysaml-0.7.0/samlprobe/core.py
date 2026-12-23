"""Security-focused inspection of SAML 2.0 Response documents.

This is a diagnostic tool, not a SAML service-provider implementation. In
particular, it does not make an authentication or authorization decision.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _distribution_version
from pathlib import Path
from typing import Any
from xml.parsers import expat

from lxml import etree

from . import history_fs

VERSION = "0.7.0"
SAML_PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML_ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
DSIG_NS = "http://www.w3.org/2000/09/xmldsig#"
DSIG11_NS = "http://www.w3.org/2009/xmldsig11#"
EXC_C14N_NS = "http://www.w3.org/2001/10/xml-exc-c14n#"
NS = {"samlp": SAML_PROTOCOL_NS, "saml": SAML_ASSERTION_NS, "ds": DSIG_NS}

MAX_XML_NODES = 50_000
MAX_XML_DEPTH = 128
MAX_XML_ASSERTIONS = 64
MAX_XML_SIGNATURES = 16
MAX_XML_REFERENCES = 32
MAX_XML_ATTRIBUTES = 20_000
MAX_XML_ATTRIBUTES_PER_ELEMENT = 128
MAX_XML_TEXT_CHARACTERS = 8_000_000
MAX_XML_COMMENTS = 1_000
MAX_XML_COMMENT_CHARACTERS = 1_000_000
MAX_XML_PROCESSING_INSTRUCTIONS = 256
MAX_XML_CDATA_SECTIONS = 1_024
MAX_ROUNDTRIP_BYTES = 16_000_000
HARD_MAX_INPUT_BYTES = 16_000_000
HARD_MAX_CLOCK_SKEW_SECONDS = 900
MAX_CERTIFICATE_BYTES = 1_000_000
MAX_WORKER_REQUEST_BYTES = 24 * 1024 * 1024
PEM_BEGIN_PATTERN = re.compile(rb"-----BEGIN ([^\r\n]*?)-----")
PEM_END_PATTERN = re.compile(rb"-----END ([^\r\n]*?)-----")
MAX_WORKER_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_WORKER_STDERR_BYTES = 64 * 1024
WORKER_TIMEOUT_SECONDS = 60


class InspectionWorkerError(RuntimeError):
    """A structured tool/worker failure, distinct from a SAML document result."""

    def __init__(self, category: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.category = category
        self.details = details

    def as_dict(self) -> dict[str, Any]:
        return {
            "type": "internal_inspection_error",
            "category": self.category,
            "message": str(self),
            "details": self.details,
        }


_SCHEMA_DIR = Path(__file__).with_name("schemas")
_SCHEMA_VALIDATION_LOCK = threading.Lock()
_SCHEMA_FILES = {
    "saml-schema-protocol-2.0.xsd",
    "saml-schema-assertion-2.0.xsd",
    "xmldsig-core-schema.xsd",
    "xenc-schema.xsd",
}
SUCCESS_STATUS = "urn:oasis:names:tc:SAML:2.0:status:Success"
ENTITY_NAMEID_FORMAT = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
RECOGNIZED_NAMEID_FORMATS = frozenset({
    ENTITY_NAMEID_FORMAT,
    "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
    "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName",
    "urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName",
    "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
})
STATEMENT_TYPE_MAP = {
    "AuthnStatementType": "AuthnStatement",
    "AttributeStatementType": "AttributeStatement",
    "AuthzDecisionStatementType": "AuthzDecisionStatement",
}
STATEMENT_TAGS = frozenset(STATEMENT_TYPE_MAP.values())

RESPONSE_TAG = f"{{{SAML_PROTOCOL_NS}}}Response"
ASSERTION_TAG = f"{{{SAML_ASSERTION_NS}}}Assertion"
ENCRYPTED_ASSERTION_TAG = f"{{{SAML_ASSERTION_NS}}}EncryptedAssertion"
BEARER_METHOD = "urn:oasis:names:tc:SAML:2.0:cm:bearer"

ENVELOPED_TRANSFORM = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
CANONICALIZATION_ALGORITHMS = {
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    "http://www.w3.org/2001/10/xml-exc-c14n#",
    "http://www.w3.org/2006/12/xml-c14n11",
}
DIGEST_ALGORITHMS = {
    "http://www.w3.org/2001/04/xmlenc#sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512",
}
SIGNATURE_ALGORITHMS = {
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
}

CHECK_IDS = (
    "input.decode",
    "xml.parse",
    "xml.resource_limits",
    "xml.schema",
    "xml.roundtrip",
    "certificate.validation",
    "saml.structure",
    "assertion.count",
    "assertion.extraction",
    "assertion.encrypted",
    "profile.coverage",
    "xml.id_uniqueness",
    "xml.comments",
    "xml.identity_markup",
    "response.status",
    "saml.required_fields",
    "signature.validation",
    "conditions.time_window",
    "audience",
    "recipient",
    "issuer",
    "request.correlation",
    "subject.confirmation",
    "local.inspection_history",
)


def _check(check_id: str, status: str, message: str, evidence: list[str] | None = None) -> dict[str, Any]:
    return {
        "id": check_id,
        "status": status,
        "message": message,
        "evidence": evidence if evidence else [message],
    }


OPTIONAL_CHECK_IDS = frozenset({"local.inspection_history"})
VALID_CHECK_STATUSES = frozenset({"PASS", "FAIL", "WARN", "SKIP"})


def _overall(checks: list[dict[str, Any]]) -> str:
    """Aggregate conservatively: malformed or incomplete check sets never PASS."""
    if not isinstance(checks, list) or not checks:
        return "WARN"

    counts: Counter[str] = Counter()
    malformed = False
    has_warning = False
    has_failure = False
    for item in checks:
        if not isinstance(item, dict):
            malformed = True
            continue
        check_id = item.get("id")
        status = item.get("status")
        if not isinstance(check_id, str) or check_id not in CHECK_IDS:
            malformed = True
        else:
            counts[check_id] += 1
        # Check types before set membership: arbitrary JSON-like malformed values
        # (for example a list or dict status) must warn, not raise TypeError.
        if not isinstance(status, str) or status not in VALID_CHECK_STATUSES:
            malformed = True
        elif status == "FAIL":
            has_failure = True
        elif status == "WARN" or status == "SKIP" and check_id not in OPTIONAL_CHECK_IDS:
            has_warning = True

    if has_failure:
        return "FAIL"

    mandatory_ids = set(CHECK_IDS) - OPTIONAL_CHECK_IDS
    if any(counts[check_id] != 1 for check_id in mandatory_ids):
        has_warning = True
    if any(count > 1 for count in counts.values()):
        has_warning = True
    if malformed or has_warning:
        return "WARN"

    for item in checks:
        if not isinstance(item, dict):
            return "WARN"
        status = item.get("status")
        check_id = item.get("id")
        if status == "PASS":
            continue
        if check_id in OPTIONAL_CHECK_IDS and status == "SKIP":
            continue
        return "WARN"
    return "PASS"


def _short(value: Any, limit: int = 240) -> str:
    text = str(value).replace("\r", "\\r").replace("\n", "\\n")
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def _normalize_expected_policy_value(value: str | None, label: str) -> str | None:
    """Trim caller-supplied surrounding whitespace; do not canonicalize URI/entity-ID contents."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"{label} must be text or None")
    return value.strip()


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _certificate_info(certificate_path: str | Path | None) -> tuple[dict[str, Any], bytes | None]:
    if certificate_path is None:
        return {"path": None, "sha256": None, "readable": False}, None
    path = Path(certificate_path)
    info: dict[str, Any] = {"path": str(path), "sha256": None, "readable": False}
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_CERTIFICATE_BYTES + 1)
    except OSError as exc:
        info["error"] = _short(exc)
        return info, None
    if len(data) > MAX_CERTIFICATE_BYTES:
        info["error"] = "Certificate file exceeds the 1 MB safety limit."
        return info, None
    info.update({"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "readable": True})
    begin_labels = [label.strip() for label in PEM_BEGIN_PATTERN.findall(data)]
    end_labels = [label.strip() for label in PEM_END_PATTERN.findall(data)]
    if begin_labels != [b"CERTIFICATE"] or end_labels != [b"CERTIFICATE"]:
        info["error"] = "PEM input must contain exactly one X.509 CERTIFICATE block; certificate bundles and other PEM objects are not accepted."
        return info, None
    return info, data


def _certificate_check(certificate_bytes: bytes | None, certificate_info: dict[str, Any], now: datetime) -> dict[str, Any]:
    if not certificate_bytes:
        reason = certificate_info.get("error", "No readable PEM certificate was supplied.")
        return _check("certificate.validation", "FAIL", "The identity-provider certificate could not be inspected.", [_short(reason)])
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import (
            dsa,
            ec,
            ed448,
            ed25519,
            rsa,
        )

        certificate = x509.load_pem_x509_certificate(certificate_bytes)
        public_key = certificate.public_key()
        not_before = getattr(certificate, "not_valid_before_utc", None)
        not_after = getattr(certificate, "not_valid_after_utc", None)
        if not_before is None:
            not_before = certificate.not_valid_before.replace(tzinfo=timezone.utc)
        if not_after is None:
            not_after = certificate.not_valid_after.replace(tzinfo=timezone.utc)
        not_before = not_before.astimezone(timezone.utc)
        not_after = not_after.astimezone(timezone.utc)

        if isinstance(public_key, rsa.RSAPublicKey):
            key_type, key_size = "RSA", public_key.key_size
            exponent = public_key.public_numbers().e
            key_ok = key_size >= 2048 and exponent >= 65_537 and exponent % 2 == 1
            key_evidence = f"RSA public key: {key_size} bits, exponent {exponent} (minimum: 2048 bits and odd exponent >= 65537)."
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            key_type, key_size = "EC", public_key.key_size
            allowed_curves = {"secp256r1", "secp384r1", "secp521r1"}
            key_ok = public_key.curve.name in allowed_curves
            key_evidence = f"Elliptic-curve public key: {public_key.curve.name}, {key_size} bits (accepted curves: P-256/P-384/P-521)."
        elif isinstance(public_key, ed25519.Ed25519PublicKey):
            key_type, key_size = "Ed25519", 256
            key_ok = False
            key_evidence = "Ed25519 public key: 256 bits; this XMLDSig verifier currently accepts RSA/ECDSA SHA-2 signatures only."
        elif isinstance(public_key, ed448.Ed448PublicKey):
            key_type, key_size = "Ed448", 456
            key_ok = False
            key_evidence = "Ed448 public key: 456 bits; this XMLDSig verifier currently accepts RSA/ECDSA SHA-2 signatures only."
        elif isinstance(public_key, dsa.DSAPublicKey):
            key_type, key_size = "DSA", public_key.key_size
            key_ok = False
            key_evidence = f"DSA public key: {key_size} bits; DSA is not in the accepted XMLDSig profile."
        else:
            key_type, key_size = type(public_key).__name__, getattr(public_key, "key_size", None)
            key_ok = False
            key_evidence = f"Unsupported certificate public-key type: {key_type}."

        try:
            key_usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
            digital_signature_usage = key_usage.digital_signature
            key_usage_evidence = f"KeyUsage digitalSignature: {digital_signature_usage}."
        except x509.ExtensionNotFound:
            digital_signature_usage = None
            key_usage_evidence = "KeyUsage extension is absent; no certificate KeyUsage restriction was asserted."

        certificate_info["x509"] = {
            "subject": certificate.subject.rfc4514_string(),
            "issuer": certificate.issuer.rfc4514_string(),
            "serial_number_hex": format(certificate.serial_number, "X"),
            "not_valid_before": _iso(not_before),
            "not_valid_after": _iso(not_after),
            "key_type": key_type,
            "key_size_bits": key_size,
            "key_usage_digital_signature": digital_signature_usage,
        }
        evidence = [
            f"Subject: {certificate.subject.rfc4514_string() or '(empty)'}",
            f"Issuer: {certificate.issuer.rfc4514_string() or '(empty)'}",
            f"Valid from {_iso(not_before)} through {_iso(not_after)}; evaluation time {_iso(now)}.",
            key_evidence,
            key_usage_evidence,
        ]
        problems: list[str] = []
        if now < not_before:
            problems.append("Certificate is not yet valid at the evaluation time.")
        if now > not_after:
            problems.append("Certificate has expired at the evaluation time.")
        if not key_ok:
            problems.append("Certificate key parameters or named curve are outside the allowed signature profile.")
        if digital_signature_usage is False:
            problems.append("Certificate KeyUsage extension does not permit digital signatures.")
        if problems:
            return _check("certificate.validation", "FAIL", "Certificate validity or public-key policy check failed.", evidence + problems)
        return _check("certificate.validation", "PASS", "Certificate is currently valid and its public-key parameters meet the tool's signature policy.", evidence)
    except Exception as exc:  # noqa: BLE001 - malformed X.509/native errors must become a fail-closed report.
        certificate_info["x509_error"] = _short(exc)
        return _check("certificate.validation", "FAIL", "Certificate is not a readable PEM X.509 certificate or could not be inspected.", [_short(exc)])


def _runtime_info() -> dict[str, Any]:
    def dotted(value: tuple[int, ...]) -> str:
        return ".".join(str(part) for part in value)

    def package_version(name: str) -> str | None:
        try:
            return _distribution_version(name)
        except PackageNotFoundError:
            return None

    xmlsec_native: dict[str, str | None] = {
        "xmlsec_native_runtime": None,
        "xmlsec_native_libxml2_compiled": None,
        "xmlsec_native_libxml2_runtime": None,
    }
    try:
        import xmlsec

        xmlsec_native = {
            "xmlsec_native_runtime": dotted(xmlsec.get_libxmlsec_version()),
            "xmlsec_native_libxml2_compiled": dotted(xmlsec.get_libxml_compiled_version()),
            "xmlsec_native_libxml2_runtime": dotted(xmlsec.get_libxml_version()),
        }
    except (ImportError, OSError, AttributeError, TypeError):
        # Python binding and native library versions are different supply-chain
        # dimensions; absence of one must not be filled in from the other.
        pass
    return {
        "python": platform.python_version(),
        "lxml": getattr(etree, "__version__", None),
        "libxml2_compiled": dotted(etree.LIBXML_COMPILED_VERSION),
        "libxml2_runtime": dotted(etree.LIBXML_VERSION),
        "xmlsec_python_binding": package_version("xmlsec"),
        **xmlsec_native,
        "cryptography": package_version("cryptography"),
    }


def _report(
    checks: list[dict[str, Any]],
    *,
    input_info: dict[str, Any],
    certificate_info: dict[str, Any],
    expected_audience: str | None,
    expected_recipient: str | None,
    expected_issuer: str | None,
    expected_request_id: str | None,
    clock_skew_seconds: int,
    evaluation_time: datetime,
    replay_cache_path: str | Path | None,
    redact_subjects: bool = True,
    sso_flow: str = "unspecified",
    document_structure: dict[str, Any] | None = None,
    assertions: list[dict[str, Any]] | None = None,
    response_signatures: list[dict[str, Any]] | None = None,
    encrypted_assertions: list[dict[str, Any]] | None = None,
    inspection_history_mode: str = "off",
    include_signature_material: bool = False,
) -> dict[str, Any]:
    overall = _overall(checks)
    check_by_id = {
        item.get("id"): item
        for item in checks
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }

    def dimension(check_id: str) -> dict[str, Any]:
        item = check_by_id.get(check_id, {})
        status = item.get("status", "SKIP")
        if not isinstance(status, str):
            status = "WARN"
        return {
            "check_id": check_id,
            "status": status,
            "passed": status == "PASS",
            "conclusive": status in {"PASS", "FAIL"},
        }

    overall_label = {"PASS": "DIAGNOSTIC_PASS", "WARN": "INCONCLUSIVE", "FAIL": "FAIL"}.get(overall, "INCONCLUSIVE")
    return {
        "report_format": "samlprobe-report/v6",
        "tool": {"name": "SentrySAML", "version": VERSION, "runtime": _runtime_info()},
        "validation_profile": {
            "id": "sentrysaml-diagnostic-v2",
            "version": "2.0",
            "description": "Explicit-flow, trusted-configuration SAML Response diagnostics; not an ACS, login, or application authorization decision.",
            "overall_meaning": "DIAGNOSTIC_PASS means every mandatory diagnostic check passed within this versioned profile; it is not a complete Web SSO authentication decision.",
            "evaluated_content": [
                "Local OASIS schema validity and bounded XML structure",
                "Pinned-certificate XMLDSig verification and signed-assertion coverage",
                "Response status tree, required fields, Issuer text/Format, audience, recipient, request correlation, and bearer confirmation",
                "Conditions, bearer-confirmation time bounds, AuthnInstant, and SessionNotOnOrAfter",
                "Explicit inventory and conservative warnings for unsupported or polymorphic security-relevant content",
            ],
            "not_evaluated": [
                "ACS consumption, pending-AuthnRequest state, certificate-chain/metadata trust, and application identity mapping",
                "Attribute-based authorization, AuthzDecisionStatement enforcement, authentication-context policy, and proxy-chain enforcement",
                "A complete Web Browser SSO profile decision or a requirement for an AuthnStatement",
            ],
        },
        "created_at": _iso(datetime.now(timezone.utc)),
        "overall": overall,
        "overall_label": overall_label,
        "result_dimensions": {
            "schema_valid": dimension("xml.schema"),
            "signature_valid": dimension("signature.validation"),
            "profile_fully_evaluated": dimension("profile.coverage"),
            "session_policy_evaluated": dimension("conditions.time_window"),
            "web_sso_authentication_decision": {
                "check_id": None,
                "status": "NOT_EVALUATED",
                "passed": False,
                "conclusive": False,
            },
        },
        "input": input_info,
        "certificate": certificate_info,
        "document_structure": document_structure,
        "assertions": assertions or [],
        "response_signatures": response_signatures or [],
        "encrypted_assertions": encrypted_assertions or [],
        "configuration": {
            "expected_audience": expected_audience,
            "expected_recipient": expected_recipient,
            "expected_issuer": expected_issuer,
            "expected_request_id": expected_request_id,
            "expected_value_handling": "Surrounding whitespace is trimmed; remaining text is compared exactly without URI/entity-ID canonicalization.",
            "sso_flow": sso_flow,
            "clock_skew_seconds": clock_skew_seconds,
            "evaluation_time": _iso(evaluation_time),
            "inspection_history": {
                "mode": inspection_history_mode,
                "cache": str(replay_cache_path) if replay_cache_path is not None else None,
            },
            "redact_subjects": redact_subjects,
            "include_signature_material": include_signature_material,
        },
        "checks": checks,
        "limitations": [
            "Signature verification uses the supplied certificate as a pinned key; certificate-chain trust and identity-provider metadata are not validated.",
            "This is not a complete SAML service-provider implementation. Issuer, audience, recipient, and SP-initiated request-correlation checks depend on caller-supplied trusted configuration; the tool cannot prove that an AuthnRequest is still pending or enforce all application policy.",
            "Local OASIS XSD validation is necessary but not sufficient for profile safety; the XML round-trip check uses lxml for both parsing steps and cannot prove equivalence with another parser or application accessor.",
            "NameID/BaseID values are redacted by default unless --show-subjects is selected. Full XML signature material is omitted unless --include-signature-material is explicitly selected; other report evidence can still be sensitive.",
            "Local inspection history is not ACS replay prevention. Only an explicit record-inspected action writes local observation hashes; this cannot determine whether an assertion was consumed by a service provider.",
            "Known unsupported or unevaluated SAML constructs produce profile-coverage warnings; the named diagnostic profile is not a complete SAML service-provider policy.",
        ],
    }


def _complete_checks(partial: list[dict[str, Any]], reason: str) -> list[dict[str, Any]]:
    by_id: dict[str, list[dict[str, Any]]] = {}
    unexpected: list[dict[str, Any]] = []
    for item in partial:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            unexpected.append(_check("internal.check_integrity", "WARN", "A malformed internal check result was produced."))
            continue
        check_id = item["id"]
        if check_id not in CHECK_IDS:
            unexpected.append(item)
            continue
        by_id.setdefault(check_id, []).append(item)

    completed: list[dict[str, Any]] = []
    for check_id in CHECK_IDS:
        matches = by_id.get(check_id, [])
        if not matches:
            completed.append(_check(check_id, "SKIP", reason))
        elif len(matches) > 1:
            completed.append(_check(check_id, "WARN", f"Internal integrity error: check {check_id} was produced {len(matches)} times."))
        else:
            completed.append(matches[0])
    return completed + unexpected


def _detect_xml(raw: bytes) -> bool:
    trimmed = raw.lstrip()
    if trimmed.startswith(b"<"):
        return True
    # XML permits UTF BOMs and UTF-16/32 byte-order patterns before the first '<'.
    if raw.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00")):
        return True
    return trimmed.startswith((b"\x00<\x00?", b"<\x00?\x00", b"\x00\x00\x00<", b"<\x00\x00\x00"))


def decode_payload(raw: bytes, encoding: str = "auto") -> tuple[bytes, str]:
    """Return XML bytes and the encoding actually used (xml or base64)."""
    if encoding == "xml":
        return raw, "xml"
    if encoding == "base64":
        mode = "base64"
    elif encoding == "auto":
        mode = "xml" if _detect_xml(raw) else "base64"
    else:
        raise ValueError(f"Unsupported encoding mode: {encoding}")

    if mode == "xml":
        return raw, "xml"
    compact = b"".join(raw.split())
    if not compact:
        raise ValueError("Input is empty.")
    try:
        decoded = base64.b64decode(compact, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("Input is neither recognizable XML nor strict standard Base64.") from exc
    if not decoded:
        raise ValueError("Base64 input decoded to an empty document.")
    return decoded, "base64"


class _DoctypeSeen(Exception):
    """Sentinel used to stop Expat at the DOCTYPE opener, before its subset is parsed."""


class _ResourceLimit(ValueError):
    """A streaming XML preflight limit was exceeded before lxml tree construction."""


def _expat_tag(name: str) -> str:
    """Convert Expat's namespace-separator name to lxml's Clark notation."""
    if "\x1f" not in name:
        return name
    namespace, local_name = name.rsplit("\x1f", 1)
    return f"{{{namespace}}}{local_name}"


def _preflight_xml(xml_bytes: bytes, *, max_bytes: int = HARD_MAX_INPUT_BYTES) -> dict[str, int]:
    """Stream the complete document and enforce limits before constructing a tree.

    Expat does not build an lxml tree. Every handler accounts for the content it
    receives, and raising from a handler stops parsing immediately. DOCTYPE and
    entity declarations remain prohibited, so entity-expansion limits are a
    strict zero-declaration/zero-reference policy rather than a large budget.
    """
    if len(xml_bytes) > max_bytes:
        raise _ResourceLimit(f"XML byte count exceeds the {max_bytes}-byte limit.")
    counts = {
        "bytes": len(xml_bytes),
        "xml_nodes": 0,
        "max_depth": 0,
        "attributes": 0,
        "text_characters": 0,
        "comments": 0,
        "comment_characters": 0,
        "processing_instructions": 0,
        "cdata_sections": 0,
        "assertions": 0,
        "signatures": 0,
        "references": 0,
    }
    depth = 0
    parser = expat.ParserCreate(namespace_separator="\x1f")

    def consume_node() -> None:
        counts["xml_nodes"] += 1
        if counts["xml_nodes"] > MAX_XML_NODES:
            raise _ResourceLimit(f"XML node count exceeds the {MAX_XML_NODES}-node limit.")

    def consume_attributes(amount: int) -> None:
        counts["attributes"] += amount
        if amount > MAX_XML_ATTRIBUTES_PER_ELEMENT:
            raise _ResourceLimit(
                f"XML element attribute count exceeds the {MAX_XML_ATTRIBUTES_PER_ELEMENT}-attribute limit."
            )
        if counts["attributes"] > MAX_XML_ATTRIBUTES:
            raise _ResourceLimit(f"XML attribute count exceeds the {MAX_XML_ATTRIBUTES}-attribute limit.")

    def consume_text(text: str) -> None:
        counts["text_characters"] += len(text)
        if counts["text_characters"] > MAX_XML_TEXT_CHARACTERS:
            raise _ResourceLimit(f"XML text exceeds the {MAX_XML_TEXT_CHARACTERS}-character limit.")

    def reject_doctype(*_args) -> None:
        raise _DoctypeSeen

    def reject_entity(*_args) -> None:
        raise ValueError("XML entity declarations and entity references are not accepted.")

    def start_element(name: str, attributes: dict[str, str]) -> None:
        nonlocal depth
        depth += 1
        consume_node()
        counts["max_depth"] = max(counts["max_depth"], depth)
        if depth > MAX_XML_DEPTH:
            raise _ResourceLimit(f"XML element depth exceeds the {MAX_XML_DEPTH}-level limit.")
        consume_attributes(len(attributes))
        tag = _expat_tag(name)
        if tag == ASSERTION_TAG:
            counts["assertions"] += 1
            if counts["assertions"] > MAX_XML_ASSERTIONS:
                raise _ResourceLimit(f"SAML Assertion count exceeds the {MAX_XML_ASSERTIONS}-assertion limit.")
        elif tag == f"{{{DSIG_NS}}}Signature":
            counts["signatures"] += 1
            if counts["signatures"] > MAX_XML_SIGNATURES:
                raise _ResourceLimit(f"XML Signature count exceeds the {MAX_XML_SIGNATURES}-signature limit.")
        elif tag == f"{{{DSIG_NS}}}Reference":
            counts["references"] += 1
            if counts["references"] > MAX_XML_REFERENCES:
                raise _ResourceLimit(f"XMLDSig Reference count exceeds the {MAX_XML_REFERENCES}-reference limit.")

    def end_element(_name: str) -> None:
        nonlocal depth
        depth -= 1

    def start_namespace(_prefix: str | None, _uri: str | None) -> None:
        consume_attributes(1)

    def comment(text: str) -> None:
        consume_node()
        counts["comments"] += 1
        counts["comment_characters"] += len(text)
        consume_text(text)
        if counts["comments"] > MAX_XML_COMMENTS:
            raise _ResourceLimit(f"XML comment count exceeds the {MAX_XML_COMMENTS}-comment limit.")
        if counts["comment_characters"] > MAX_XML_COMMENT_CHARACTERS:
            raise _ResourceLimit(
                f"XML comment text exceeds the {MAX_XML_COMMENT_CHARACTERS}-character limit."
            )

    def processing_instruction(_target: str, data: str) -> None:
        consume_node()
        counts["processing_instructions"] += 1
        consume_text(data)
        if counts["processing_instructions"] > MAX_XML_PROCESSING_INSTRUCTIONS:
            raise _ResourceLimit(
                f"XML processing-instruction count exceeds the {MAX_XML_PROCESSING_INSTRUCTIONS}-instruction limit."
            )

    def start_cdata() -> None:
        counts["cdata_sections"] += 1
        if counts["cdata_sections"] > MAX_XML_CDATA_SECTIONS:
            raise _ResourceLimit(f"XML CDATA section count exceeds the {MAX_XML_CDATA_SECTIONS}-section limit.")

    parser.StartDoctypeDeclHandler = reject_doctype
    parser.EntityDeclHandler = reject_entity
    parser.UnparsedEntityDeclHandler = reject_entity
    parser.ExternalEntityRefHandler = reject_entity
    parser.SkippedEntityHandler = reject_entity
    parser.StartNamespaceDeclHandler = start_namespace
    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    parser.CharacterDataHandler = consume_text
    parser.CommentHandler = comment
    parser.ProcessingInstructionHandler = processing_instruction
    parser.StartCdataSectionHandler = start_cdata
    try:
        parser.Parse(xml_bytes, True)
    except _DoctypeSeen as exc:
        raise ValueError("DOCTYPE declarations are not accepted.") from exc
    except _ResourceLimit:
        raise
    except expat.ExpatError as exc:
        raise ValueError(f"XML failed safe preflight before tree construction: {_short(exc)}") from exc
    if depth != 0:
        raise ValueError("XML preflight ended with an unbalanced element depth.")
    return counts


def _preflight_reject_doctype(xml_bytes: bytes) -> None:
    """Compatibility wrapper; the complete streaming preflight also rejects DTDs."""
    _preflight_xml(xml_bytes)


def _parse_xml(
    xml_bytes: bytes,
    *,
    max_bytes: int = HARD_MAX_INPUT_BYTES,
    preflight_counts: dict[str, int] | None = None,
) -> tuple[etree._Element, etree._ElementTree]:
    if preflight_counts is None:
        preflight_counts = _preflight_xml(xml_bytes, max_bytes=max_bytes)
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        huge_tree=False,
        remove_comments=False,
        strip_cdata=False,
        recover=False,
    )
    root = etree.fromstring(xml_bytes, parser=parser)
    tree = root.getroottree()
    if tree.docinfo.doctype:
        raise ValueError("DOCTYPE declarations are not accepted.")
    entity_nodes = [node for node in root.iter() if isinstance(node, etree._Entity)]
    if entity_nodes:
        raise ValueError("Unresolved XML entity references are not accepted.")
    return root, tree


class _BundledSchemaResolver(etree.Resolver):
    """Resolve only the package's pinned, local SAML/XML schemas."""

    def resolve(self, url: str, pubid: str | None, context: Any):
        aliases = {
            "saml-schema-assertion-2.0.xsd",
            "xmldsig-core-schema.xsd",
            "xenc-schema.xsd",
        }
        path = Path(url)
        if path.name in _SCHEMA_FILES and path.is_absolute():
            candidate = path.resolve()
            expected = (_SCHEMA_DIR / path.name).resolve()
            if candidate == expected:
                return self.resolve_filename(str(expected), context)
        if url in aliases:
            return self.resolve_filename(str((_SCHEMA_DIR / url).resolve()), context)
        raise OSError(f"Blocked non-bundled schema location: {_short(url)}")


@lru_cache(maxsize=1)
def _load_saml_schema() -> etree.XMLSchema:
    """Compile the bundled OASIS SAML schema using an offline-only resolver."""
    schema_path = (_SCHEMA_DIR / "saml-schema-protocol-2.0.xsd").resolve()
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        huge_tree=False,
        recover=False,
    )
    parser.resolvers.add(_BundledSchemaResolver())
    schema_tree = etree.parse(str(schema_path), parser)
    if schema_tree.docinfo.doctype:
        raise ValueError("Bundled schemas must not declare or load a DTD.")
    return etree.XMLSchema(schema_tree)


def _schema_check(tree: etree._ElementTree) -> dict[str, Any]:
    """Validate against the bundled SAML 2.0 protocol/assertion schemas only."""
    try:
        # lxml exposes validation diagnostics on the schema object; serialize validation so
        # concurrent API callers cannot mix error logs between documents.
        with _SCHEMA_VALIDATION_LOCK:
            schema = _load_saml_schema()
            valid = schema.validate(tree)
            errors = [
                f"line {entry.line}, column {entry.column}: {_short(entry.message)}"
                for entry in list(schema.error_log)[:20]
            ]
    except Exception as exc:  # noqa: BLE001 - any local schema engine failure must fail closed.
        return _check(
            "xml.schema",
            "FAIL",
            "The local SAML schema validator could not run; the document was not considered schema-validated.",
            [_short(exc)],
        )
    if not valid:
        if not errors:
            errors = ["The local SAML schema rejected the document; no detailed schema diagnostic was available."]
        return _check(
            "xml.schema",
            "FAIL",
            "The document does not conform to the bundled OASIS SAML 2.0 protocol/assertion schemas.",
            errors,
        )
    return _check(
        "xml.schema",
        "PASS",
        "The document conforms to the bundled, locally resolved OASIS SAML 2.0 protocol/assertion schemas.",
        ["Schema validation used only package-local XSD files; document-provided schema locations were not fetched."],
    )


def _resource_limits_check(
    root: etree._Element, preflight_counts: dict[str, int] | None = None
) -> dict[str, Any]:
    """Verify tree counts after the mandatory streaming pre-tree preflight."""
    counts = {"xml_nodes": 0, "max_depth": 0, "assertions": 0, "signatures": 0, "references": 0}
    problems: list[str] = []
    depth = 0
    for event, node in etree.iterwalk(root, events=("start", "end", "comment", "pi")):
        if event == "start":
            depth += 1
            counts["xml_nodes"] += 1
            counts["max_depth"] = max(counts["max_depth"], depth)
            if isinstance(node.tag, str):
                if node.tag == ASSERTION_TAG:
                    counts["assertions"] += 1
                elif node.tag == f"{{{DSIG_NS}}}Signature":
                    counts["signatures"] += 1
                elif node.tag == f"{{{DSIG_NS}}}Reference":
                    counts["references"] += 1
        elif event == "end":
            depth -= 1
        else:
            counts["xml_nodes"] += 1

        if counts["xml_nodes"] > MAX_XML_NODES:
            problems.append(f"XML node count exceeds the {MAX_XML_NODES}-node limit.")
            break
        if counts["max_depth"] > MAX_XML_DEPTH:
            problems.append(f"XML element depth exceeds the {MAX_XML_DEPTH}-level limit.")
            break
        if counts["assertions"] > MAX_XML_ASSERTIONS:
            problems.append(f"SAML Assertion count exceeds the {MAX_XML_ASSERTIONS}-assertion limit.")
            break
        if counts["signatures"] > MAX_XML_SIGNATURES:
            problems.append(f"XML Signature count exceeds the {MAX_XML_SIGNATURES}-signature limit.")
            break
        if counts["references"] > MAX_XML_REFERENCES:
            problems.append(f"XMLDSig Reference count exceeds the {MAX_XML_REFERENCES}-reference limit.")
            break

    evidence: list[str] = []
    if preflight_counts is not None:
        evidence.append(
            "Streaming preflight completed before lxml tree construction: "
            f"{preflight_counts['bytes']} bytes, {preflight_counts['xml_nodes']} nodes, "
            f"depth {preflight_counts['max_depth']}, {preflight_counts['attributes']} attributes, "
            f"{preflight_counts['text_characters']} text characters, {preflight_counts['comments']} comments, "
            f"{preflight_counts['processing_instructions']} processing instructions, "
            f"{preflight_counts['cdata_sections']} CDATA sections; entity declarations/references: 0 allowed."
        )
        if counts["xml_nodes"] > preflight_counts["xml_nodes"]:
            problems.append("The lxml tree contains more nodes than the streaming preflight observed.")
        for key in ("max_depth", "assertions", "signatures", "references"):
            if counts[key] != preflight_counts[key]:
                problems.append(f"Streaming and tree parser {key} counts disagree.")
    evidence.extend([
        f"Observed XML nodes: {counts['xml_nodes']} (maximum {MAX_XML_NODES}).",
        f"Maximum element depth: {counts['max_depth']} (maximum {MAX_XML_DEPTH}).",
        f"SAML Assertions: {counts['assertions']} (maximum {MAX_XML_ASSERTIONS}); XML Signatures: {counts['signatures']} (maximum {MAX_XML_SIGNATURES}); XMLDSig References: {counts['references']} (maximum {MAX_XML_REFERENCES}).",
    ])
    if problems:
        return _check("xml.resource_limits", "FAIL", "The XML exceeds a defensive processing limit; later XMLDSig processing was stopped.", evidence + problems)
    return _check("xml.resource_limits", "PASS", "Streaming pre-tree and parsed-tree resource checks are within the configured limits.", evidence)


def _document_nodes(tree: etree._ElementTree):
    root = tree.getroot()
    before: list[etree._Element] = []
    node = root.getprevious()
    while node is not None:
        before.append(node)
        node = node.getprevious()
    yield from reversed(before)
    yield from root.iter()
    node = root.getnext()
    while node is not None:
        yield node
        node = node.getnext()


def _infoset_snapshot(tree: etree._ElementTree) -> tuple[tuple[Any, ...], ...]:
    snapshot: list[tuple[Any, ...]] = []
    for node in _document_nodes(tree):
        if isinstance(node, etree._Comment):
            kind = "#comment"
        elif isinstance(node, etree._ProcessingInstruction):
            kind = f"?{node.target}"
        elif isinstance(node.tag, str):
            kind = node.tag
        else:
            kind = "#other"
        attributes = tuple(sorted(node.attrib.items()))
        snapshot.append((kind, attributes, node.text, node.tail))
    return tuple(snapshot)


def _roundtrip_check(tree: etree._ElementTree) -> dict[str, Any]:
    """Check that this lxml parse/serialize/reparse path preserves its infoset."""
    try:
        serialized = etree.tostring(tree, encoding="UTF-8", xml_declaration=True, pretty_print=False)
        if len(serialized) > MAX_ROUNDTRIP_BYTES:
            return _check(
                "xml.roundtrip",
                "FAIL",
                "Serialized XML exceeds the round-trip safety limit; the comparison was stopped.",
                [f"Serialized bytes: {len(serialized)} (maximum {MAX_ROUNDTRIP_BYTES})."],
            )
        roundtrip_root, roundtrip_tree = _parse_xml(serialized)
        limits = _resource_limits_check(roundtrip_root)
        if limits["status"] != "PASS":
            return _check(
                "xml.roundtrip",
                "FAIL",
                "The re-parsed XML exceeds a defensive processing limit.",
                limits["evidence"],
            )
        serialized_again = etree.tostring(roundtrip_tree, encoding="UTF-8", xml_declaration=True, pretty_print=False)
        original = _infoset_snapshot(tree)
        repeated = _infoset_snapshot(roundtrip_tree)
    except Exception as exc:  # noqa: BLE001 - serialization/parser failures make the comparison unsafe.
        return _check("xml.roundtrip", "FAIL", "XML could not be safely serialized and parsed a second time.", [_short(exc)])

    if original != repeated or serialized != serialized_again:
        evidence = [f"Original nodes: {len(original)}; re-parsed nodes: {len(repeated)}."]
        if original != repeated:
            first_difference = next(
                (index for index in range(min(len(original), len(repeated))) if original[index] != repeated[index]),
                min(len(original), len(repeated)),
            )
            left_kind = original[first_difference][0] if first_difference < len(original) else "(no node)"
            right_kind = repeated[first_difference][0] if first_difference < len(repeated) else "(no node)"
            evidence.append(f"First differing node index: {first_difference}; original kind={left_kind}; re-parsed kind={right_kind}.")
        if serialized != serialized_again:
            evidence.append("The serializer output changed on the second pass; byte content is omitted.")
        return _check(
            "xml.roundtrip",
            "FAIL",
            "The lxml parse/serialize/reparse path changed the XML infoset or its serialized representation; signature results must not be treated as authentication evidence.",
            evidence,
        )
    return _check(
        "xml.roundtrip",
        "PASS",
        "This lxml serialize/reparse cycle preserved the parsed XML infoset; this does not prove equivalence with other parsers or application accessors.",
        [f"Round-tripped {len(original)} XML nodes; serialized size: {len(serialized)} bytes."],
    )


def _has_child_markup(element: etree._Element) -> bool:
    return next(element.iterdescendants(), None) is not None


def _has_cdata_section(element: etree._Element) -> bool:
    try:
        return b"<![CDATA[" in etree.tostring(element, encoding="UTF-8", with_tail=False)
    except Exception:  # noqa: BLE001 - inability to inspect CDATA is treated as ambiguous input.
        return True


def _plain_text_value(element: etree._Element | None) -> str | None:
    if element is None or _has_child_markup(element):
        return None
    if _has_cdata_section(element):
        return None
    value = element.text or ""
    return value if value.strip() else None


def _identity_markup_check(root: etree._Element, tree: etree._ElementTree) -> dict[str, Any]:
    identity_tags = {
        f"{{{SAML_ASSERTION_NS}}}Issuer",
        f"{{{SAML_ASSERTION_NS}}}NameID",
        f"{{{SAML_ASSERTION_NS}}}BaseID",
        f"{{{SAML_ASSERTION_NS}}}AttributeValue",
        f"{{{SAML_ASSERTION_NS}}}Audience",
    }
    issues: list[str] = []
    total = 0
    for node in root.iter():
        if not isinstance(node.tag, str) or node.tag not in identity_tags:
            continue
        has_children = _has_child_markup(node)
        has_cdata = not has_children and _has_cdata_section(node)
        if has_children or has_cdata:
            total += 1
            if len(issues) < 20:
                detail = "contains child XML markup" if has_children else "contains a CDATA section"
                issues.append(f"{tree.getpath(node)} ({etree.QName(node).localname}) {detail}; text was not normalized.")
    if total:
        if total > len(issues):
            issues.append(f"{total - len(issues)} additional identity-bearing value(s) with child markup omitted.")
        return _check(
            "xml.identity_markup",
            "FAIL",
            "Identity- or policy-bearing text contains child elements, comments, processing instructions, or CDATA boundaries and may be interpreted differently by XML consumers.",
            issues,
        )
    return _check("xml.identity_markup", "PASS", "No child elements, comments, processing instructions, or CDATA boundaries were found inside issuer, subject, attribute, or audience values.")


def _document_structure_summary(root: etree._Element, tree: etree._ElementTree) -> dict[str, Any]:
    root_qname = etree.QName(root)
    children: list[dict[str, Any]] = []
    for child in root:
        if isinstance(child.tag, str):
            qname = etree.QName(child)
            entry: dict[str, Any] = {"local_name": qname.localname, "namespace": qname.namespace}
            if child.tag == ASSERTION_TAG:
                entry["assertion_id"] = child.get("ID") or child.get("AssertionID")
            children.append(entry)
        elif isinstance(child, etree._Comment):
            children.append({"kind": "comment", "xml_path": tree.getpath(child), "text_length": len(child.text or "")})
        elif isinstance(child, etree._ProcessingInstruction):
            children.append({"kind": "processing_instruction", "xml_path": tree.getpath(child), "target": child.target})
        else:
            children.append({"kind": "non_element", "xml_path": tree.getpath(child)})
    return {
        "root": {"local_name": root_qname.localname, "namespace": root_qname.namespace, "qname": root.tag},
        "children": children,
    }


def _build_id_index(root: etree._Element, tree: etree._ElementTree) -> tuple[dict[str, list[tuple[etree._Element, str]]], list[str]]:
    index: dict[str, list[tuple[etree._Element, str]]] = {}
    empty: list[str] = []
    for element in root.iter():
        if not isinstance(element.tag, str):
            continue
        for attr_name, value in element.attrib.items():
            try:
                local_name = etree.QName(attr_name).localname.lower()
            except ValueError:
                continue
            # SAML/XMLDSig identifier spellings seen in real documents and common wrapping probes.
            if local_name not in {"id", "assertionid"}:
                continue
            if not value.strip():
                empty.append(f"{tree.getpath(element)}@{attr_name} is empty")
            index.setdefault(value, []).append((element, attr_name))
    problems: list[str] = list(empty)
    for value, occurrences in index.items():
        if len(occurrences) > 1:
            where = ", ".join(f"{tree.getpath(node)}@{attr}" for node, attr in occurrences[:6])
            if len(occurrences) > 6:
                where += f", and {len(occurrences) - 6} more"
            problems.append(f"identifier {_short(value)!r} occurs {len(occurrences)} times: {where}")
    return index, problems


def _id_check(index: dict[str, list[tuple[etree._Element, str]]], problems: list[str]) -> dict[str, Any]:
    identifiers = sum(len(items) for items in index.values())
    if problems:
        return _check("xml.id_uniqueness", "FAIL", "Identifier values are empty or duplicated; XML signature references may be ambiguous.", problems[:20])
    return _check("xml.id_uniqueness", "PASS", "No empty or duplicated ID-like values were found.", [f"Scanned {identifiers} ID-like attribute(s)."])


def _comments_check(tree: etree._ElementTree) -> dict[str, Any]:
    comments = tree.xpath("//comment()")
    instructions = tree.xpath("//processing-instruction()")
    evidence: list[str] = []
    for node in comments[:10]:
        evidence.append(f"comment at {tree.getpath(node)} (text omitted; {len(node.text or '')} character(s))")
    for node in instructions[:10]:
        evidence.append(f"processing instruction at {tree.getpath(node)} (target={_short(node.target)})")
    total = len(comments) + len(instructions)
    if total:
        more = total - len(evidence)
        if more > 0:
            evidence.append(f"{more} additional comment/processing-instruction node(s) omitted")
        return _check(
            "xml.comments",
            "WARN",
            f"Found {len(comments)} XML comment(s) and {len(instructions)} processing instruction(s); review for concealed or confusing content.",
            evidence,
        )
    return _check("xml.comments", "PASS", "No XML comments or processing instructions were found.")


def _structure_checks(root: etree._Element) -> tuple[list[dict[str, Any]], list[etree._Element], bool]:
    root_ok = root.tag == RESPONSE_TAG
    assertions = root.xpath(".//saml:Assertion", namespaces=NS)
    direct = [child for child in root if child.tag == ASSERTION_TAG]
    nested = [item for item in assertions if item.getparent() is not root]
    encrypted = root.xpath(".//saml:EncryptedAssertion", namespaces=NS)
    response_nodes = root.xpath("descendant-or-self::samlp:Response", namespaces=NS)

    problems: list[str] = []
    if not root_ok:
        problems.append(f"Root element is {_short(etree.QName(root).localname)!r}, not a SAML 2.0 protocol Response.")
    elif len(response_nodes) != 1:
        problems.append(f"Found {len(response_nodes)} SAML protocol Response elements; exactly one root Response is expected.")
    allowed_direct_children = {
        f"{{{SAML_ASSERTION_NS}}}Issuer",
        f"{{{DSIG_NS}}}Signature",
        f"{{{SAML_PROTOCOL_NS}}}Extensions",
        f"{{{SAML_PROTOCOL_NS}}}Status",
        ASSERTION_TAG,
        ENCRYPTED_ASSERTION_TAG,
    }
    unexpected_children = [child for child in root if isinstance(child.tag, str) and child.tag not in allowed_direct_children]
    if unexpected_children:
        problems.append(
            "Response contains unexpected direct element child/children: "
            + ", ".join(_short(etree.QName(child).localname) for child in unexpected_children[:10])
            + (f" (and {len(unexpected_children) - 10} more)" if len(unexpected_children) > 10 else ".")
        )
    if not assertions and not encrypted:
        problems.append("No SAML 2.0 Assertion was found.")
    if nested:
        problems.append(f"Found {len(nested)} Assertion element(s) not directly under the Response; nested/wrapped assertions are not accepted.")
    if encrypted:
        problems.append(f"Found {len(encrypted)} EncryptedAssertion element(s); encrypted assertion content cannot be inspected by this tool.")
    child_names = [etree.QName(child).localname if isinstance(child.tag, str) else "Comment/processing-instruction" for child in root]
    evidence = [
        f"Root QName: {root.tag}",
        f"Direct children: {', '.join(child_names) or '(none)'}.",
        f"Direct plaintext assertions: {len(direct)}; all plaintext assertions: {len(assertions)}; encrypted assertions: {len(encrypted)}.",
    ]
    structure_status = "FAIL" if problems else "PASS"
    structure = _check(
        "saml.structure",
        structure_status,
        "SAML Response structure is inspectable." if not problems else "SAML Response structure is unexpected or cannot be fully inspected.",
        evidence + problems,
    )

    if not assertions:
        count_check = _check("assertion.count", "FAIL", "No plaintext Assertion was extracted.", evidence[1:])
    elif len(assertions) == 1:
        count_check = _check("assertion.count", "PASS", "Exactly one plaintext Assertion was extracted.", evidence[1:])
    else:
        count_check = _check(
            "assertion.count",
            "WARN",
            f"Extracted {len(assertions)} plaintext Assertions; multiple assertions can be legitimate, but should be reviewed for wrapping or unexpected content.",
            evidence[1:],
        )
    if encrypted:
        encrypted_check = _check(
            "assertion.encrypted",
            "FAIL",
            f"Found {len(encrypted)} EncryptedAssertion element(s); their contents cannot be inspected or signature-validated by this tool.",
            [f"EncryptedAssertion at {root.getroottree().getpath(item)}; encrypted content omitted." for item in encrypted[:20]],
        )
    else:
        encrypted_check = _check("assertion.encrypted", "PASS", "No EncryptedAssertion elements were found.")
    return [structure, count_check, encrypted_check], assertions, root_ok


def _response_status_check(root: etree._Element) -> dict[str, Any]:
    if root.tag != RESPONSE_TAG:
        return _check("response.status", "FAIL", "Response Status cannot be validated because the root is not a SAML 2.0 protocol Response.")
    statuses = root.findall(f"./{{{SAML_PROTOCOL_NS}}}Status")
    if len(statuses) != 1:
        return _check(
            "response.status",
            "FAIL",
            "A SAML Response must contain exactly one direct Status element.",
            [f"Found {len(statuses)} direct Status element(s)."],
        )
    status_codes = statuses[0].findall(f"./{{{SAML_PROTOCOL_NS}}}StatusCode")
    if len(status_codes) != 1:
        return _check(
            "response.status",
            "FAIL",
            "SAML Response Status must contain exactly one direct StatusCode.",
            [f"Found {len(status_codes)} direct StatusCode element(s)."],
        )
    top_level = status_codes[0]
    value = top_level.get("Value")
    if value != SUCCESS_STATUS:
        return _check(
            "response.status",
            "FAIL",
            "Response StatusCode is absent or is not SAML Success; an assertion must not be treated as successful.",
            [f"Observed top-level StatusCode Value: {_short(value) if value else '(missing)'}; expected: {SUCCESS_STATUS}."],
        )

    nested: list[etree._Element] = []
    def collect(parent: etree._Element) -> None:
        for child in parent.findall(f"./{{{SAML_PROTOCOL_NS}}}StatusCode"):
            nested.append(child)
            collect(child)
    collect(top_level)
    evidence = [f"Top-level StatusCode Value: {SUCCESS_STATUS}."]
    if nested:
        tree = root.getroottree()
        evidence.extend(
            f"Subordinate StatusCode at {tree.getpath(node)}: Value={_short(node.get('Value') or '(missing)')}."
            for node in nested[:20]
        )
        if any(node.get("Value") != SUCCESS_STATUS for node in nested):
            return _check(
                "response.status",
                "FAIL",
                "Top-level Success contains a subordinate non-Success status; the complete status tree is not successful.",
                evidence,
            )
        return _check(
            "response.status",
            "WARN",
            "Subordinate StatusCode elements require review; the complete status tree is not treated as an unqualified Success.",
            evidence,
        )
    return _check(
        "response.status",
        "PASS",
        "The SAML Response has exactly one direct Status with top-level StatusCode Success and no hidden subordinate status codes.",
        evidence,
    )


def _required_fields_check(
    root: etree._Element,
    assertions: list[etree._Element],
    now: datetime,
    clock_skew_seconds: int,
) -> dict[str, Any]:
    """Check required SAML 2.0 version, identifier, and timestamp fields."""
    failures: list[str] = []
    evidence: list[str] = []
    if root.tag != RESPONSE_TAG:
        failures.append("Document root is not a SAML 2.0 protocol Response.")
    if root.get("Version") != "2.0":
        failures.append(f"Response@Version is {_short(root.get('Version') or '(missing)')}; expected '2.0'.")
    response_id = root.get("ID")
    if not response_id or not response_id.strip() or response_id != response_id.strip():
        failures.append("Response@ID is missing, empty, or has surrounding whitespace.")
    issue_instant = root.get("IssueInstant")
    if not issue_instant:
        failures.append("Response@IssueInstant is missing.")
    else:
        try:
            response_time = _parse_saml_time(issue_instant)
            evidence.append(f"Response IssueInstant: {_short(issue_instant)}.")
            if response_time > now + timedelta(seconds=clock_skew_seconds):
                failures.append("Response@IssueInstant is in the future beyond the configured clock skew.")
        except ValueError as exc:
            failures.append(f"Response@IssueInstant is not a valid timezone-aware SAML dateTime: {_short(exc)}.")

    if not assertions:
        failures.append("No plaintext Assertion is available for required-field validation.")
    for index, assertion in enumerate(assertions, start=1):
        label = assertion.get("ID") or f"assertion[{index}]"
        if assertion.get("Version") != "2.0":
            failures.append(f"{label}: Assertion@Version is missing or is not '2.0'.")
        identifier = assertion.get("ID")
        if not identifier or not identifier.strip() or identifier != identifier.strip():
            failures.append(f"{label}: Assertion@ID is missing, empty, or has surrounding whitespace.")
        instant = assertion.get("IssueInstant")
        if not instant:
            failures.append(f"{label}: Assertion@IssueInstant is missing.")
        else:
            try:
                issued_at = _parse_saml_time(instant)
                evidence.append(f"Assertion {label} IssueInstant: {_short(instant)}.")
                if issued_at > now + timedelta(seconds=clock_skew_seconds):
                    failures.append(f"{label}: Assertion@IssueInstant is in the future beyond the configured clock skew.")
            except ValueError as exc:
                failures.append(f"{label}: Assertion@IssueInstant is not a valid timezone-aware SAML dateTime: {_short(exc)}.")

    if failures:
        return _check(
            "saml.required_fields",
            "FAIL",
            "One or more required SAML version, identifier, or IssueInstant fields are missing or invalid.",
            evidence + failures,
        )
    return _check(
        "saml.required_fields",
        "PASS",
        "The Response and every plaintext Assertion have required SAML 2.0 version, ID, and timezone-aware IssueInstant fields.",
        evidence,
    )


def _issuer_check(root: etree._Element, assertions: list[etree._Element], expected: str | None) -> dict[str, Any]:
    response_issuers = root.findall(f"./{{{SAML_ASSERTION_NS}}}Issuer")
    response_values = [_plain_text_value(node) for node in response_issuers]
    failures: list[str] = []
    warnings: list[str] = []
    evidence: list[str] = []

    def policy_attributes(node: etree._Element, label: str) -> None:
        observed_format = node.get("Format")
        if observed_format is not None and observed_format != ENTITY_NAMEID_FORMAT:
            failures.append(
                f"{label}: Issuer Format {_short(observed_format)!r} is not the SAML entity format; only omitted or {ENTITY_NAMEID_FORMAT} is accepted."
            )
        evidence.append(
            f"{label} Issuer Format: {observed_format if observed_format is not None else '(omitted; entity default)'}."
        )
        for attribute_name in ("NameQualifier", "SPNameQualifier", "SPProvidedID"):
            value = node.get(attribute_name)
            if value is not None:
                warnings.append(
                    f"{label}: Issuer@{attribute_name}={_short(value)!r} is present but no trusted qualifier-comparison policy was supplied."
                )

    if len(response_issuers) > 1:
        failures.append(f"Response contains {len(response_issuers)} direct Issuer elements; at most one is accepted.")
    if response_issuers:
        policy_attributes(response_issuers[0], "Response")
        if response_values[0] is None:
            failures.append("Response Issuer is empty or contains child markup rather than a simple text value.")
        if response_values[0]:
            evidence.append(f"Response Issuer: {_short(response_values[0])}")

    assertion_values: list[str | None] = []
    for index, assertion in enumerate(assertions, start=1):
        label = f"Assertion {assertion.get('ID') or index}"
        issuer_nodes = assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Issuer")
        values = [_plain_text_value(node) for node in issuer_nodes]
        assertion_values.append(values[0] if len(values) == 1 else None)
        if len(issuer_nodes) != 1:
            failures.append(f"{label}: expected exactly one direct Issuer, found {len(issuer_nodes)}.")
        else:
            policy_attributes(issuer_nodes[0], label)
            if values[0] is None:
                failures.append(f"{label}: Issuer is empty or contains child markup.")
        evidence.append(
            f"{label} Issuer: "
            f"{_short(values[0]) if len(values) == 1 and values[0] else '(missing, ambiguous, or empty)'}"
        )
    if not assertions:
        failures.append("No plaintext assertion was available for issuer validation.")

    if expected is None:
        if failures:
            return _check("issuer", "FAIL", "Issuer structure or format is malformed or incomplete.", evidence + failures + warnings)
        if warnings:
            return _check("issuer", "WARN", "Issuer values were inventoried, but identity qualifiers were not evaluated.", evidence + warnings)
        return _check("issuer", "SKIP", "No expected IdP issuer was supplied; observed issuer values were inventoried but not trusted or matched.", evidence)

    expected = expected.strip()
    if not expected:
        failures.append("Expected issuer is empty after trimming surrounding whitespace.")
    for index, value in enumerate(assertion_values, start=1):
        if value is not None and value != expected:
            failures.append(f"Assertion {assertions[index - 1].get('ID') or index}: Issuer does not match the expected IdP entity ID.")
    if response_values and response_values[0] is not None and response_values[0] != expected:
        failures.append("Response Issuer does not match the expected IdP entity ID.")
    elif not response_values:
        evidence.append("Response-level Issuer is absent; it is optional in the SAML Response profile.")
    if failures:
        return _check("issuer", "FAIL", "One or more observed issuers are missing, malformed, or do not match the expected IdP.", evidence + failures + warnings)
    if warnings:
        return _check("issuer", "WARN", "Issuer text matches, but identity qualifiers remain outside the evaluated trust policy.", evidence + warnings + [f"Expected issuer (exact match): {_short(expected)}"])
    return _check("issuer", "PASS", "Every assertion Issuer and any Response Issuer match the expected IdP entity ID and use the accepted entity Format.", evidence + [f"Expected issuer (exact match): {_short(expected)}"])


def _request_correlation_check(
    root: etree._Element,
    assertions: list[etree._Element],
    expected: str | None,
    sso_flow: str = "unspecified",
) -> dict[str, Any]:
    response_value = root.get("InResponseTo")
    evidence: list[str] = [
        f"Response@InResponseTo: {_short(response_value) if response_value else '(missing)'}"
    ]
    assertion_candidates: list[tuple[str, list[str | None]]] = []
    for index, assertion in enumerate(assertions, start=1):
        values: list[str | None] = []
        for subject in assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Subject"):
            for confirmation in subject.findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmation"):
                if confirmation.get("Method") != BEARER_METHOD:
                    continue
                for data in confirmation.findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmationData"):
                    values.append(data.get("InResponseTo"))
        assertion_label = assertion.get("ID") or str(index)
        assertion_candidates.append((assertion_label, values))
        if values:
            evidence.append(
                f"Assertion {assertion_label} bearer SubjectConfirmationData InResponseTo value(s): "
                + ", ".join(_short(value) if value else "(missing)" for value in values)
            )
        else:
            evidence.append(f"Assertion {assertion_label}: no bearer SubjectConfirmationData correlation candidate was found.")

    if sso_flow == "idp-initiated":
        failures: list[str] = []
        if expected is not None:
            failures.append("An expected AuthnRequest ID was supplied for an explicitly IdP-initiated flow.")
        if response_value is not None:
            failures.append("IdP-initiated flow must not contain Response@InResponseTo.")
        if not assertions:
            failures.append("No plaintext assertions were available for unsolicited-response validation.")
        for assertion_label, values in assertion_candidates:
            if not values:
                failures.append(f"Assertion {assertion_label}: no bearer SubjectConfirmationData was available to check for unsolicited flow.")
            elif any(value is not None for value in values):
                failures.append(f"Assertion {assertion_label}: IdP-initiated flow must not contain bearer SubjectConfirmationData@InResponseTo.")
        if failures:
            return _check("request.correlation", "FAIL", "The explicitly IdP-initiated response contains request-correlation state or could not be checked.", evidence + failures)
        return _check(
            "request.correlation",
            "PASS",
            "The explicitly IdP-initiated response and each bearer confirmation omit InResponseTo as required for an unsolicited flow.",
            evidence,
        )

    if sso_flow == "sp-initiated" and expected is None:
        return _check(
            "request.correlation",
            "FAIL",
            "SP-initiated flow was selected but no expected AuthnRequest ID was supplied.",
            evidence + ["Supply --expected-request-id for an SP-initiated flow."],
        )
    if sso_flow == "unspecified" and expected is None:
        return _check(
            "request.correlation",
            "WARN",
            "An explicit SP-initiated or IdP-initiated flow is required for a conclusive result.",
            evidence + ["SSO flow is unspecified; correlation semantics are not asserted."],
        )
    if expected is None:
        return _check(
            "request.correlation",
            "WARN",
            "No expected AuthnRequest ID was supplied; request correlation was not asserted.",
            evidence,
        )
    expected = expected.strip()
    failures = []
    if not expected:
        failures.append("Expected AuthnRequest ID is empty after trimming surrounding whitespace.")
    if response_value != expected:
        failures.append("Response@InResponseTo is missing or does not match the expected AuthnRequest ID.")
    if not assertions:
        failures.append("No plaintext assertions were available for request-correlation validation.")
    for assertion_label, values in assertion_candidates:
        if not any(value == expected for value in values):
            failures.append(f"Assertion {assertion_label}: no bearer SubjectConfirmationData InResponseTo matches the expected AuthnRequest ID.")
    if failures:
        return _check("request.correlation", "FAIL", "Response and bearer-confirmation request correlation is missing or mismatched.", evidence + failures)
    if sso_flow == "unspecified":
        return _check(
            "request.correlation",
            "WARN",
            "The supplied request ID matches, but an explicit SSO flow is required for a conclusive result.",
            evidence + [f"Observed exact AuthnRequest ID match: {_short(expected)}; flow policy remains unspecified."],
        )
    return _check(
        "request.correlation",
        "PASS",
        "Response and each plaintext assertion have a bearer confirmation correlated to the expected AuthnRequest ID.",
        evidence + [f"Expected AuthnRequest ID (exact match): {_short(expected)}"],
    )


def _subject_confirmation_check(
    root: etree._Element,
    assertions: list[etree._Element],
    *,
    expected_recipient: str | None,
    expected_request_id: str | None,
    sso_flow: str,
    now: datetime,
    clock_skew_seconds: int,
) -> dict[str, Any]:
    """Evaluate Recipient, request correlation, and time on the same bearer candidate."""
    failures: list[str] = []
    warnings: list[str] = []
    evidence: list[str] = []
    if not assertions:
        return _check("subject.confirmation", "FAIL", "No plaintext Assertion was available for bearer confirmation validation.")

    recipient_expected = expected_recipient.strip() if expected_recipient is not None else None
    request_expected = expected_request_id.strip() if expected_request_id is not None else None
    if expected_recipient is None:
        warnings.append("No expected ACS recipient was supplied; Recipient and Destination could not be matched to trusted configuration.")
    elif not recipient_expected:
        failures.append("Expected recipient is empty after trimming surrounding whitespace.")

    if sso_flow == "unspecified":
        warnings.append("SSO flow is unspecified; a matching request ID alone is not sufficient for a conclusive result.")
    if sso_flow == "sp-initiated" or expected_request_id is not None:
        if request_expected is None or not request_expected:
            failures.append("SP-initiated validation requires a non-empty expected AuthnRequest ID.")
        elif root.get("InResponseTo") != request_expected:
            failures.append("Response@InResponseTo is missing or does not match the expected AuthnRequest ID.")
    elif sso_flow == "idp-initiated":
        if root.get("InResponseTo") is not None:
            failures.append("IdP-initiated flow must not contain Response@InResponseTo.")
    else:
        warnings.append("SSO flow is unspecified; request-correlation semantics were not asserted.")

    destination = root.get("Destination")
    if recipient_expected is not None and recipient_expected:
        if not destination or not destination.strip():
            failures.append("Response@Destination is missing; the expected ACS destination cannot be confirmed.")
        elif destination != recipient_expected:
            failures.append("Response@Destination does not match the expected ACS recipient.")
    elif not destination or not destination.strip():
        warnings.append("Response@Destination is absent and no expected destination was available for comparison.")

    skew = timedelta(seconds=clock_skew_seconds)
    usable_assertions = 0
    for assertion_index, assertion in enumerate(assertions, start=1):
        assertion_id = assertion.get("ID") or f"assertion[{assertion_index}]"
        subjects = assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Subject")
        if len(subjects) != 1:
            failures.append(f"{assertion_id}: expected exactly one direct Subject, found {len(subjects)}.")
            continue

        bearer_count = 0
        assertion_has_usable_candidate = False
        rejected_candidate_count = 0
        accepted_candidate_count = 0
        candidate_number = 0
        for confirmation in subjects[0].findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmation"):
            method = confirmation.get("Method")
            if method != BEARER_METHOD:
                continue
            bearer_count += 1
            data_nodes = confirmation.findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmationData")
            if len(data_nodes) != 1:
                candidate_number += 1
                rejected_candidate_count += 1
                evidence.append(
                    f"Assertion {assertion_id} bearer candidate {candidate_number}: rejected; expected exactly one SubjectConfirmationData, found {len(data_nodes)}."
                )
                continue

            data = data_nodes[0]
            candidate_number += 1
            candidate_failures: list[str] = []
            for attribute_name in confirmation.attrib:
                qname = etree.QName(attribute_name)
                if qname.namespace is not None or qname.localname != "Method":
                    candidate_failures.append(f"SubjectConfirmation has unhandled attribute {qname}")
            if confirmation.text and confirmation.text.strip():
                candidate_failures.append("SubjectConfirmation contains unevaluated text content")
            for child in confirmation:
                if child.tag != f"{{{SAML_ASSERTION_NS}}}SubjectConfirmationData":
                    child_name = etree.QName(child).localname if isinstance(child.tag, str) else "non-element content"
                    candidate_failures.append(f"SubjectConfirmation contains unhandled child content ({child_name})")
                if child.tail and child.tail.strip():
                    candidate_failures.append("SubjectConfirmation contains unevaluated text following a child")
            for attribute_name in data.attrib:
                qname = etree.QName(attribute_name)
                if qname.namespace is not None or qname.localname not in {
                    "Recipient", "InResponseTo", "NotBefore", "NotOnOrAfter", "Address",
                }:
                    candidate_failures.append(f"SubjectConfirmationData has unhandled attribute {qname}")
            if data.text and data.text.strip():
                candidate_failures.append("SubjectConfirmationData contains unevaluated text content")
            for child in data:
                child_name = etree.QName(child).localname if isinstance(child.tag, str) else "non-element content"
                candidate_failures.append(f"SubjectConfirmationData contains unhandled child content ({child_name})")
                if child.tail and child.tail.strip():
                    candidate_failures.append("SubjectConfirmationData contains unevaluated text following a child")

            recipient = data.get("Recipient")
            if not recipient or not recipient.strip():
                candidate_failures.append("Recipient is missing or empty")
            elif recipient_expected is not None and recipient != recipient_expected:
                candidate_failures.append("Recipient does not match the expected ACS")

            if data.get("NotBefore") is not None:
                candidate_failures.append("bearer SubjectConfirmationData must not contain NotBefore")
            not_on_or_after = data.get("NotOnOrAfter")
            if not not_on_or_after:
                candidate_failures.append("NotOnOrAfter is missing")
            else:
                try:
                    expiry = _parse_saml_time(not_on_or_after)
                    if now - skew >= expiry:
                        candidate_failures.append("NotOnOrAfter has expired beyond the configured clock skew")
                except ValueError as exc:
                    candidate_failures.append(f"NotOnOrAfter is invalid ({_short(exc)})")

            correlation = data.get("InResponseTo")
            if sso_flow == "sp-initiated" or expected_request_id is not None:
                if not request_expected:
                    candidate_failures.append("expected AuthnRequest ID is unavailable")
                elif correlation != request_expected:
                    candidate_failures.append("InResponseTo does not match the expected AuthnRequest ID")
            elif sso_flow == "idp-initiated" and correlation is not None:
                candidate_failures.append("IdP-initiated bearer confirmation must not contain InResponseTo")

            if data.get("Address") is not None:
                warnings.append(f"Assertion {assertion_id} bearer candidate {candidate_number} includes Address, which cannot be compared without the delivery client address.")

            if candidate_failures:
                rejected_candidate_count += 1
                evidence.append(
                    f"Assertion {assertion_id} bearer candidate {candidate_number}: rejected; "
                    + "; ".join(candidate_failures)
                    + "."
                )
            else:
                assertion_has_usable_candidate = True
                accepted_candidate_count += 1
                evidence.append(f"Assertion {assertion_id} bearer candidate {candidate_number}: Recipient, correlation policy, and time checks are satisfied together.")

        if assertion_has_usable_candidate and rejected_candidate_count:
            warnings.append(
                f"{assertion_id}: {rejected_candidate_count} additional bearer candidate(s) were rejected; alternative-confirmation ambiguity requires review."
            )
        if accepted_candidate_count > 1:
            warnings.append(
                f"{assertion_id}: {accepted_candidate_count} bearer candidates satisfy policy; multiple acceptable alternatives require review."
            )

        if bearer_count == 0:
            failures.append(f"{assertion_id}: no bearer SubjectConfirmation was present.")
        elif not assertion_has_usable_candidate:
            failures.append(f"{assertion_id}: no single bearer confirmation candidate satisfied the recipient, correlation, and time policy.")
        else:
            usable_assertions += 1

    if usable_assertions != len(assertions) and not failures:
        failures.append("Not every plaintext Assertion has a usable bearer confirmation.")
    if failures:
        return _check(
            "subject.confirmation",
            "FAIL",
            "At least one assertion lacks a single bearer confirmation satisfying the configured recipient, correlation, and time requirements.",
            evidence + failures + warnings,
        )
    if warnings:
        return _check(
            "subject.confirmation",
            "WARN",
            "A bearer candidate is internally consistent, but one or more external policy values or delivery-context checks are missing.",
            evidence + warnings,
        )
    return _check(
        "subject.confirmation",
        "PASS",
        "Every Assertion has at least one bearer SubjectConfirmationData that jointly satisfies Recipient, request-flow correlation, and expiry checks.",
        evidence,
    )


def _element_text(element: etree._Element | None) -> str | None:
    if element is None:
        return None
    value = "".join(element.itertext()).strip()
    return value if value else None


def _signature_block_summary(
    signature: etree._Element,
    tree: etree._ElementTree,
    *,
    include_signature_material: bool = False,
) -> dict[str, Any]:
    signed_info = signature.find(f"{{{DSIG_NS}}}SignedInfo")
    canonicalization = None
    signature_method = None
    references: list[dict[str, Any]] = []
    if signed_info is not None:
        canonicalization_node = signed_info.find(f"{{{DSIG_NS}}}CanonicalizationMethod")
        signature_method_node = signed_info.find(f"{{{DSIG_NS}}}SignatureMethod")
        canonicalization = canonicalization_node.get("Algorithm") if canonicalization_node is not None else None
        signature_method = signature_method_node.get("Algorithm") if signature_method_node is not None else None
        for reference in signed_info.findall(f"{{{DSIG_NS}}}Reference"):
            digest = reference.find(f"{{{DSIG_NS}}}DigestMethod")
            transforms_node = reference.find(f"{{{DSIG_NS}}}Transforms")
            transforms = [] if transforms_node is None else [item.get("Algorithm") for item in transforms_node.findall(f"{{{DSIG_NS}}}Transform")]
            references.append({
                "uri": reference.get("URI"),
                "digest_method": digest.get("Algorithm") if digest is not None else None,
                "transforms": transforms,
            })
    signature_value_node = signature.find(f"{{{DSIG_NS}}}SignatureValue")
    signature_value = _element_text(signature_value_node)
    signature_xml = etree.tostring(signature, encoding="unicode", with_tail=False)
    signature_summary: dict[str, Any] = {
        "location": tree.getpath(signature),
        "signature_method": signature_method,
        "canonicalization_method": canonicalization,
        "references": references,
        "signature_value_sha256": None,
        "signature_value_bytes": None,
        "signature_xml_sha256": hashlib.sha256(signature_xml.encode("utf-8")).hexdigest(),
        "key_info": {
            "present": bool(signature.findall(f"{{{DSIG_NS}}}KeyInfo")),
            "child_elements": [
                etree.QName(child).localname
                for key_info in signature.findall(f"{{{DSIG_NS}}}KeyInfo")
                for child in key_info
                if isinstance(child.tag, str)
            ],
            "policy": "reported and ignored; caller-supplied pinned certificate only",
        },
    }
    if signature_value is not None:
        compact_value = "".join(signature_value.split())
        try:
            decoded_value = base64.b64decode(compact_value, validate=True)
        except (ValueError, base64.binascii.Error):
            decoded_value = compact_value.encode("ascii", errors="replace")
        signature_summary["signature_value_sha256"] = hashlib.sha256(decoded_value).hexdigest()
        signature_summary["signature_value_bytes"] = len(decoded_value)
    if include_signature_material:
        signature_summary["signature_value"] = signature_value
        signature_summary["signature_xml"] = signature_xml
    return signature_summary


def _xsi_type(element: etree._Element) -> tuple[str | None, str, str] | None:
    """Return (namespace, local name, original text) for an xsi:type value."""
    raw = element.get(f"{{{XSI_NS}}}type")
    if raw is None:
        return None
    parts = raw.strip().split(":")
    if len(parts) == 1:
        prefix, local_name = None, parts[0]
    elif len(parts) == 2 and all(parts):
        prefix, local_name = parts
    else:
        return "", raw, raw
    return element.nsmap.get(prefix), local_name, raw


def _statement_semantics(
    element: etree._Element,
) -> tuple[str | None, str | None, bool, str | None]:
    """Return literal type, resolved type, polymorphism flag, and xsi:type text.

    Resolution is deliberately limited to the three standard statement types.
    Unknown or mismatched types remain unevaluated and are surfaced by profile
    coverage instead of being treated as their literal element name suggests.
    """
    qname = etree.QName(element)
    literal = qname.localname if qname.namespace == SAML_ASSERTION_NS else None
    effective = literal if literal in STATEMENT_TAGS else None
    xsi = _xsi_type(element)
    raw_xsi = xsi[2] if xsi is not None else None
    if xsi is not None:
        namespace, local_name, _ = xsi
        mapped = STATEMENT_TYPE_MAP.get(local_name) if namespace == SAML_ASSERTION_NS else None
        if literal in {None, "Statement"}:
            effective = mapped
        elif mapped is None or mapped != literal:
            effective = None
    elif literal == "Statement":
        effective = None
    polymorphic = xsi is not None or literal == "Statement"
    return literal, effective, polymorphic, raw_xsi


def _statement_summaries(assertion: etree._Element) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    for child in assertion:
        if not isinstance(child.tag, str):
            continue
        literal, effective, polymorphic, raw_xsi = _statement_semantics(child)
        if effective not in STATEMENT_TAGS and literal != "Statement" and literal not in STATEMENT_TAGS:
            continue
        item: dict[str, Any] = {
            "element": etree.QName(child).localname,
            "literal_type": literal,
            "effective_type": effective,
            "xsi_type": raw_xsi,
            "polymorphic": polymorphic,
            "evaluation": "UNSUPPORTED" if effective is None else "PROFILE_WARNING",
        }
        if effective == "AuthnStatement":
            item.update({
                "evaluation": "SESSION_TIME_CHECKED; authentication context policy not evaluated",
                "authn_instant": child.get("AuthnInstant"),
                "session_not_on_or_after": child.get("SessionNotOnOrAfter"),
                "session_index_present": child.get("SessionIndex") is not None,
            })
        elif effective == "AttributeStatement":
            item.update({
                "evaluation": "NOT_EVALUATED_APPLICATION_ATTRIBUTE_POLICY",
                "attribute_count": len(child.findall(f"{{{SAML_ASSERTION_NS}}}Attribute")),
            })
        elif effective == "AuthzDecisionStatement":
            resource = child.get("Resource")
            item.update({
                "evaluation": "NOT_EVALUATED_APPLICATION_AUTHORIZATION_POLICY",
                "decision": child.get("Decision"),
                "resource_sha256": hashlib.sha256(resource.encode()).hexdigest() if resource else None,
            })
        summaries.append(item)
    return summaries


def _extract_assertion_summaries(
    root: etree._Element,
    assertions: list[etree._Element],
    tree: etree._ElementTree,
    *,
    redact_subjects: bool = False,
    include_signature_material: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    response_signature_nodes = [child for child in root if child.tag == f"{{{DSIG_NS}}}Signature"]
    response_signatures = [
        _signature_block_summary(node, tree, include_signature_material=include_signature_material)
        for node in response_signature_nodes
    ]
    summaries: list[dict[str, Any]] = []
    for index, assertion in enumerate(assertions, start=1):
        issuer_nodes = assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Issuer")
        issuers = [{
            "value": _plain_text_value(node),
            "format": node.get("Format"),
            "name_qualifier": node.get("NameQualifier"),
            "sp_name_qualifier": node.get("SPNameQualifier"),
            "sp_provided_id": node.get("SPProvidedID"),
        } for node in issuer_nodes]

        subjects: list[dict[str, Any]] = []
        for subject in assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Subject"):
            identifiers: list[dict[str, Any]] = []
            for name_id in subject.findall(f"./{{{SAML_ASSERTION_NS}}}NameID"):
                value = _plain_text_value(name_id)
                identifiers.append({
                    "kind": "NameID",
                    "value": "[REDACTED]" if redact_subjects and value else value,
                    "redacted": bool(redact_subjects and value),
                    "format": name_id.get("Format"),
                    "name_qualifier": name_id.get("NameQualifier"),
                    "sp_name_qualifier": name_id.get("SPNameQualifier"),
                    "sp_provided_id": name_id.get("SPProvidedID"),
                })
            for base_id in subject.findall(f"./{{{SAML_ASSERTION_NS}}}BaseID"):
                value = _plain_text_value(base_id)
                identifiers.append({
                    "kind": "BaseID",
                    "value": "[REDACTED]" if redact_subjects and value else value,
                    "redacted": bool(redact_subjects and value),
                    "format": base_id.get("Format"),
                })
            confirmations: list[dict[str, Any]] = []
            for confirmation in subject.findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmation"):
                data_nodes = confirmation.findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmationData")
                confirmations.append({
                    "method": confirmation.get("Method"),
                    "data": [{
                        "recipient": data.get("Recipient"),
                        "in_response_to": data.get("InResponseTo"),
                        "address": data.get("Address"),
                        "not_before": data.get("NotBefore"),
                        "not_on_or_after": data.get("NotOnOrAfter"),
                    } for data in data_nodes],
                })
            subjects.append({
                "identifiers": identifiers,
                "encrypted_id_present": bool(subject.findall(f"./{{{SAML_ASSERTION_NS}}}EncryptedID")),
                "confirmations": confirmations,
            })

        conditions_summary: list[dict[str, Any]] = []
        for conditions in assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Conditions"):
            restrictions = []
            for restriction in conditions.findall(f"./{{{SAML_ASSERTION_NS}}}AudienceRestriction"):
                restrictions.append([_plain_text_value(audience) for audience in restriction.findall(f"./{{{SAML_ASSERTION_NS}}}Audience")])
            proxy_restrictions = []
            for restriction in conditions.findall(f"./{{{SAML_ASSERTION_NS}}}ProxyRestriction"):
                proxy_restrictions.append({
                    "count": restriction.get("Count"),
                    "audiences": [_plain_text_value(audience) for audience in restriction.findall(f"./{{{SAML_ASSERTION_NS}}}Audience")],
                })
            conditions_summary.append({
                "not_before": conditions.get("NotBefore"),
                "not_on_or_after": conditions.get("NotOnOrAfter"),
                "audience_restrictions": restrictions,
                "one_time_use": bool(conditions.findall(f"./{{{SAML_ASSERTION_NS}}}OneTimeUse")),
                "proxy_restrictions": proxy_restrictions,
            })

        signature_nodes = assertion.xpath(".//ds:Signature", namespaces=NS)
        summaries.append({
            "index": index,
            "identifier": assertion.get("ID") or assertion.get("AssertionID"),
            "xml_path": tree.getpath(assertion),
            "issuer": issuers,
            "subjects": subjects,
            "conditions": conditions_summary,
            "statements": _statement_summaries(assertion),
            "signature_blocks": [
                _signature_block_summary(node, tree, include_signature_material=include_signature_material)
                for node in signature_nodes
            ],
            "response_signature_block_indices": list(range(1, len(response_signatures) + 1)),
        })

    encrypted_nodes = root.xpath(".//saml:EncryptedAssertion", namespaces=NS)
    encrypted_summaries = [{
        "xml_path": tree.getpath(node),
        "inspectable": False,
        "reason": "EncryptedAssertion content is not decrypted by SentrySAML.",
    } for node in encrypted_nodes]
    return summaries, response_signatures, encrypted_summaries


def _extraction_check(assertion_summaries: list[dict[str, Any]]) -> dict[str, Any]:
    if not assertion_summaries:
        return _check("assertion.extraction", "FAIL", "No plaintext assertion details could be extracted.")
    evidence = []
    for assertion in assertion_summaries:
        issuer_values = [item["value"] for item in assertion["issuer"] if item["value"]]
        evidence.append(
            f"Assertion {assertion['index']}: ID={assertion['identifier'] or '(missing)'}, "
            f"issuer(s)={', '.join(issuer_values) or '(missing)'}, subjects={len(assertion['subjects'])}, "
            f"conditions={len(assertion['conditions'])}, statements={len(assertion.get('statements', []))}, assertion signature blocks={len(assertion['signature_blocks'])}, "
            f"Response signature blocks linked={len(assertion['response_signature_block_indices'])}."
        )
    return _check("assertion.extraction", "PASS", f"Extracted issuer, subject, conditions, and signature-block details for {len(assertion_summaries)} assertion(s).", evidence)


def _profile_coverage_check(root: etree._Element, assertions: list[etree._Element]) -> dict[str, Any]:
    """Warn whenever security-relevant content is outside diagnostic profile v2."""
    findings: list[str] = []
    tree = root.getroottree()
    statement_nodes: set[int] = set()
    for assertion in assertions:
        for child in assertion:
            if not isinstance(child.tag, str):
                continue
            literal, effective, _, _ = _statement_semantics(child)
            if literal == "Statement" or literal in STATEMENT_TAGS or effective in STATEMENT_TAGS:
                statement_nodes.add(id(child))

    allowed_root_attributes = {"ID", "InResponseTo", "Version", "IssueInstant", "Destination", "Consent"}
    for attribute_name in root.attrib:
        qname = etree.QName(attribute_name)
        if qname.namespace == XSI_NS and qname.localname == "type":
            continue
        if qname.namespace is not None or qname.localname not in allowed_root_attributes:
            findings.append(f"Response at {tree.getpath(root)} has unhandled attribute {qname}.")
    consent = root.get("Consent")
    if consent is not None:
        findings.append(
            f"Response@Consent={_short(consent) or '(empty)'} is present; the tool cannot verify the underlying consent decision or its evidence."
        )

    for index, assertion in enumerate(assertions, start=1):
        label = assertion.get("ID") or f"assertion[{index}]"
        for attribute_name in assertion.attrib:
            qname = etree.QName(attribute_name)
            if qname.namespace == XSI_NS and qname.localname == "type":
                continue
            if qname.namespace is not None or qname.localname not in {"ID", "Version", "IssueInstant"}:
                findings.append(f"{label}: Assertion has unhandled attribute {qname}.")

    for node in root.xpath("./saml:Issuer | ./saml:Assertion/saml:Issuer | .//saml:NameID", namespaces=NS):
        for attribute_name in node.attrib:
            qname = etree.QName(attribute_name)
            if qname.namespace == XSI_NS and qname.localname == "type":
                continue
            if qname.namespace is not None or qname.localname not in {"Format", "NameQualifier", "SPNameQualifier", "SPProvidedID"}:
                findings.append(f"Identity element at {tree.getpath(node)} has unhandled attribute {qname}.")

    for message in root.xpath("./samlp:Status/samlp:StatusMessage", namespaces=NS):
        text = _plain_text_value(message)
        digest = hashlib.sha256((text or "").encode("utf-8")).hexdigest()[:12]
        findings.append(
            f"StatusMessage at {tree.getpath(message)} is present (text length={len(text or '')}, SHA-256={digest}…); its semantics are not interpreted."
        )
        for attribute_name in message.attrib:
            findings.append(f"StatusMessage at {tree.getpath(message)} has unhandled attribute {etree.QName(attribute_name)}.")

    # xsi:type can change the semantics of any element, not only Statements.
    # Unknown polymorphism is always inconclusive even when the literal tag looks safe.
    for node in root.iter():
        if not isinstance(node.tag, str) or id(node) in statement_nodes:
            continue
        xsi = _xsi_type(node)
        if xsi is not None:
            findings.append(
                f"{tree.getpath(node)} uses xsi:type={_short(xsi[2])!r}; type-specific semantics are outside the evaluated profile."
            )

    for node in root.xpath(".//saml:EncryptedAssertion", namespaces=NS)[:20]:
        findings.append(f"EncryptedAssertion at {tree.getpath(node)} is not decrypted or inspected.")
    for extension in root.findall(f"./{{{SAML_PROTOCOL_NS}}}Extensions"):
        extension_children = [child for child in extension if isinstance(child.tag, str)]
        if extension_children:
            findings.append(
                f"Response Extensions at {tree.getpath(extension)} contain {len(extension_children)} element(s) outside the evaluated profile."
            )
    for detail in root.xpath("./samlp:Status/samlp:StatusDetail", namespaces=NS):
        findings.append(f"StatusDetail at {tree.getpath(detail)} is present but its content and extension semantics are not interpreted.")
        for attribute_name in detail.attrib:
            findings.append(f"StatusDetail at {tree.getpath(detail)} has unhandled attribute {etree.QName(attribute_name)}.")
        if detail.text and detail.text.strip():
            findings.append(f"StatusDetail at {tree.getpath(detail)} contains text that is not interpreted.")
    for status_code in root.xpath("./samlp:Status//samlp:StatusCode", namespaces=NS):
        for attribute_name in status_code.attrib:
            qname = etree.QName(attribute_name)
            if qname.namespace is not None or qname.localname != "Value":
                findings.append(f"StatusCode at {tree.getpath(status_code)} has unhandled attribute {qname}.")
        if status_code.text and status_code.text.strip():
            findings.append(f"StatusCode at {tree.getpath(status_code)} contains unhandled text content.")

    nonstatement_tags = {
        f"{{{SAML_ASSERTION_NS}}}Issuer",
        f"{{{DSIG_NS}}}Signature",
        f"{{{SAML_ASSERTION_NS}}}Subject",
        f"{{{SAML_ASSERTION_NS}}}Conditions",
        f"{{{SAML_ASSERTION_NS}}}Advice",
    }
    statement_reasons = {
        "AuthnStatement": "authentication-context and authentication-method policy are not enforced; session time bounds are checked separately",
        "AttributeStatement": "attribute values are not evaluated as application authorization policy",
        "AuthzDecisionStatement": "authorization-decision semantics are not enforced",
    }
    for index, assertion in enumerate(assertions, start=1):
        label = assertion.get("ID") or f"assertion[{index}]"
        for advice in assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Advice"):
            if len(advice):
                findings.append(f"{label}: Assertion Advice is present but its references/embedded content are not evaluated.")

        for child in assertion:
            if not isinstance(child.tag, str) or child.tag in nonstatement_tags:
                continue
            literal, effective, polymorphic, raw_xsi = _statement_semantics(child)
            qname = etree.QName(child)
            if effective in STATEMENT_TAGS:
                reason = statement_reasons[effective]
                if polymorphic:
                    findings.append(
                        f"{label}: polymorphic {qname.localname} resolved as {effective} via xsi:type={_short(raw_xsi)}; {reason}."
                    )
                else:
                    findings.append(f"{label}: {effective} is present; {reason}.")
                if effective == "AuthnStatement":
                    for detail in child:
                        if not isinstance(detail.tag, str):
                            continue
                        detail_name = etree.QName(detail).localname
                        findings.append(f"{label}: AuthnStatement detail {detail_name} is inventoried but not enforced as authentication policy.")
                elif effective == "AuthzDecisionStatement":
                    for detail in child:
                        if isinstance(detail.tag, str) and etree.QName(detail).localname == "Evidence":
                            findings.append(f"{label}: AuthzDecisionStatement Evidence is not evaluated.")
            else:
                findings.append(
                    f"{label}: direct element {qname} (literal type={literal}, xsi:type={_short(raw_xsi)}) is an unrecognized statement/extension and was not evaluated."
                )

        for subject in assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Subject"):
            if subject.findall(f"./{{{SAML_ASSERTION_NS}}}EncryptedID"):
                findings.append(f"{label}: EncryptedID is present but not decrypted or matched to a trusted identity policy.")
            for name_id in subject.findall(f"./{{{SAML_ASSERTION_NS}}}NameID"):
                name_format = name_id.get("Format")
                if name_format is not None and name_format not in RECOGNIZED_NAMEID_FORMATS:
                    findings.append(
                        f"{label}: NameID Format {_short(name_format)!r} is outside the recognized opaque-identifier formats."
                    )
                for attribute_name in ("NameQualifier", "SPNameQualifier", "SPProvidedID"):
                    if name_id.get(attribute_name) is not None:
                        findings.append(
                            f"{label}: NameID@{attribute_name} is present but no trusted qualifier-comparison policy was supplied."
                        )
            for base_id in subject.findall(f"./{{{SAML_ASSERTION_NS}}}BaseID"):
                findings.append(f"{label}: abstract BaseID content is present but its extension semantics are not evaluated.")

            for confirmation in subject.findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmation"):
                method = confirmation.get("Method")
                if method != BEARER_METHOD:
                    findings.append(
                        f"{label}: SubjectConfirmation method {_short(method or '(missing)')} is outside the evaluated bearer profile."
                    )
                for attribute_name in confirmation.attrib:
                    qname = etree.QName(attribute_name)
                    if qname.namespace is not None or qname.localname != "Method":
                        findings.append(
                            f"{label}: SubjectConfirmation at {tree.getpath(confirmation)} has unhandled attribute {qname} outside the evaluated profile."
                        )
                if confirmation.text and confirmation.text.strip():
                    findings.append(f"{label}: SubjectConfirmation at {tree.getpath(confirmation)} contains unevaluated text content.")
                for child in confirmation:
                    if child.tag != f"{{{SAML_ASSERTION_NS}}}SubjectConfirmationData":
                        child_name = etree.QName(child).localname if isinstance(child.tag, str) else "non-element content"
                        findings.append(f"{label}: SubjectConfirmation at {tree.getpath(confirmation)} contains unhandled child content ({child_name}).")
                    if child.tail and child.tail.strip():
                        findings.append(f"{label}: SubjectConfirmation at {tree.getpath(confirmation)} contains unevaluated text following a child.")
                for data in confirmation.findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmationData"):
                    allowed_data_attributes = {"Recipient", "InResponseTo", "NotBefore", "NotOnOrAfter", "Address"}
                    for attribute_name in data.attrib:
                        qname = etree.QName(attribute_name)
                        if qname.namespace is not None or qname.localname not in allowed_data_attributes:
                            findings.append(
                                f"{label}: SubjectConfirmationData at {tree.getpath(data)} has unhandled attribute {qname} outside the evaluated profile."
                            )
                    if data.text and data.text.strip():
                        findings.append(f"{label}: SubjectConfirmationData at {tree.getpath(data)} contains unevaluated text content.")
                    for child in data:
                        child_name = etree.QName(child).localname if isinstance(child.tag, str) else "non-element content"
                        findings.append(f"{label}: SubjectConfirmationData at {tree.getpath(data)} contains unhandled child content ({child_name}).")
                        if child.tail and child.tail.strip():
                            findings.append(f"{label}: SubjectConfirmationData at {tree.getpath(data)} contains unevaluated text following a child.")

        for conditions in assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Conditions"):
            for attribute_name in conditions.attrib:
                qname = etree.QName(attribute_name)
                if qname.namespace is not None or qname.localname not in {"NotBefore", "NotOnOrAfter"}:
                    findings.append(f"{label}: Conditions has unhandled attribute {qname}.")
            for child in conditions:
                if not isinstance(child.tag, str):
                    continue
                if child.tag == f"{{{SAML_ASSERTION_NS}}}AudienceRestriction":
                    for attribute_name in child.attrib:
                        findings.append(f"{label}: AudienceRestriction has unhandled attribute {etree.QName(attribute_name)}.")
                    continue
                local_name = etree.QName(child).localname
                if child.tag == f"{{{SAML_ASSERTION_NS}}}ProxyRestriction":
                    findings.append(f"{label}: ProxyRestriction is reported but proxy-chain semantics are not enforced.")
                elif child.tag == f"{{{SAML_ASSERTION_NS}}}OneTimeUse":
                    findings.append(f"{label}: OneTimeUse is not enforceable by this diagnostic tool or its local inspection history.")
                else:
                    findings.append(f"{label}: Conditions child {local_name} is outside the evaluated profile.")

    for node in root.xpath(".//saml:EncryptedAttribute", namespaces=NS)[:20]:
        findings.append(f"EncryptedAttribute at {tree.getpath(node)} is not decrypted or evaluated.")

    if findings:
        evidence = findings[:30]
        if len(findings) > len(evidence):
            evidence.append(f"{len(findings) - len(evidence)} additional unsupported-profile finding(s) omitted.")
        result = _check(
            "profile.coverage",
            "WARN",
            "Security-relevant SAML content is present outside diagnostic profile v2; the result is inconclusive.",
            evidence,
        )
    else:
        result = _check(
            "profile.coverage",
            "PASS",
            "No unsupported conditions, encrypted content, polymorphic types, or unevaluated statements were detected within diagnostic profile v2.",
            ["Recognized NameID formats are treated as opaque identifiers; this is not an application identity or authorization decision."],
        )
    result["profile_id"] = "sentrysaml-diagnostic-v2"
    return result


def _parse_saml_time(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timezone is required")
    return parsed.astimezone(timezone.utc)


def _assess_time_bounds(element: etree._Element, now: datetime, skew: timedelta) -> tuple[bool | None, list[str], bool]:
    """Return (valid, evidence, has_any_bound); valid is None when undated."""
    raw_before = element.get("NotBefore")
    raw_after = element.get("NotOnOrAfter")
    present = raw_before is not None or raw_after is not None
    if not present:
        return None, ["no NotBefore/NotOnOrAfter attributes"], False

    notes: list[str] = []
    parsed_before: datetime | None = None
    parsed_after: datetime | None = None
    valid = True
    if raw_before is not None:
        try:
            parsed_before = _parse_saml_time(raw_before)
            notes.append(f"NotBefore={_short(raw_before)}")
            if now + skew < parsed_before:
                valid = False
                notes.append("NotBefore is in the future beyond configured clock skew")
        except ValueError as exc:
            valid = False
            notes.append(f"invalid NotBefore={_short(raw_before)} ({exc})")
    if raw_after is not None:
        try:
            parsed_after = _parse_saml_time(raw_after)
            notes.append(f"NotOnOrAfter={_short(raw_after)}")
            if now - skew >= parsed_after:
                valid = False
                notes.append("NotOnOrAfter has expired beyond configured clock skew")
        except ValueError as exc:
            valid = False
            notes.append(f"invalid NotOnOrAfter={_short(raw_after)} ({exc})")
    if parsed_before is not None and parsed_after is not None and parsed_before >= parsed_after:
        valid = False
        notes.append("NotBefore is not earlier than NotOnOrAfter")
    if (raw_before is None) != (raw_after is None):
        notes.append("only one side of the time window is bounded")
    return valid, notes, True


def _time_check(assertions: list[etree._Element], now: datetime, skew_seconds: int) -> dict[str, Any]:
    if not assertions:
        return _check("conditions.time_window", "SKIP", "No plaintext assertions were available for time validation.")

    skew = timedelta(seconds=skew_seconds)
    failures: list[str] = []
    warnings: list[str] = []
    evidence: list[str] = [f"Evaluation time: {_iso(now)}; allowed clock skew: {skew_seconds} second(s)."]
    any_bound = False

    for index, assertion in enumerate(assertions, start=1):
        assertion_id = assertion.get("ID") or f"assertion[{index}]"
        before_failure_count = len(failures)
        condition_elements = assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Conditions")
        if len(condition_elements) > 1:
            failures.append(f"{assertion_id}: found {len(condition_elements)} Conditions elements; expected at most one.")
        assertion_has_time = False
        for condition in condition_elements:
            valid, notes, has_bound = _assess_time_bounds(condition, now, skew)
            if has_bound:
                any_bound = True
                assertion_has_time = True
            label = f"{assertion_id} Conditions"
            evidence.append(f"{label}: " + "; ".join(notes))
            if valid is False:
                failures.append(f"{label}: time window is invalid.")
            elif has_bound and ((condition.get("NotBefore") is None) != (condition.get("NotOnOrAfter") is None)):
                warnings.append(f"{label}: only one time-window bound is present.")
            elif not has_bound:
                warnings.append(f"{label}: no time-window bounds are present.")

        authn_statements: list[tuple[etree._Element, str | None]] = []
        for child in assertion:
            if not isinstance(child.tag, str):
                continue
            _, effective, _, raw_xsi = _statement_semantics(child)
            if effective == "AuthnStatement":
                authn_statements.append((child, raw_xsi))
        if len(authn_statements) > 1:
            warnings.append(
                f"{assertion_id}: multiple AuthnStatements are present; profile v2 conservatively requires every session bound to be valid."
            )
        for statement_number, (statement, raw_xsi) in enumerate(authn_statements, start=1):
            statement_label = f"{assertion_id} AuthnStatement {statement_number}"
            if raw_xsi:
                statement_label += f" (xsi:type={_short(raw_xsi)})"
            authn_instant = statement.get("AuthnInstant")
            if not authn_instant:
                failures.append(f"{statement_label}: AuthnInstant is missing.")
            else:
                try:
                    instant = _parse_saml_time(authn_instant)
                    evidence.append(f"{statement_label} AuthnInstant: {_short(authn_instant)}.")
                    if instant > now + skew:
                        failures.append(f"{statement_label}: AuthnInstant is in the future beyond configured clock skew.")
                except ValueError as exc:
                    failures.append(f"{statement_label}: invalid AuthnInstant ({_short(exc)}).")
            session_expiry = statement.get("SessionNotOnOrAfter")
            if session_expiry is None:
                warnings.append(f"{statement_label}: SessionNotOnOrAfter is absent; session lifetime is not bounded.")
            else:
                any_bound = True
                assertion_has_time = True
                try:
                    expiry = _parse_saml_time(session_expiry)
                    evidence.append(f"{statement_label} SessionNotOnOrAfter: {_short(session_expiry)}.")
                    if now - skew >= expiry:
                        failures.append(f"{statement_label}: SessionNotOnOrAfter has expired beyond configured clock skew.")
                except ValueError as exc:
                    failures.append(f"{statement_label}: invalid SessionNotOnOrAfter ({_short(exc)}).")
            if statement.get("SessionIndex") is not None:
                evidence.append(f"{statement_label}: SessionIndex is present; session-index correlation policy is not evaluated.")

        timed_confirmation_candidates: list[tuple[etree._Element, bool, list[str]]] = []
        unbounded_confirmation_candidates = 0
        for subject in assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Subject"):
            for confirmation in subject.findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmation"):
                for data in confirmation.findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmationData"):
                    valid, notes, has_bound = _assess_time_bounds(data, now, skew)
                    if has_bound:
                        any_bound = True
                        assertion_has_time = True
                        timed_confirmation_candidates.append((data, bool(valid), notes))
                    else:
                        unbounded_confirmation_candidates += 1

        if timed_confirmation_candidates:
            valid_candidates = [candidate for candidate in timed_confirmation_candidates if candidate[1]]
            for candidate_no, (_, candidate_valid, notes) in enumerate(timed_confirmation_candidates, start=1):
                evidence.append(f"{assertion_id} SubjectConfirmationData candidate {candidate_no}: " + "; ".join(notes))
            if valid_candidates:
                evidence.append(f"{assertion_id}: {len(valid_candidates)} timed SubjectConfirmationData candidate(s) remain valid.")
                if unbounded_confirmation_candidates:
                    warnings.append(
                        f"{assertion_id}: {unbounded_confirmation_candidates} unbounded SubjectConfirmationData alternative(s) remain unevaluated."
                    )
            elif unbounded_confirmation_candidates:
                warnings.append(
                    f"{assertion_id}: all bounded SubjectConfirmationData candidates are invalid, but an unbounded alternative exists."
                )
            else:
                failures.append(f"{assertion_id}: every bounded SubjectConfirmationData candidate is invalid.")
        if not assertion_has_time:
            warnings.append(f"{assertion_id}: no Conditions or SubjectConfirmationData time bounds were present.")
        elif len(failures) == before_failure_count and unbounded_confirmation_candidates:
            evidence.append(f"{assertion_id}: {unbounded_confirmation_candidates} SubjectConfirmationData alternative(s) have no time bounds.")

    if failures:
        return _check("conditions.time_window", "FAIL", "One or more condition, bearer-confirmation, or authentication-session time bounds are invalid.", evidence + failures + warnings)
    if warnings or not any_bound:
        if not any_bound and not warnings:
            warnings.append("No time bounds were present in the inspected assertions.")
        return _check("conditions.time_window", "WARN", "Time constraints were incomplete or included an unbounded alternative.", evidence + warnings)
    return _check("conditions.time_window", "PASS", "All inspected condition, bearer-confirmation, and authentication-session time bounds are valid within the configured clock skew.", evidence)


def _audience_values(assertions: list[etree._Element]) -> list[str]:
    values: list[str] = []
    for assertion in assertions:
        for audience in assertion.xpath("./saml:Conditions/saml:AudienceRestriction/saml:Audience", namespaces=NS):
            text = _plain_text_value(audience)
            if text:
                values.append(text)
    return values


def _audience_check(assertions: list[etree._Element], expected: str | None) -> dict[str, Any]:
    observed = _audience_values(assertions)
    if expected is None:
        evidence = [f"Observed audience value: {_short(value)}" for value in observed[:20]]
        if len(observed) > 20:
            evidence.append(f"{len(observed) - 20} additional audience value(s) omitted")
        return _check("audience", "SKIP", "No expected audience was supplied; audience values were inventoried but not matched.", evidence)
    if not assertions:
        return _check("audience", "FAIL", "No plaintext assertions were available for audience validation.")

    expected = expected.strip()
    failures: list[str] = []
    evidence: list[str] = [f"Expected audience (exact match): {_short(expected)}"]
    for index, assertion in enumerate(assertions, start=1):
        assertion_id = assertion.get("ID") or f"assertion[{index}]"
        restrictions = assertion.xpath("./saml:Conditions/saml:AudienceRestriction", namespaces=NS)
        if not restrictions:
            failures.append(f"{assertion_id}: no AudienceRestriction is present.")
            continue
        for restriction_index, restriction in enumerate(restrictions, start=1):
            values = [_plain_text_value(node) for node in restriction.findall(f"{{{SAML_ASSERTION_NS}}}Audience")]
            values = [value for value in values if value]
            evidence.append(f"{assertion_id} restriction {restriction_index}: {', '.join(_short(v) for v in values) or '(empty)'}")
            # SAML semantics: restrictions are conjunctive; audiences within one restriction are alternatives.
            if expected not in values:
                failures.append(f"{assertion_id} restriction {restriction_index}: expected audience is absent.")
    if failures:
        return _check("audience", "FAIL", "The expected audience did not satisfy every AudienceRestriction.", evidence + failures)
    return _check("audience", "PASS", "The expected audience appears in every AudienceRestriction.", evidence)


def _recipient_check(root: etree._Element, assertions: list[etree._Element], expected: str | None) -> dict[str, Any]:
    observed: list[str] = []
    if expected is None:
        for assertion in assertions:
            for node in assertion.xpath("./saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData[@Recipient]", namespaces=NS):
                value = node.get("Recipient") or ""
                if value.strip():
                    observed.append(value)
        evidence = [f"Observed SubjectConfirmationData Recipient: {_short(value)}" for value in observed[:20]]
        if len(observed) > 20:
            evidence.append(f"{len(observed) - 20} additional recipient value(s) omitted")
        return _check("recipient", "SKIP", "No expected recipient was supplied; recipient values were inventoried but not matched.", evidence)
    if not assertions:
        return _check("recipient", "FAIL", "No plaintext assertions were available for recipient validation.")

    expected = expected.strip()
    evidence: list[str] = [f"Expected recipient (exact match): {_short(expected)}"]
    failures: list[str] = []
    warnings: list[str] = []
    destination = root.get("Destination")
    if destination is None or not destination.strip():
        warnings.append("Response@Destination is absent; SubjectConfirmationData Recipient is checked separately.")
    elif destination != expected:
        failures.append(f"Response@Destination={_short(destination)} does not match the expected recipient.")
    else:
        evidence.append("Response@Destination matches.")

    total_candidates = 0
    assertions_without_candidate = 0
    for index, assertion in enumerate(assertions, start=1):
        assertion_id = assertion.get("ID") or f"assertion[{index}]"
        candidates: list[tuple[str | None, str | None]] = []
        for subject in assertion.findall(f"./{{{SAML_ASSERTION_NS}}}Subject"):
            for confirmation in subject.findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmation"):
                method = confirmation.get("Method")
                # For an ACS/recipient check, bearer confirmations are relevant. A missing Method is
                # retained as a candidate but reported as nonstandard rather than silently ignored.
                if method not in {BEARER_METHOD, None}:
                    continue
                for data in confirmation.findall(f"./{{{SAML_ASSERTION_NS}}}SubjectConfirmationData"):
                    candidates.append((method, data.get("Recipient")))
        total_candidates += len(candidates)
        if not candidates:
            assertions_without_candidate += 1
            warnings.append(f"{assertion_id}: no bearer SubjectConfirmationData candidate was present.")
            continue
        matches = [item for item in candidates if item[1] is not None and item[1] == expected]
        displayed = [f"{_short(value) if value else '(missing)'}" for _, value in candidates]
        evidence.append(f"{assertion_id} bearer recipient candidate(s): {', '.join(displayed)}")
        if any(method is None for method, _ in candidates):
            warnings.append(f"{assertion_id}: a SubjectConfirmation candidate has no Method attribute.")
        if not matches:
            failures.append(f"{assertion_id}: none of its bearer recipient alternatives matches the expected recipient.")
        elif len(candidates) > len(matches):
            evidence.append(f"{assertion_id}: at least one alternative matches; other alternatives are not selected by this exact-match check.")

    if total_candidates == 0:
        failures.append("No bearer SubjectConfirmationData recipient candidates were found in the response.")
    if failures:
        return _check("recipient", "FAIL", "The expected recipient was not satisfied by the response and its bearer confirmations.", evidence + failures + warnings)
    if warnings:
        return _check("recipient", "WARN", "A matching bearer recipient was found, but recipient coverage is incomplete or Response@Destination is absent.", evidence + warnings)
    return _check("recipient", "PASS", "Response Destination and bearer SubjectConfirmationData recipient values match the expected recipient.", evidence)


def _signature_preflight(
    signature: etree._Element,
    target: etree._Element,
    id_index: dict[str, list[tuple[etree._Element, str]]],
    tree: etree._ElementTree,
) -> tuple[list[str], dict[str, str]]:
    errors: list[str] = []
    details: dict[str, str] = {}
    expected_id = target.get("ID")
    details["target_id"] = expected_id or "(missing ID)"
    signed_info_tag = f"{{{DSIG_NS}}}SignedInfo"
    signature_value_tag = f"{{{DSIG_NS}}}SignatureValue"
    key_info_tag = f"{{{DSIG_NS}}}KeyInfo"
    direct_children = [child.tag for child in signature if isinstance(child.tag, str)]
    allowed_signature_children = {signed_info_tag, signature_value_tag, key_info_tag}
    if any(tag not in allowed_signature_children for tag in direct_children):
        errors.append("Signature contains unsupported direct child content such as Object")
    if direct_children not in ([signed_info_tag, signature_value_tag], [signed_info_tag, signature_value_tag, key_info_tag]):
        errors.append("Signature children must be SignedInfo, SignatureValue, and optional KeyInfo in that order")
    if len(signature.findall(signed_info_tag)) != 1 or len(signature.findall(signature_value_tag)) != 1:
        errors.append("Signature must contain exactly one direct SignedInfo and one direct SignatureValue")
    if len(signature.findall(key_info_tag)) > 1:
        errors.append("Signature must not contain multiple KeyInfo elements")
    if not expected_id or not expected_id.strip():
        errors.append("signed Response/Assertion has no non-empty uppercase ID attribute")
    else:
        occurrences = id_index.get(expected_id, [])
        if len(occurrences) != 1 or occurrences[0][0] is not target or occurrences[0][1] != "ID":
            errors.append("signed element ID is not a unique uppercase ID attribute in the document")

    infos = signature.findall(f"{{{DSIG_NS}}}SignedInfo")
    if len(infos) != 1:
        errors.append("Signature must contain exactly one SignedInfo")
        signed_info = None
    else:
        signed_info = infos[0]

    if signed_info is not None:
        canon_methods = signed_info.findall(f"{{{DSIG_NS}}}CanonicalizationMethod")
        sig_methods = signed_info.findall(f"{{{DSIG_NS}}}SignatureMethod")
        references = signed_info.findall(f"{{{DSIG_NS}}}Reference")
        signed_info_children = [child.tag for child in signed_info if isinstance(child.tag, str)]
        expected_signed_info_children = [
            f"{{{DSIG_NS}}}CanonicalizationMethod",
            f"{{{DSIG_NS}}}SignatureMethod",
            f"{{{DSIG_NS}}}Reference",
        ]
        if signed_info_children != expected_signed_info_children:
            errors.append("SignedInfo must contain exactly one CanonicalizationMethod, SignatureMethod, and Reference in that order")
        if len(canon_methods) != 1:
            errors.append("SignedInfo must contain exactly one CanonicalizationMethod")
        else:
            algorithm = canon_methods[0].get("Algorithm", "")
            details["signed_info_c14n"] = algorithm or "(missing Algorithm)"
            if algorithm not in CANONICALIZATION_ALGORITHMS:
                errors.append(f"unsupported SignedInfo canonicalization algorithm: {_short(algorithm)}")
            parameters = [child.tag for child in canon_methods[0] if isinstance(child.tag, str)]
            allowed_parameters = {f"{{{EXC_C14N_NS}}}InclusiveNamespaces"} if algorithm == f"{EXC_C14N_NS}" else set()
            if any(tag not in allowed_parameters for tag in parameters) or len(parameters) > 1:
                errors.append("SignedInfo canonicalization method contains unsupported parameters")
        if len(sig_methods) != 1:
            errors.append("SignedInfo must contain exactly one SignatureMethod")
        else:
            algorithm = sig_methods[0].get("Algorithm", "")
            details["signature_method"] = algorithm or "(missing Algorithm)"
            if algorithm not in SIGNATURE_ALGORITHMS:
                errors.append(f"signature algorithm is not in the SHA-2 RSA/ECDSA allow-list: {_short(algorithm)}")
            if any(isinstance(child.tag, str) for child in sig_methods[0]):
                errors.append("SignatureMethod contains unsupported parameters")
        if len(references) != 1:
            errors.append("Signature must contain exactly one Reference")
        else:
            reference = references[0]
            reference_children = [child.tag for child in reference if isinstance(child.tag, str)]
            expected_reference_children = [
                f"{{{DSIG_NS}}}Transforms",
                f"{{{DSIG_NS}}}DigestMethod",
                f"{{{DSIG_NS}}}DigestValue",
            ]
            if reference_children != expected_reference_children:
                errors.append("Reference must contain exactly Transforms, DigestMethod, and DigestValue in that order")
            if any(attr_name != "URI" for attr_name in reference.attrib):
                errors.append("Reference contains unsupported attributes")
            uri = reference.get("URI", "")
            details["reference_uri"] = uri or "(empty URI)"
            if not expected_id or uri != f"#{expected_id}":
                errors.append("Reference URI must point exactly to the enclosing Response/Assertion ID")
            digest_methods = reference.findall(f"{{{DSIG_NS}}}DigestMethod")
            if len(digest_methods) != 1:
                errors.append("Reference must contain exactly one DigestMethod")
            else:
                digest_algorithm = digest_methods[0].get("Algorithm", "")
                details["digest_method"] = digest_algorithm or "(missing Algorithm)"
                if digest_algorithm not in DIGEST_ALGORITHMS:
                    errors.append(f"digest algorithm is not in the SHA-2 allow-list: {_short(digest_algorithm)}")
                if any(isinstance(child.tag, str) for child in digest_methods[0]):
                    errors.append("DigestMethod contains unsupported parameters")

            digest_values = reference.findall(f"{{{DSIG_NS}}}DigestValue")
            if len(digest_values) != 1:
                errors.append("Reference must contain exactly one DigestValue")
            elif any(isinstance(child.tag, str) for child in digest_values[0]):
                errors.append("DigestValue contains unexpected child elements")

            transforms_containers = reference.findall(f"{{{DSIG_NS}}}Transforms")
            if len(transforms_containers) != 1:
                errors.append("Reference must contain exactly one Transforms element")
            transforms_container = transforms_containers[0] if len(transforms_containers) == 1 else None
            transforms = [] if transforms_container is None else transforms_container.findall(f"{{{DSIG_NS}}}Transform")
            if transforms_container is not None and any(
                isinstance(child.tag, str) and child.tag != f"{{{DSIG_NS}}}Transform"
                for child in transforms_container
            ):
                errors.append("Transforms contains unsupported child elements")
            transform_algorithms = [item.get("Algorithm", "") for item in transforms]
            details["reference_transforms"] = ",".join(transform_algorithms) or "(none)"
            if len(transforms) != 2 or len(transform_algorithms) != 2:
                errors.append("Reference must use exactly the enveloped-signature transform followed by one approved canonicalization transform")
            else:
                if transform_algorithms[0] != ENVELOPED_TRANSFORM:
                    errors.append("first Reference transform must be enveloped-signature")
                if transform_algorithms[1] not in CANONICALIZATION_ALGORITHMS:
                    errors.append(f"unsupported Reference canonicalization transform: {_short(transform_algorithms[1])}")
                for transform in transforms:
                    transform_algorithm = transform.get("Algorithm", "")
                    children = [child for child in transform if isinstance(child.tag, str)]
                    allowed_children = {f"{{{EXC_C14N_NS}}}InclusiveNamespaces"} if transform_algorithm == f"{EXC_C14N_NS}" else set()
                    if any(child.tag not in allowed_children for child in children) or len(children) > 1:
                        errors.append("Reference transform contains unsupported parameters")
                        break

    if signature.xpath(".//ds:RetrievalMethod", namespaces=NS):
        errors.append("KeyInfo RetrievalMethod is not accepted")
    if signature.xpath(".//dsig11:KeyInfoReference", namespaces={"dsig11": DSIG11_NS}):
        errors.append("XMLDSig 1.1 KeyInfoReference is not accepted")
    for key_info in signature.findall(f"{{{DSIG_NS}}}KeyInfo"):
        allowed_key_info_children = {
            f"{{{DSIG_NS}}}KeyName",
            f"{{{DSIG_NS}}}KeyValue",
            f"{{{DSIG_NS}}}X509Data",
        }
        if any(isinstance(child.tag, str) and child.tag not in allowed_key_info_children for child in key_info):
            errors.append("KeyInfo contains unsupported or externally resolved child content")
    # A Reference anywhere except SignedInfo is not part of the supported SAML signature profile.
    if len(signature.xpath(".//ds:Reference", namespaces=NS)) != 1:
        errors.append("Signature contains an unexpected additional Reference element")
    return errors, details


def _signature_check(
    root: etree._Element,
    tree: etree._ElementTree,
    assertions: list[etree._Element],
    id_index: dict[str, list[tuple[etree._Element, str]]],
    id_problems: list[str],
    certificate_path: str | Path | None,
    certificate_bytes: bytes | None,
    root_ok: bool,
    schema_ok: bool,
) -> dict[str, Any]:
    signatures = root.xpath(".//ds:Signature", namespaces=NS)
    key_info_nodes = root.xpath(".//ds:Signature/ds:KeyInfo", namespaces=NS)
    assertion_ids = {id(assertion) for assertion in assertions}
    response_signature_nodes = [signature for signature in signatures if signature.getparent() is root]
    assertion_signature_nodes = [
        signature
        for signature in signatures
        if signature.getparent() is not None
        and id(signature.getparent()) in assertion_ids
        and signature.getparent().getparent() is root
    ]
    scope: dict[str, Any] = {
        "response_signature_count": len(response_signature_nodes),
        "response_signature_present": bool(response_signature_nodes),
        "response_signature_verified": False,
        "assertion_signature_count": len(assertion_signature_nodes),
        "assertion_signatures_present": bool(assertion_signature_nodes),
        "assertion_signatures_verified": False,
        "verified_signature_count": 0,
        "verified_response_signature_count": 0,
        "verified_assertion_signature_count": 0,
        "plaintext_assertions_covered": False,
        "response_wrapper_unsigned": not bool(response_signature_nodes),
        "trusted_key_source": "caller-supplied PEM certificate only",
        "document_key_info_count": len(key_info_nodes),
        "document_key_info_present": bool(key_info_nodes),
        "document_key_info_policy": "reported and cryptographically ignored; all XMLSec document key-data classes disabled",
        "enabled_document_key_data": [],
    }

    def result(status: str, message: str, evidence: list[str]) -> dict[str, Any]:
        value = _check("signature.validation", status, message, evidence)
        value["signature_scope"] = dict(scope)
        return value

    if not schema_ok:
        return result(
            "FAIL",
            "XMLDSig verification was not invoked because local SAML schema validation failed.",
            ["Unsafe or malformed XML structures are not passed to the XML signature engine."],
        )
    if not signatures:
        return result("FAIL", "No XML Digital Signature was found.", ["A signed Response or Assertion is required."])

    evidence: list[str] = [f"Found {len(signatures)} XML Digital Signature element(s)."]
    if key_info_nodes:
        evidence.append(
            f"Found {len(key_info_nodes)} document KeyInfo element(s); their key material is reported but ignored. "
            "Only the caller-supplied trusted PEM certificate is used."
        )
    errors: list[str] = []
    locations: list[tuple[etree._Element, etree._Element, str]] = []
    owner_counts: Counter[int] = Counter()
    owner_names: dict[int, str] = {}

    if not root_ok:
        errors.append("XML root is not a SAML 2.0 protocol Response; signatures are not trusted in this structure.")
    if id_problems:
        errors.append("Identifier uniqueness check failed; signature verification is stopped to avoid ambiguous reference resolution.")

    for number, signature in enumerate(signatures, start=1):
        parent = signature.getparent()
        if parent is root:
            kind = "Response"
            target = root
        elif parent is not None and id(parent) in assertion_ids and parent.getparent() is root:
            kind = "Assertion"
            target = parent
        else:
            errors.append(f"Signature {number} is not a direct child of the Response or a direct Assertion.")
            continue
        locations.append((signature, target, kind))
        owner_key = id(parent)
        owner_counts[owner_key] += 1
        owner_names[owner_key] = f"{kind} ID={target.get('ID') or '(missing)'}"

    for owner_key, count in owner_counts.items():
        if count > 1:
            errors.append(f"{owner_names[owner_key]} contains {count} direct Signature elements; at most one is accepted.")

    preflight_ok: list[tuple[etree._Element, etree._Element, str, dict[str, str]]] = []
    for number, (signature, target, kind) in enumerate(locations, start=1):
        preflight_errors, details = _signature_preflight(signature, target, id_index, tree)
        evidence.append(
            f"Signature {number} on {kind} ID={details.get('target_id')}; method={details.get('signature_method', '(unknown)')}; reference={details.get('reference_uri', '(unknown)')}"
        )
        errors.extend(f"Signature {number}: {problem}." for problem in preflight_errors)
        if not preflight_errors and owner_counts[id(target)] == 1:
            preflight_ok.append((signature, target, kind, details))

    if len(preflight_ok) != len(signatures):
        errors.append(f"Only {len(preflight_ok)} of {len(signatures)} signature(s) passed structural preflight; XMLSec verification was not invoked.")
        return result(
            "FAIL",
            "One or more XML signatures failed structural preflight, so cryptographic verification was stopped.",
            evidence + errors,
        )

    if not certificate_bytes or certificate_path is None:
        errors.append("The supplied certificate could not be read; a PEM X.509 certificate is required.")
    if errors and (id_problems or not root_ok):
        return result("FAIL", "Signature verification was blocked by unsafe or unexpected structure.", evidence + errors)
    if not certificate_bytes or certificate_path is None:
        return result("FAIL", "The certificate is unavailable, so signatures could not be verified.", evidence + errors)

    try:
        import xmlsec  # type: ignore[import-not-found]
    except Exception as exc:  # noqa: BLE001 - includes native-library ABI/import failures; fail closed.
        errors.append(f"Python xmlsec could not be loaded: {_short(exc)}. Install the project dependencies in a compatible environment.")
        return result("FAIL", "XML Digital Signature verification is unavailable.", evidence + errors)

    try:
        key = xmlsec.Key.from_memory(certificate_bytes, xmlsec.KeyFormat.CERT_PEM, None)
        xmlsec.tree.add_ids(root, ["ID"])
    except Exception as exc:  # noqa: BLE001 - XMLSec/key parsing failures must prevent verification.
        errors.append(f"Could not load the supplied PEM certificate or register XML IDs: {_short(exc)}")
        return result("FAIL", "The certificate could not be prepared for XML signature verification.", evidence + errors)

    verified: list[tuple[etree._Element, etree._Element, str]] = []
    for number, (signature, target, kind, details) in enumerate(preflight_ok, start=1):
        try:
            context = xmlsec.SignatureContext()
            # A static pinned-key profile must not resolve keys from the document.
            # Empty key-data coverage disables KeyName/KeyValue/X509/retrieval classes.
            context.set_enabled_key_data([])
            context.key = key
            reference_transforms = (
                xmlsec.Transform.ENVELOPED,
                xmlsec.Transform.C14N,
                xmlsec.Transform.EXCL_C14N,
                xmlsec.Transform.C14N11,
                xmlsec.Transform.SHA256,
                xmlsec.Transform.SHA384,
                xmlsec.Transform.SHA512,
            )
            signature_transforms = (
                xmlsec.Transform.C14N,
                xmlsec.Transform.EXCL_C14N,
                xmlsec.Transform.C14N11,
                xmlsec.Transform.RSA_SHA256,
                xmlsec.Transform.RSA_SHA384,
                xmlsec.Transform.RSA_SHA512,
                xmlsec.Transform.ECDSA_SHA256,
                xmlsec.Transform.ECDSA_SHA384,
                xmlsec.Transform.ECDSA_SHA512,
            )
            for transform in reference_transforms:
                context.enable_reference_transform(transform)
            for transform in signature_transforms:
                context.enable_signature_transform(transform)
            context.enabled_reference_uris = xmlsec.constants.TransformUriTypeSameDocument
            context.verify(signature)
            verified.append((signature, target, kind))
            evidence.append(f"Verified signature over {kind} ID={details.get('target_id')} with the supplied certificate.")
        except Exception as exc:  # noqa: BLE001 - all verifier/native failures are signature failures.
            errors.append(f"Signature on {kind} ID={details.get('target_id')} failed cryptographic verification: {_short(exc)}")

    scope["verified_signature_count"] = len(verified)
    verified_response_count = sum(kind == "Response" for _, _, kind in verified)
    verified_assertion_count = sum(kind == "Assertion" for _, _, kind in verified)
    response_signed = verified_response_count > 0
    scope["verified_response_signature_count"] = verified_response_count
    scope["verified_assertion_signature_count"] = verified_assertion_count
    scope["response_signature_verified"] = response_signed
    scope["assertion_signatures_verified"] = (
        bool(assertion_signature_nodes) and verified_assertion_count == len(assertion_signature_nodes)
    )
    if response_signed:
        evidence.append("Signature scope includes the Response wrapper fields.")
    elif assertion_signature_nodes and scope["assertion_signatures_verified"]:
        evidence.append("Assertion signature(s) verified, but the Response wrapper is unsigned.")

    if len(verified) != len(signatures):
        errors.append(f"Only {len(verified)} of {len(signatures)} signature(s) verified cryptographically.")

    covered = {id(target) for _, target, kind in verified if kind == "Assertion"}
    if response_signed:
        covered.update(id(assertion) for assertion in assertions)
    uncovered = [assertion for assertion in assertions if id(assertion) not in covered]
    scope["plaintext_assertions_covered"] = bool(assertions) and not uncovered
    if uncovered:
        errors.append(f"{len(uncovered)} assertion(s) are not covered by a verified Response or Assertion signature.")
    elif assertions:
        evidence.append(f"All {len(assertions)} extracted assertion(s) are covered by verified signature(s).")
    else:
        errors.append("No plaintext assertions are available to establish signature coverage.")

    if errors:
        return result("FAIL", "One or more XML signatures failed preflight, verification, or assertion-coverage checks.", evidence + errors)
    if not response_signed:
        return result(
            "WARN",
            "Assertion signature(s) verified, but the unsigned Response wrapper can carry unbound status and routing fields; review the signature scope.",
            evidence + ["A strong PASS requires a verified Response signature that binds the wrapper and its assertions."],
        )
    return result("PASS", "The Response signature verified with the supplied certificate and every plaintext assertion is covered.", evidence)

def _replay_expiry(assertion: dict[str, Any], clock_skew_seconds: int) -> datetime | None:
    """Return a conservative expiry for cache cleanup; over-retention is safer than early eviction."""
    raw_expiries: list[str] = []
    for conditions in assertion.get("conditions", []):
        value = conditions.get("not_on_or_after")
        if value:
            raw_expiries.append(value)
    for statement in assertion.get("statements", []):
        value = statement.get("session_not_on_or_after")
        if value:
            raw_expiries.append(value)
    for subject in assertion.get("subjects", []):
        for confirmation in subject.get("confirmations", []):
            if confirmation.get("method") != BEARER_METHOD:
                continue
            for data in confirmation.get("data", []):
                value = data.get("not_on_or_after")
                if value:
                    raw_expiries.append(value)
    if not raw_expiries:
        return None
    try:
        parsed = [_parse_saml_time(value) for value in raw_expiries]
    except ValueError:
        return None
    return max(parsed) + timedelta(seconds=clock_skew_seconds)


def _history_context_hash(trusted_issuer: str, certificate_sha256: str) -> str:
    """Scope an observation by caller-trusted issuer and exact supplied PEM file bytes."""
    material = f"issuer\0{trusted_issuer}\0certificate\0{certificate_sha256}".encode()
    return hashlib.sha256(material).hexdigest()


def _history_uri(path: Path) -> str:
    return path.expanduser().resolve().as_uri() + "?mode=ro"


def _history_legacy_matches(
    database: sqlite3.Connection,
    table_names: set[str],
    identifiers: set[str],
    now: datetime,
) -> list[str]:
    """Read old, unscoped ID hashes only as ambiguous legacy observations."""
    legacy_tables = {name for name in table_names if name.startswith("seen_assertions_legacy")}
    if "seen_assertions" in table_names:
        columns = {row[1] for row in database.execute('PRAGMA table_info("seen_assertions")')}
        if "context_hash" not in columns:
            legacy_tables.add("seen_assertions")
    matches: list[str] = []
    for table in sorted(legacy_tables):
        quoted = '"' + table.replace('"', '""') + '"'
        columns = {row[1] for row in database.execute(f"PRAGMA table_info({quoted})")}
        if "identifier_hash" not in columns:
            continue
        fields = ["identifier_hash"]
        if "first_seen_utc" in columns:
            fields.append("first_seen_utc")
        else:
            fields.append("NULL")
        if "expires_at_epoch" in columns:
            fields.append("expires_at_epoch")
        else:
            fields.append("NULL")
        placeholders = ",".join("?" for _ in identifiers)
        if not identifiers:
            continue
        query = f"SELECT {fields[0]}, {fields[1]}, {fields[2]} FROM {quoted} WHERE identifier_hash IN ({placeholders})"
        for identifier_hash, first_seen, expiry in database.execute(query, tuple(identifiers)):
            if expiry is None or float(expiry) > now.timestamp():
                matches.append(f"Legacy unscoped inspection hash matched (recorded {first_seen or 'at an unknown time'}).")
    return matches


MAX_HISTORY_SNAPSHOT_FILE_BYTES = 64 * 1024 * 1024


def _history_read_matches(
    destination: Path,
    context_hash: str,
    identifier_hashes: set[str],
    now: datetime,
) -> tuple[list[str], list[str]]:
    """Query a private DB/WAL snapshot opened through no-follow descriptors."""
    try:
        parent_fd, name = history_fs.open_parent(destination, create=False)
    except FileNotFoundError:
        return [], []
    database_file: history_fs.OpenHistoryFile | None = None
    wal_file: history_fs.OpenHistoryFile | None = None
    try:
        with history_fs.operation_lock(parent_fd, exclusive=False):
            try:
                database_file = history_fs.open_regular(parent_fd, name)
            except FileNotFoundError:
                return [], []
            with tempfile.TemporaryDirectory(prefix="sentrysaml-history-read-") as snapshot_dir:
                snapshot_root = Path(snapshot_dir)
                snapshot_db = snapshot_root / "history.sqlite3"
                snapshot_wal = Path(str(snapshot_db) + "-wal")
                database_digest = history_fs.copy_open_file(
                    database_file, snapshot_db, max_bytes=MAX_HISTORY_SNAPSHOT_FILE_BYTES
                )
                wal_digest: str | None = None
                try:
                    wal_file = history_fs.open_regular(parent_fd, name + "-wal")
                except FileNotFoundError:
                    wal_file = None
                if wal_file is not None:
                    wal_digest = history_fs.copy_open_file(
                        wal_file, snapshot_wal, max_bytes=MAX_HISTORY_SNAPSHOT_FILE_BYTES
                    )

                scoped_matches: list[str] = []
                with sqlite3.connect(_history_uri(snapshot_db), uri=True, timeout=5) as database:
                    table_names = {
                        row[0]
                        for row in database.execute("SELECT name FROM sqlite_master WHERE type='table'")
                    }
                    if "seen_assertions" in table_names:
                        columns = {row[1] for row in database.execute('PRAGMA table_info("seen_assertions")')}
                        if {"context_hash", "identifier_hash", "first_seen_utc"} <= columns:
                            placeholders = ",".join("?" for _ in identifier_hashes)
                            if identifier_hashes:
                                query = (
                                    "SELECT identifier_hash, first_seen_utc FROM seen_assertions "
                                    f"WHERE context_hash = ? AND identifier_hash IN ({placeholders}) "
                                    "AND (expires_at_epoch IS NULL OR expires_at_epoch > ?)"
                                    if "expires_at_epoch" in columns
                                    else "SELECT identifier_hash, first_seen_utc FROM seen_assertions "
                                    f"WHERE context_hash = ? AND identifier_hash IN ({placeholders})"
                                )
                                params: tuple[Any, ...] = (context_hash, *sorted(identifier_hashes))
                                if "expires_at_epoch" in columns:
                                    params += (now.timestamp(),)
                                for identifier_hash, first_seen in database.execute(query, params):
                                    scoped_matches.append(
                                        f"A scoped SentrySAML inspection record matched fingerprint {identifier_hash[:12]}… (recorded {first_seen})."
                                    )
                    legacy_matches = _history_legacy_matches(database, table_names, identifier_hashes, now)

                if history_fs.digest_at(
                    parent_fd, name, database_file, max_bytes=MAX_HISTORY_SNAPSHOT_FILE_BYTES
                ) != database_digest:
                    raise history_fs.HistorySafetyError("History database changed during its read-only check.")
                if wal_file is not None and wal_digest is not None:
                    if history_fs.digest_at(
                        parent_fd, name + "-wal", wal_file, max_bytes=MAX_HISTORY_SNAPSHOT_FILE_BYTES
                    ) != wal_digest:
                        raise history_fs.HistorySafetyError("History WAL changed during its read-only check.")
                else:
                    try:
                        concurrent_wal = history_fs.open_regular(parent_fd, name + "-wal")
                    except FileNotFoundError:
                        pass
                    else:
                        history_fs.close_file(concurrent_wal)
                        raise history_fs.HistorySafetyError("History WAL appeared during its read-only check.")
                return scoped_matches, legacy_matches
    finally:
        history_fs.close_file(wal_file)
        history_fs.close_file(database_file)
        os.close(parent_fd)


def _ensure_history_schema(database: sqlite3.Connection) -> None:
    table_names = {
        row[0]
        for row in database.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    if "seen_assertions" in table_names:
        columns = {row[1] for row in database.execute('PRAGMA table_info("seen_assertions")')}
        if "context_hash" not in columns:
            legacy_name = "seen_assertions_legacy_v4"
            suffix = 1
            while legacy_name in table_names:
                suffix += 1
                legacy_name = f"seen_assertions_legacy_v4_{suffix}"
            database.execute(f'ALTER TABLE "seen_assertions" RENAME TO "{legacy_name}"')
    database.execute(
        "CREATE TABLE IF NOT EXISTS seen_assertions ("
        "context_hash TEXT NOT NULL, identifier_hash TEXT NOT NULL, "
        "first_seen_utc TEXT NOT NULL, expires_at_epoch REAL NOT NULL, expires_at_utc TEXT NOT NULL, "
        "PRIMARY KEY (context_hash, identifier_hash))"
    )
    database.execute(
        "CREATE INDEX IF NOT EXISTS seen_assertions_expiry_idx "
        "ON seen_assertions (expires_at_epoch)"
    )


def _record_history_rows(
    destination: Path,
    rows: list[tuple[str, str, datetime]],
    *,
    context_hash: str,
    identifier_hashes: set[str],
    now: datetime,
) -> tuple[list[str], list[str], int]:
    """Record through a private snapshot and atomically install the new DB."""
    parent_fd, name = history_fs.open_parent(destination, create=True)
    previous: history_fs.OpenHistoryFile | None = None
    previous_wal: history_fs.OpenHistoryFile | None = None
    try:
        with history_fs.operation_lock(parent_fd, exclusive=True):
            try:
                previous = history_fs.open_regular(parent_fd, name)
            except FileNotFoundError:
                previous = None
            if previous is not None and previous.links != 1:
                raise history_fs.HistorySafetyError("Record mode requires a single-link history file; hardlinks are rejected.")
            try:
                previous_wal = history_fs.open_regular(parent_fd, name + "-wal")
            except FileNotFoundError:
                previous_wal = None
            if previous is None and previous_wal is not None:
                raise history_fs.HistorySafetyError("A history WAL exists without its database; refusing to discard it.")
            if previous_wal is not None and previous_wal.links != 1:
                raise history_fs.HistorySafetyError("Record mode requires a single-link history WAL; hardlinks are rejected.")

            with tempfile.TemporaryDirectory(prefix="sentrysaml-history-record-") as snapshot_dir:
                snapshot_db = Path(snapshot_dir) / "history.sqlite3"
                snapshot_wal = Path(str(snapshot_db) + "-wal")
                previous_digest = (
                    history_fs.copy_open_file(previous, snapshot_db, max_bytes=MAX_HISTORY_SNAPSHOT_FILE_BYTES)
                    if previous is not None else None
                )
                previous_wal_digest = (
                    history_fs.copy_open_file(previous_wal, snapshot_wal, max_bytes=MAX_HISTORY_SNAPSHOT_FILE_BYTES)
                    if previous_wal is not None else None
                )
                legacy_matches: list[str] = []
                scoped_matches: list[str] = []
                with sqlite3.connect(snapshot_db, timeout=10) as database:
                    # Recover any copied WAL into the private DB and leave no sidecar
                    # that could later be applied to a different destination inode.
                    database.execute("PRAGMA journal_mode=DELETE")
                    snapshot_fd = os.open(snapshot_db, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                    try:
                        os.fchmod(snapshot_fd, 0o600)
                    finally:
                        os.close(snapshot_fd)
                    database.execute("BEGIN IMMEDIATE")
                    _ensure_history_schema(database)
                    table_names = {
                        row[0]
                        for row in database.execute("SELECT name FROM sqlite_master WHERE type='table'")
                    }
                    legacy_matches = _history_legacy_matches(database, table_names, identifier_hashes, now)
                    pruned_count = database.execute(
                        "DELETE FROM seen_assertions WHERE expires_at_epoch <= ?",
                        (now.timestamp(),),
                    ).rowcount
                    placeholders = ",".join("?" for _ in identifier_hashes)
                    if identifier_hashes:
                        query = (
                            "SELECT identifier_hash, first_seen_utc FROM seen_assertions "
                            f"WHERE context_hash = ? AND identifier_hash IN ({placeholders})"
                        )
                        scoped_matches = [
                            f"A scoped SentrySAML inspection record matched fingerprint {identifier_hash[:12]}… (recorded {first_seen})."
                            for identifier_hash, first_seen in database.execute(
                                query, (context_hash, *sorted(identifier_hashes))
                            )
                        ]
                    if not scoped_matches:
                        database.executemany(
                            "INSERT INTO seen_assertions "
                            "(context_hash, identifier_hash, first_seen_utc, expires_at_epoch, expires_at_utc) "
                            "VALUES (?, ?, ?, ?, ?)",
                            [
                                (ctx, digest, _iso(now), expiry.timestamp(), _iso(expiry))
                                for ctx, digest, expiry in rows
                            ],
                        )
                history_fs.install_snapshot(
                    snapshot_db,
                    parent_fd=parent_fd,
                    name=name,
                    previous=previous,
                    previous_digest=previous_digest,
                    previous_wal=previous_wal,
                    previous_wal_digest=previous_wal_digest,
                    max_bytes=MAX_HISTORY_SNAPSHOT_FILE_BYTES,
                )
                return legacy_matches, scoped_matches, pruned_count
    finally:
        history_fs.close_file(previous_wal)
        history_fs.close_file(previous)
        os.close(parent_fd)


def _inspection_history_check(
    assertion_summaries: list[dict[str, Any]],
    signature_check: dict[str, Any],
    certificate_check: dict[str, Any],
    certificate_info: dict[str, Any],
    cache_path: str | Path | None,
    expected_issuer: str | None,
    now: datetime,
    clock_skew_seconds: int,
    mode: str,
    precondition_checks: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Optional local observation history; this is not ACS replay prevention."""
    check_id = "local.inspection_history"
    if mode == "off":
        return _check(
            check_id,
            "SKIP",
            "Local inspection history is off; no history database was read or written.",
        )
    if mode not in {"check", "record-inspected"}:
        return _check(check_id, "WARN", "Unknown local inspection-history mode; no history operation was performed.")
    if cache_path is None:
        return _check(check_id, "WARN", "Local inspection history was requested without a cache path.")
    if signature_check.get("status") != "PASS" or certificate_check.get("status") != "PASS":
        return _check(
            check_id,
            "WARN",
            "Local inspection history requires a verified signature and a certificate that passes its key and validity policy.",
        )
    trusted_issuer = expected_issuer.strip() if expected_issuer else ""
    if not trusted_issuer:
        return _check(check_id, "WARN", "Local inspection history requires a caller-supplied trusted IdP issuer.")
    certificate_sha256 = certificate_info.get("sha256")
    if not isinstance(certificate_sha256, str) or len(certificate_sha256) != 64:
        return _check(check_id, "WARN", "The supplied PEM file SHA-256 is unavailable; history was not accessed.")
    if not assertion_summaries:
        return _check(check_id, "WARN", "No plaintext assertion identifiers are available for local inspection history.")

    needed_for_check = {
        "xml.parse", "xml.resource_limits", "xml.schema", "xml.roundtrip",
        "saml.structure", "assertion.count", "assertion.extraction", "assertion.encrypted",
        "xml.id_uniqueness", "issuer", "signature.validation", "certificate.validation",
    }
    needed_for_record = set(CHECK_IDS) - OPTIONAL_CHECK_IDS - {check_id}
    needed = needed_for_record if mode == "record-inspected" else needed_for_check
    results: dict[str, list[str]] = {}
    for item in precondition_checks or []:
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            results.setdefault(item["id"], []).append(str(item.get("status", "")))
    missing_or_incomplete = [
        check_name
        for check_name in sorted(needed)
        if results.get(check_name) != ["PASS"]
    ]
    if missing_or_incomplete:
        mode_text = "recording" if mode == "record-inspected" else "checking"
        return _check(
            check_id,
            "WARN",
            f"Local inspection history could not complete {mode_text} because required profile checks were missing or not PASS.",
            [f"Unmet prerequisite checks: {', '.join(missing_or_incomplete[:20])}."],
        )

    rows: list[tuple[str, str, datetime]] = []
    context_hash = _history_context_hash(trusted_issuer, certificate_sha256)
    for assertion in assertion_summaries:
        identifier = assertion.get("identifier")
        if not isinstance(identifier, str) or not identifier:
            return _check(check_id, "WARN", "An assertion identifier is missing; no local history operation was performed.")
        expiry = _replay_expiry(assertion, clock_skew_seconds)
        if expiry is None:
            return _check(
                check_id,
                "WARN",
                "A parseable signed expiry was unavailable; local history was not read or written.",
                [f"Assertion {assertion.get('index', '?')} has no usable NotOnOrAfter bound."],
            )
        identifier_hash = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
        rows.append((context_hash, identifier_hash, expiry))

    destination = Path(cache_path).expanduser()
    identifier_hashes = {row[1] for row in rows}
    if mode == "check":
        try:
            scoped, legacy = _history_read_matches(destination, context_hash, identifier_hashes, now)
        except (OSError, sqlite3.Error, ValueError) as exc:
            return _check(check_id, "WARN", "The local inspection-history database could not be read.", [_short(exc)])
        evidence = [
            "This is local prior-inspection history only; it cannot determine whether an ACS consumed an assertion.",
            f"Context key uses the caller-trusted issuer and supplied PEM file SHA-256: {context_hash[:12]}….",
        ]
        if scoped:
            return _check(check_id, "WARN", "A prior local inspection record matched; this is not proof of authentication replay.", evidence + scoped)
        if legacy:
            return _check(check_id, "WARN", "An old unscoped inspection record matched; issuer/certificate context cannot be established.", evidence + legacy)
        return _check(check_id, "PASS", "No matching local inspection record was found; this does not prove the assertion is unused at an ACS.", evidence)

    try:
        legacy_matches, scoped_matches, pruned_count = _record_history_rows(
            destination,
            rows,
            context_hash=context_hash,
            identifier_hashes=identifier_hashes,
            now=now,
        )
    except (OSError, sqlite3.Error, ValueError) as exc:
        return _check(check_id, "WARN", "Local inspection history could not be recorded safely; no target file was intentionally modified.", [_short(exc)])

    evidence = [
        "This explicit action records a local inspection observation; it does not mark an assertion as consumed by an ACS.",
        "Only hashes of assertion IDs and the issuer/certificate context are stored; records expire after the latest signed expiry plus clock skew.",
        f"Expired local-history row(s) pruned: {pruned_count}.",
    ]
    if scoped_matches:
        return _check(check_id, "WARN", "This assertion was already recorded as locally inspected; no duplicate record was written.", evidence + scoped_matches)
    if legacy_matches:
        return _check(
            check_id,
            "WARN",
            "A legacy unscoped observation matched; a new issuer/certificate-scoped inspection record was also written.",
            evidence + legacy_matches,
        )
    return _check(check_id, "PASS", f"Explicitly recorded {len(rows)} assertion inspection observation(s).", evidence)

def run_probe(
    raw: bytes | None,
    certificate_path: str | Path | None,
    *,
    source_name: str | None = None,
    encoding: str = "auto",
    expected_audience: str | None = None,
    expected_recipient: str | None = None,
    expected_issuer: str | None = None,
    expected_request_id: str | None = None,
    clock_skew_seconds: int = 120,
    now: datetime | None = None,
    max_bytes: int = 2_000_000,
    input_error: str | None = None,
    replay_cache_path: str | Path | None = None,
    redact_subjects: bool = True,
    sso_flow: str = "unspecified",
    inspection_history_mode: str = "off",
    include_signature_material: bool = False,
) -> dict[str, Any]:
    """Analyze a SAML Response and return a JSON-serializable report."""
    if clock_skew_seconds < 0:
        raise ValueError("clock_skew_seconds must be zero or greater")
    if clock_skew_seconds > HARD_MAX_CLOCK_SKEW_SECONDS:
        raise ValueError(f"clock_skew_seconds must not exceed the hard {HARD_MAX_CLOCK_SKEW_SECONDS}-second cap")
    if max_bytes < 1:
        raise ValueError("max_bytes must be positive")
    if max_bytes > HARD_MAX_INPUT_BYTES:
        raise ValueError(f"max_bytes must not exceed the hard {HARD_MAX_INPUT_BYTES}-byte cap")
    expected_audience = _normalize_expected_policy_value(expected_audience, "expected_audience")
    expected_recipient = _normalize_expected_policy_value(expected_recipient, "expected_recipient")
    expected_issuer = _normalize_expected_policy_value(expected_issuer, "expected_issuer")
    expected_request_id = _normalize_expected_policy_value(expected_request_id, "expected_request_id")
    if sso_flow not in {"unspecified", "sp-initiated", "idp-initiated"}:
        raise ValueError("sso_flow must be unspecified, sp-initiated, or idp-initiated")
    if sso_flow == "idp-initiated" and expected_request_id is not None:
        raise ValueError("expected_request_id cannot be supplied for an idp-initiated flow")
    if inspection_history_mode not in {"off", "check", "record-inspected"}:
        raise ValueError("inspection_history_mode must be off, check, or record-inspected")
    evaluation_time = now or datetime.now(timezone.utc)
    if evaluation_time.tzinfo is None or evaluation_time.utcoffset() is None:
        raise ValueError("evaluation time must be timezone-aware")
    evaluation_time = evaluation_time.astimezone(timezone.utc)

    certificate_info, certificate_bytes = _certificate_info(certificate_path)
    certificate_check = _certificate_check(certificate_bytes, certificate_info, evaluation_time)
    source_length = len(raw) if raw is not None else None
    input_info: dict[str, Any] = {
        "source": source_name,
        "source_bytes": source_length,
        "source_sha256": hashlib.sha256(raw).hexdigest() if raw is not None else None,
        "decoded_bytes": None,
        "decoded_sha256": None,
        "encoding": None,
    }

    if input_error is not None:
        partial = [
            _check("input.decode", "FAIL", "Could not read the input document.", [_short(input_error)]),
            certificate_check,
        ]
        checks = _complete_checks(partial, "Input could not be read.")
        return _report(checks, input_info=input_info, certificate_info=certificate_info,
                       expected_audience=expected_audience, expected_recipient=expected_recipient,
                       expected_issuer=expected_issuer, expected_request_id=expected_request_id,
                       clock_skew_seconds=clock_skew_seconds, evaluation_time=evaluation_time,
                       replay_cache_path=replay_cache_path, redact_subjects=redact_subjects, sso_flow=sso_flow,
                       inspection_history_mode=inspection_history_mode, include_signature_material=include_signature_material)

    raw = raw or b""
    if len(raw) > max_bytes:
        partial = [
            _check("input.decode", "FAIL", f"Input exceeds the {max_bytes}-byte safety limit.", [f"Source bytes read: {len(raw)}."]),
            certificate_check,
        ]
        checks = _complete_checks(partial, "Input exceeded the size limit.")
        return _report(checks, input_info=input_info, certificate_info=certificate_info,
                       expected_audience=expected_audience, expected_recipient=expected_recipient,
                       expected_issuer=expected_issuer, expected_request_id=expected_request_id,
                       clock_skew_seconds=clock_skew_seconds, evaluation_time=evaluation_time,
                       replay_cache_path=replay_cache_path, redact_subjects=redact_subjects, sso_flow=sso_flow,
                       inspection_history_mode=inspection_history_mode, include_signature_material=include_signature_material)

    try:
        xml_bytes, used_encoding = decode_payload(raw, encoding)
        if len(xml_bytes) > max_bytes:
            raise ValueError(f"Decoded XML exceeds the {max_bytes}-byte safety limit.")
    except ValueError as exc:
        partial = [
            _check("input.decode", "FAIL", "Input could not be decoded as XML or strict standard Base64.", [_short(exc)]),
            certificate_check,
        ]
        checks = _complete_checks(partial, "Input decoding failed.")
        return _report(checks, input_info=input_info, certificate_info=certificate_info,
                       expected_audience=expected_audience, expected_recipient=expected_recipient,
                       expected_issuer=expected_issuer, expected_request_id=expected_request_id,
                       clock_skew_seconds=clock_skew_seconds, evaluation_time=evaluation_time,
                       replay_cache_path=replay_cache_path, redact_subjects=redact_subjects, sso_flow=sso_flow,
                       inspection_history_mode=inspection_history_mode, include_signature_material=include_signature_material)

    input_info.update({
        "decoded_bytes": len(xml_bytes),
        "decoded_sha256": hashlib.sha256(xml_bytes).hexdigest(),
        "encoding": used_encoding,
    })
    partial: list[dict[str, Any]] = [
        _check("input.decode", "PASS", f"Input was accepted as {used_encoding}.", [f"Decoded XML size: {len(xml_bytes)} bytes."]),
        certificate_check,
    ]

    try:
        preflight_counts = _preflight_xml(xml_bytes, max_bytes=max_bytes)
        root, tree = _parse_xml(xml_bytes, max_bytes=max_bytes, preflight_counts=preflight_counts)
    except _ResourceLimit as exc:
        partial.append(_check("xml.parse", "SKIP", "lxml tree construction was not attempted after a streaming resource-limit failure."))
        partial.append(_check("xml.resource_limits", "FAIL", "XML exceeded a streaming pre-tree defensive resource limit.", [_short(exc)]))
        checks = _complete_checks(partial, "XML preflight stopped before tree construction, XMLDSig, and SAML field processing.")
        return _report(checks, input_info=input_info, certificate_info=certificate_info,
                       expected_audience=expected_audience, expected_recipient=expected_recipient,
                       expected_issuer=expected_issuer, expected_request_id=expected_request_id,
                       clock_skew_seconds=clock_skew_seconds, evaluation_time=evaluation_time,
                       replay_cache_path=replay_cache_path, redact_subjects=redact_subjects, sso_flow=sso_flow,
                       inspection_history_mode=inspection_history_mode, include_signature_material=include_signature_material)
    except Exception as exc:  # noqa: BLE001 - all parser/native failures stop XML processing.
        partial.append(_check("xml.parse", "FAIL", "XML is malformed or uses a prohibited DTD/entity construct.", [_short(exc)]))
        checks = _complete_checks(partial, "XML parsing did not produce a safe document tree.")
        return _report(checks, input_info=input_info, certificate_info=certificate_info,
                       expected_audience=expected_audience, expected_recipient=expected_recipient,
                       expected_issuer=expected_issuer, expected_request_id=expected_request_id,
                       clock_skew_seconds=clock_skew_seconds, evaluation_time=evaluation_time,
                       replay_cache_path=replay_cache_path, redact_subjects=redact_subjects, sso_flow=sso_flow,
                       inspection_history_mode=inspection_history_mode, include_signature_material=include_signature_material)

    partial.append(_check("xml.parse", "PASS", "XML passed streaming preflight and parsed with entity resolution, DTD loading, and network access disabled."))
    resource_check = _resource_limits_check(root, preflight_counts)
    partial.append(resource_check)
    if resource_check["status"] != "PASS":
        checks = _complete_checks(partial, "XML exceeded a defensive resource limit; XMLDSig and SAML field processing were stopped.")
        return _report(checks, input_info=input_info, certificate_info=certificate_info,
                       expected_audience=expected_audience, expected_recipient=expected_recipient,
                       expected_issuer=expected_issuer, expected_request_id=expected_request_id,
                       clock_skew_seconds=clock_skew_seconds, evaluation_time=evaluation_time,
                       replay_cache_path=replay_cache_path, redact_subjects=redact_subjects, sso_flow=sso_flow,
                       inspection_history_mode=inspection_history_mode, include_signature_material=include_signature_material)

    schema_check = _schema_check(tree)
    partial.append(schema_check)
    schema_ok = schema_check["status"] == "PASS"
    partial.append(_roundtrip_check(tree))
    document_structure = _document_structure_summary(root, tree)
    structure_checks, assertions, root_ok = _structure_checks(root)
    assertion_summaries, response_signatures, encrypted_assertions = _extract_assertion_summaries(
        root,
        assertions,
        tree,
        redact_subjects=redact_subjects,
        include_signature_material=include_signature_material,
    )
    partial.extend(structure_checks)
    partial.append(_extraction_check(assertion_summaries))
    partial.append(_profile_coverage_check(root, assertions))
    id_index, id_problems = _build_id_index(root, tree)
    partial.append(_id_check(id_index, id_problems))
    partial.append(_comments_check(tree))
    partial.append(_identity_markup_check(root, tree))
    partial.append(_response_status_check(root))
    partial.append(_required_fields_check(root, assertions, evaluation_time, clock_skew_seconds))
    signature_check = _signature_check(root, tree, assertions, id_index, id_problems,
                                       certificate_path, certificate_bytes, root_ok, schema_ok)
    partial.append(signature_check)
    partial.append(_time_check(assertions, evaluation_time, clock_skew_seconds))
    partial.append(_audience_check(assertions, expected_audience))
    partial.append(_recipient_check(root, assertions, expected_recipient))
    partial.append(_issuer_check(root, assertions, expected_issuer))
    partial.append(_request_correlation_check(root, assertions, expected_request_id, sso_flow))
    partial.append(_subject_confirmation_check(
        root, assertions,
        expected_recipient=expected_recipient,
        expected_request_id=expected_request_id,
        sso_flow=sso_flow,
        now=evaluation_time,
        clock_skew_seconds=clock_skew_seconds,
    ))
    partial.append(_inspection_history_check(
        assertion_summaries,
        signature_check,
        certificate_check,
        certificate_info,
        replay_cache_path,
        expected_issuer,
        evaluation_time,
        clock_skew_seconds,
        inspection_history_mode,
        precondition_checks=partial,
    ))
    checks = _complete_checks(partial, "Check was not applicable or could not be run.")

    return _report(checks, input_info=input_info, certificate_info=certificate_info,
                   expected_audience=expected_audience, expected_recipient=expected_recipient,
                   expected_issuer=expected_issuer, expected_request_id=expected_request_id,
                   clock_skew_seconds=clock_skew_seconds, evaluation_time=evaluation_time,
                   replay_cache_path=replay_cache_path, redact_subjects=redact_subjects,
                   sso_flow=sso_flow,
                   document_structure=document_structure, assertions=assertion_summaries,
                   response_signatures=response_signatures,
                   encrypted_assertions=encrypted_assertions,
                   inspection_history_mode=inspection_history_mode,
                   include_signature_material=include_signature_material)


def _terminate_worker_process(process: subprocess.Popen[bytes]) -> None:
    """Stop the worker's process group, escalating to a hard kill after a short grace period."""
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                process.terminate()
            except OSError:
                pass
        time.sleep(0.15)
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                process.kill()
            except OSError:
                pass
    else:
        control_break = getattr(signal, "CTRL_BREAK_EVENT", None)
        try:
            if os.name == "nt" and control_break is not None:
                process.send_signal(control_break)
            else:
                process.terminate()
        except OSError:
            try:
                process.terminate()
            except OSError:
                pass
        time.sleep(0.15)
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _run_bounded_worker(
    command: list[str],
    request: bytes,
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float,
    stdout_limit: int = MAX_WORKER_OUTPUT_BYTES,
    stderr_limit: int = MAX_WORKER_STDERR_BYTES,
) -> tuple[int, bytes, bytes]:
    """Stream IPC through bounded buffers and enforce timeout/output limits during execution."""
    popen_options: dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "cwd": cwd,
        "env": env,
        "bufsize": 0,
        "close_fds": True,
    }
    if os.name == "posix":
        popen_options["start_new_session"] = True
    elif os.name == "nt":
        popen_options["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    process = subprocess.Popen(command, **popen_options)
    assert process.stdin is not None
    assert process.stdout is not None
    assert process.stderr is not None
    stdout_buffer = bytearray()
    stderr_buffer = bytearray()
    overflow_names: list[str] = []
    reader_errors: list[str] = []
    result_lock = threading.Lock()
    overflow_event = threading.Event()

    def drain(name: str, stream, buffer: bytearray, limit: int) -> None:
        try:
            while True:
                chunk = stream.read(64 * 1024)
                if not chunk:
                    break
                remaining = limit - len(buffer)
                if remaining > 0:
                    buffer.extend(chunk[:remaining])
                if len(chunk) > max(remaining, 0):
                    with result_lock:
                        if name not in overflow_names:
                            overflow_names.append(name)
                    overflow_event.set()
        except (OSError, ValueError) as exc:
            with result_lock:
                reader_errors.append(f"{name}: {_short(exc)}")
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def feed() -> None:
        try:
            offset = 0
            while offset < len(request):
                chunk = request[offset : offset + 64 * 1024]
                written = process.stdin.write(chunk)
                if not written:
                    break
                offset += written
            process.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            # The child may reject its request and exit before consuming all input.
            pass
        finally:
            try:
                process.stdin.close()
            except OSError:
                pass

    threads = [
        threading.Thread(target=drain, args=("stdout", process.stdout, stdout_buffer, stdout_limit), daemon=True),
        threading.Thread(target=drain, args=("stderr", process.stderr, stderr_buffer, stderr_limit), daemon=True),
        threading.Thread(target=feed, daemon=True),
    ]
    for thread in threads:
        thread.start()

    deadline = time.monotonic() + timeout
    failure: str | None = None
    while True:
        if overflow_event.is_set():
            failure = "output limit exceeded"
            break
        process_finished = process.poll() is not None
        streams_finished = not any(thread.is_alive() for thread in threads)
        if process_finished and streams_finished:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            failure = "timeout"
            break
        time.sleep(min(0.02, remaining))

    if failure is not None:
        _terminate_worker_process(process)
    else:
        process.wait()

    for thread in threads:
        thread.join(timeout=2)
    for thread in threads:
        if thread.is_alive():
            for stream in (process.stdin, process.stdout, process.stderr):
                try:
                    if stream is not None and not stream.closed:
                        stream.close()
                except OSError:
                    pass
            break
    for thread in threads:
        thread.join(timeout=0.25)

    if failure == "timeout":
        raise TimeoutError("Isolated SAML inspection exceeded its time limit; the worker process group was terminated.")
    if failure == "output limit exceeded":
        names = ", ".join(overflow_names) or "worker output"
        raise RuntimeError(f"Isolated SAML inspection exceeded the bounded {names} limit; the worker process group was terminated.")
    if any(thread.is_alive() for thread in threads):
        raise RuntimeError("Isolated SAML inspection worker streams did not close after process termination.")
    if reader_errors:
        raise RuntimeError("Could not read bounded worker output: " + "; ".join(reader_errors))

    return (
        process.returncode if process.returncode is not None else -1,
        bytes(stdout_buffer),
        bytes(stderr_buffer),
    )


def run_probe_isolated(
    raw: bytes | None,
    certificate_path: str | Path | None,
    **options: Any,
) -> dict[str, Any]:
    """Run native XML work in a constrained worker with structured failures.

    Embedding callers may still use :func:`run_probe` directly; CLI and GUI use
    this wrapper so parser/verifier crashes do not take down their main process.
    The worker is process-isolated, but not an OS network/filesystem sandbox.
    """
    try:
        worker_path = Path(__file__).with_name("_worker.py").resolve()
        package_root = Path(__file__).resolve().parent.parent
        payload = dict(options)
        requested_now = payload.get("now")
        if requested_now is not None:
            if not isinstance(requested_now, datetime):
                raise TypeError("now must be a datetime or None")
            payload["now"] = requested_now.isoformat()
        for option_name in ("replay_cache_path", "source_name"):
            value = payload.get(option_name)
            if value is not None:
                try:
                    payload[option_name] = os.fspath(value)
                except TypeError as exc:
                    raise TypeError(f"{option_name} must be a string, path-like object, or None") from exc
                if not isinstance(payload[option_name], str):
                    payload[option_name] = os.fsdecode(payload[option_name])
        # The worker uses the package root as its cwd. Resolve every path that
        # the child will open in the parent first, otherwise relative CLI paths
        # incorrectly point into site-packages after installation.
        if payload.get("replay_cache_path") is not None:
            payload["replay_cache_path"] = os.path.abspath(
                os.path.expanduser(os.fsdecode(os.fspath(payload["replay_cache_path"])))
            )
        payload["certificate_path"] = (
            os.path.abspath(os.path.expanduser(os.fsdecode(os.fspath(certificate_path))))
            if certificate_path is not None else None
        )
        payload["raw_b64"] = base64.b64encode(raw).decode("ascii") if raw is not None else None
        request = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError, OSError) as exc:
        raise InspectionWorkerError("invalid_worker_request", f"Could not serialize the inspection request: {_short(exc)}") from exc
    if len(request) > MAX_WORKER_REQUEST_BYTES:
        raise InspectionWorkerError(
            "worker_request_too_large",
            f"Isolated inspection request exceeds the {MAX_WORKER_REQUEST_BYTES}-byte worker IPC limit.",
            limit_bytes=MAX_WORKER_REQUEST_BYTES,
            actual_bytes=len(request),
        )

    worker_env = {
        "PATH": os.defpath,
        "PYTHONPATH": str(package_root),
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUTF8": "1",
    }
    for env_name in ("HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "LC_CTYPE", "LD_LIBRARY_PATH"):
        if env_name in os.environ:
            worker_env[env_name] = os.environ[env_name]
    try:
        returncode, stdout, stderr_bytes = _run_bounded_worker(
            [sys.executable, "-s", str(worker_path)],
            request,
            cwd=package_root,
            env=worker_env,
            timeout=WORKER_TIMEOUT_SECONDS,
        )
    except TimeoutError as exc:
        raise InspectionWorkerError("worker_timeout", str(exc), timeout_seconds=WORKER_TIMEOUT_SECONDS) from exc
    except InspectionWorkerError:
        raise
    except (OSError, subprocess.SubprocessError) as exc:
        raise InspectionWorkerError(
            "worker_start_or_supervision", f"Could not start or supervise the isolated SAML inspection worker: {_short(exc)}"
        ) from exc
    except RuntimeError as exc:
        category = "worker_output_limit" if "limit" in str(exc).lower() else "worker_supervision"
        raise InspectionWorkerError(category, str(exc)) from exc

    stderr = stderr_bytes.decode("utf-8", errors="replace")
    if returncode != 0:
        raise InspectionWorkerError(
            "worker_exit",
            f"Isolated SAML inspection worker exited with code {returncode}: {_short(stderr)}",
            returncode=returncode,
        )
    try:
        report = json.loads(stdout)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InspectionWorkerError("invalid_worker_report", "Isolated SAML inspection worker returned invalid JSON.") from exc
    if not isinstance(report, dict) or not isinstance(report.get("checks"), list):
        raise InspectionWorkerError("invalid_worker_report", "Isolated SAML inspection worker returned an incomplete report object.")
    return report


def save_report(report: dict[str, Any], path: str | Path) -> None:
    """Atomically write a report with owner-only permissions on POSIX systems."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=str(destination.parent)
    )
    try:
        stream = os.fdopen(descriptor, "w", encoding="utf-8")
        descriptor = -1
        with stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary_name, 0o600)
        os.replace(temporary_name, destination)
    except Exception:
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


def print_report(report: dict[str, Any], report_path: str | Path | None = None) -> None:
    print(f"SentrySAML {VERSION} — overall {report['overall']}")
    for check in report["checks"]:
        print(f"[{check['status']:<4}] {check['id']}: {check['message']}")
        for line in check.get("evidence", []):
            print(f"       - {line}")

    structure = report.get("document_structure")
    if structure:
        root = structure["root"]
        print(f"\n[XML ROOT] {root['local_name']} namespace={root['namespace']}")
        for child in structure["children"]:
            label = child.get("local_name", child.get("kind", "unknown"))
            details = f" namespace={child['namespace']}" if child.get("namespace") else ""
            if child.get("assertion_id"):
                details += f" ID={child['assertion_id']}"
            print(f"  - {label}{details}")

    for assertion in report.get("assertions", []):
        print(f"\n[ASSERTION {assertion['index']}] ID={assertion['identifier'] or '(missing)'}")
        print(f"  Issuer(s): {', '.join(item['value'] or '(empty)' for item in assertion['issuer']) or '(missing)'}")
        for subject_index, subject in enumerate(assertion["subjects"], start=1):
            identifiers = [f"{item['kind']}={item['value'] or '(empty)'}" for item in subject["identifiers"]]
            print(f"  Subject {subject_index}: {', '.join(identifiers) or '(no plaintext NameID/BaseID)'}")
            if subject["encrypted_id_present"]:
                print("    EncryptedID present; not decrypted.")
            for confirmation in subject["confirmations"]:
                print(f"    Confirmation method={confirmation['method'] or '(missing)'} data={json.dumps(confirmation['data'], ensure_ascii=False)}")
        print(f"  Conditions: {json.dumps(assertion['conditions'], ensure_ascii=False)}")
        for block_index, block in enumerate(assertion["signature_blocks"], start=1):
            print(f"  Assertion signature block {block_index}: method={block['signature_method']}, references={json.dumps(block['references'], ensure_ascii=False)}")

    for block_index, block in enumerate(report.get("response_signatures", []), start=1):
        print(f"[RESPONSE SIGNATURE {block_index}] method={block['signature_method']}, references={json.dumps(block['references'], ensure_ascii=False)}")
    if report_path is not None:
        print(f"JSON report: {report_path}")
