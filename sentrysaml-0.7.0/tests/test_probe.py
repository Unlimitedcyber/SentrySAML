from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from samlprobe.core import (
    CHECK_IDS,
    HARD_MAX_CLOCK_SKEW_SECONDS,
    HARD_MAX_INPUT_BYTES,
    MAX_XML_DEPTH,
    MAX_XML_NODES,
    decode_payload,
    run_probe,
    save_report,
)

NOW = datetime(2025, 1, 1, 12, 0, tzinfo=timezone.utc)
AUDIENCE = "urn:example:sp"
RECIPIENT = "https://sp.example.test/acs"
ISSUER = "https://idp.example.test/metadata"
REQUEST_ID = "_q1"


def test_cli_brand_uses_sentrysaml_and_report_default():
    from samlprobe.cli import build_parser

    parser = build_parser()
    assert parser.prog == "sentrysaml"
    args = parser.parse_args(["response.xml", "--certificate", "idp.pem"])
    assert args.report == "sentrysaml-report.json"


def test_cli_worker_returns_a_bounded_report_without_running_in_parent():
    from samlprobe.core import run_probe_isolated

    report = run_probe_isolated(b"<not-a-saml-response/>", None, now=NOW)
    assert report["report_format"] == "samlprobe-report/v6"
    assert report["validation_profile"]["id"] == "sentrysaml-diagnostic-v2"
    assert report["validation_profile"]["version"] == "2.0"
    assert check(report, "input.decode")["status"] == "PASS"
    assert report["overall"] == "FAIL"


def test_overall_requires_each_mandatory_check_and_rejects_malformed_aggregates():
    from samlprobe.core import OPTIONAL_CHECK_IDS, _check, _overall

    complete = [_check(check_id, "PASS", "ok") for check_id in CHECK_IDS]
    for check_id in OPTIONAL_CHECK_IDS:
        next(item for item in complete if item["id"] == check_id)["status"] = "SKIP"
    assert _overall(complete) == "PASS"
    assert _overall([]) == "WARN"
    assert _overall([item for item in complete if item["id"] != "issuer"]) == "WARN"

    unknown_status = [dict(item) for item in complete]
    unknown_status[0]["status"] = "MAYBE"
    assert _overall(unknown_status) == "WARN"
    malformed_status = [dict(item) for item in complete]
    malformed_status[0]["status"] = {"not": "hashable"}
    assert _overall(malformed_status) == "WARN"
    malformed_id = [dict(item) for item in complete]
    malformed_id[0]["id"] = []
    assert _overall(malformed_id) == "WARN"
    assert _overall(complete + [_check("unexpected.check", "PASS", "ok")]) == "WARN"
    assert _overall(complete + [dict(complete[0])]) == "WARN"
    failed = [dict(item) for item in complete]
    failed[0]["status"] = "FAIL"
    assert _overall(failed) == "FAIL"


def test_unspecified_flow_is_inconclusive_even_when_request_id_matches():
    from lxml import etree

    from samlprobe.core import _request_correlation_check, _subject_confirmation_check

    root = etree.fromstring(response_xml())
    assertions = root.findall("{urn:oasis:names:tc:SAML:2.0:assertion}Assertion")
    correlation = _request_correlation_check(root, assertions, REQUEST_ID, "unspecified")
    confirmation = _subject_confirmation_check(
        root,
        assertions,
        expected_recipient=RECIPIENT,
        expected_request_id=REQUEST_ID,
        sso_flow="unspecified",
        now=NOW,
        clock_skew_seconds=120,
    )
    assert correlation["status"] == "WARN"
    assert confirmation["status"] == "WARN"
    assert "explicit SSO flow" in correlation["message"]


def test_unsupported_and_unevaluated_saml_content_are_profile_warnings():
    from lxml import etree

    from samlprobe.core import _profile_coverage_check

    root = etree.fromstring(response_xml())
    assertion = root.find("{urn:oasis:names:tc:SAML:2.0:assertion}Assertion")
    conditions = assertion.find("{urn:oasis:names:tc:SAML:2.0:assertion}Conditions")
    proxy = etree.SubElement(conditions, "{urn:oasis:names:tc:SAML:2.0:assertion}ProxyRestriction")
    proxy.set("Count", "0")
    response_extensions = etree.SubElement(root, "{urn:oasis:names:tc:SAML:2.0:protocol}Extensions")
    etree.SubElement(response_extensions, "{urn:example:extension}Policy")
    advice = etree.SubElement(assertion, "{urn:oasis:names:tc:SAML:2.0:assertion}Advice")
    etree.SubElement(advice, "{urn:oasis:names:tc:SAML:2.0:assertion}AssertionIDRef").text = "_external"
    result = _profile_coverage_check(root, [assertion])
    assert result["status"] == "WARN"
    assert any("ProxyRestriction" in entry for entry in result["evidence"])
    assert any("Response Extensions" in entry for entry in result["evidence"])
    assert any("Advice" in entry for entry in result["evidence"])

    subject = assertion.find("{urn:oasis:names:tc:SAML:2.0:assertion}Subject")
    etree.SubElement(subject, "{urn:oasis:names:tc:SAML:2.0:assertion}EncryptedID")
    encrypted_result = _profile_coverage_check(root, [assertion])
    assert encrypted_result["status"] == "WARN"
    assert any("EncryptedID" in entry for entry in encrypted_result["evidence"])


def test_valid_bearer_plus_rejected_unbounded_alternative_is_warned():
    from lxml import etree

    from samlprobe.core import _subject_confirmation_check, _time_check

    root = etree.fromstring(response_xml())
    assertion = root.find("{urn:oasis:names:tc:SAML:2.0:assertion}Assertion")
    subject = assertion.find("{urn:oasis:names:tc:SAML:2.0:assertion}Subject")
    alternative = etree.SubElement(subject, "{urn:oasis:names:tc:SAML:2.0:assertion}SubjectConfirmation")
    alternative.set("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
    data = etree.SubElement(alternative, "{urn:oasis:names:tc:SAML:2.0:assertion}SubjectConfirmationData")
    data.set("Recipient", RECIPIENT)
    data.set("InResponseTo", REQUEST_ID)

    confirmation = _subject_confirmation_check(
        root,
        [assertion],
        expected_recipient=RECIPIENT,
        expected_request_id=REQUEST_ID,
        sso_flow="sp-initiated",
        now=NOW,
        clock_skew_seconds=120,
    )
    time_result = _time_check([assertion], NOW, 120)
    assert confirmation["status"] == "WARN"
    assert any("unbounded" in item or "rejected" in item for item in confirmation["evidence"])
    assert time_result["status"] == "WARN"


def test_certificate_file_size_limit_uses_a_bounded_read(tmp_path, monkeypatch):
    from pathlib import Path

    from samlprobe.core import MAX_CERTIFICATE_BYTES, _certificate_info

    certificate = tmp_path / "oversized.pem"
    certificate.write_bytes(b"x" * (MAX_CERTIFICATE_BYTES + 100))
    monkeypatch.setattr(Path, "read_bytes", lambda _self: pytest.fail("unbounded read_bytes must not be used"))
    info, data = _certificate_info(certificate)
    assert data is None
    assert info["readable"] is False
    assert "1 MB" in info["error"]


def test_signature_material_is_omitted_by_default_and_opt_in():
    from lxml import etree

    from samlprobe.core import _signature_block_summary

    xml = b"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="urn:test:c14n"/>
        <ds:SignatureMethod Algorithm="urn:test:sig"/><ds:Reference URI="#a"><ds:DigestMethod Algorithm="urn:test:digest"/></ds:Reference>
      </ds:SignedInfo><ds:SignatureValue>QUJD</ds:SignatureValue></ds:Signature>
    </samlp:Response>"""
    root = etree.fromstring(xml)
    signature = root.find("{http://www.w3.org/2000/09/xmldsig#}Signature")
    summary = _signature_block_summary(signature, root.getroottree())
    assert "signature_xml" not in summary and "signature_value" not in summary
    assert summary["signature_value_sha256"]
    forensic = _signature_block_summary(signature, root.getroottree(), include_signature_material=True)
    assert forensic["signature_value"] == "QUJD"
    assert "<ds:Signature" in forensic["signature_xml"]


def test_inspection_history_is_off_and_does_not_create_database_by_default(tmp_path):
    cache = tmp_path / "history.sqlite3"
    report = run_probe(b"<not-a-response/>", None, replay_cache_path=cache, now=NOW)
    assert check(report, "local.inspection_history")["status"] == "SKIP"
    assert report["overall"] == "FAIL"
    assert not cache.exists()


def test_history_helper_is_scoped_and_writes_only_on_explicit_record(tmp_path):
    import sqlite3

    from samlprobe.core import (
        BEARER_METHOD,
        CHECK_IDS,
        _check,
        _inspection_history_check,
    )

    cache = tmp_path / "history.sqlite3"
    expiry = _format_time(NOW + timedelta(hours=1))
    assertion = {
        "index": 1,
        "identifier": "_private-assertion-id",
        "conditions": [{"not_on_or_after": expiry}],
        "subjects": [{"confirmations": [{"method": BEARER_METHOD, "data": [{"not_on_or_after": expiry}]}]}],
    }
    checks = [_check(check_id, "PASS", "ok") for check_id in CHECK_IDS if check_id != "local.inspection_history"]
    signature_ok = _check("signature.validation", "PASS", "verified")
    certificate_ok = _check("certificate.validation", "PASS", "valid")
    certificate_info = {"sha256": "a" * 64}

    recorded = _inspection_history_check(
        [assertion], signature_ok, certificate_ok, certificate_info, cache, ISSUER, NOW, 120,
        "record-inspected", precondition_checks=checks,
    )
    assert recorded["status"] == "PASS"
    assert cache.is_file()
    if os.name == "posix":
        assert cache.stat().st_mode & 0o777 == 0o600
    assert "consumed by an ACS" in recorded["evidence"][0]
    assert b"_private-assertion-id" not in cache.read_bytes()

    before_read = cache.read_bytes()
    read_only_match = _inspection_history_check(
        [assertion], signature_ok, certificate_ok, certificate_info, cache, ISSUER, NOW, 120,
        "check", precondition_checks=checks,
    )
    assert read_only_match["status"] == "WARN"
    assert "not proof of authentication replay" in read_only_match["message"]
    assert cache.read_bytes() == before_read

    absent_cache = tmp_path / "read-only-no-create.sqlite3"
    no_record = _inspection_history_check(
        [assertion], signature_ok, certificate_ok, certificate_info, absent_cache, ISSUER, NOW, 120,
        "check", precondition_checks=checks,
    )
    assert no_record["status"] == "PASS"
    assert not absent_cache.exists()

    other_trust_domain = _inspection_history_check(
        [assertion], signature_ok, certificate_ok, certificate_info, cache, "https://other-idp.example.test", NOW, 120,
        "check", precondition_checks=checks,
    )
    assert other_trust_domain["status"] == "PASS"

    with sqlite3.connect(cache) as database:
        rows = database.execute("SELECT context_hash, identifier_hash FROM seen_assertions").fetchall()
    assert len(rows) == 1
    assert len(rows[0][0]) == len(rows[0][1]) == 64


def test_legacy_unscoped_history_is_ambiguous_and_read_only(tmp_path):
    import hashlib
    import sqlite3

    from samlprobe.core import (
        BEARER_METHOD,
        CHECK_IDS,
        _check,
        _inspection_history_check,
    )

    cache = tmp_path / "legacy-history.sqlite3"
    assertion_id = "_legacy-assertion"
    expiry = _format_time(NOW + timedelta(hours=1))
    identifier_hash = hashlib.sha256(assertion_id.encode("utf-8")).hexdigest()
    with sqlite3.connect(cache) as database:
        database.execute(
            "CREATE TABLE seen_assertions ("
            "identifier_hash TEXT PRIMARY KEY, first_seen_utc TEXT, expires_at_epoch REAL)"
        )
        database.execute(
            "INSERT INTO seen_assertions VALUES (?, ?, ?)",
            (identifier_hash, "2024-12-31T12:00:00Z", (NOW + timedelta(hours=1)).timestamp()),
        )
    original = cache.read_bytes()

    assertion = {
        "index": 1,
        "identifier": assertion_id,
        "conditions": [{"not_on_or_after": expiry}],
        "subjects": [{"confirmations": [{"method": BEARER_METHOD, "data": [{"not_on_or_after": expiry}]}]}],
    }
    checks = [_check(check_id, "PASS", "ok") for check_id in CHECK_IDS if check_id != "local.inspection_history"]
    result = _inspection_history_check(
        [assertion],
        _check("signature.validation", "PASS", "verified"),
        _check("certificate.validation", "PASS", "valid"),
        {"sha256": "a" * 64},
        cache,
        ISSUER,
        NOW,
        120,
        "check",
        precondition_checks=checks,
    )
    assert result["status"] == "WARN"
    assert "old unscoped" in result["message"]
    assert "cannot be established" in result["message"]
    assert cache.read_bytes() == original


@pytest.fixture(scope="session")
def lab_signing_material(tmp_path_factory):
    """Create an ephemeral local certificate/key pair for constructed lab XML only."""
    import shutil
    import subprocess

    if shutil.which("openssl") is None:
        pytest.skip("OpenSSL is not available for generating an ephemeral test certificate")
    pytest.importorskip("xmlsec")
    work = tmp_path_factory.mktemp("samlprobe-lab-certificate")
    private_key = work / "lab-idp.key"
    certificate = work / "lab-idp.crt"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(private_key), "-out", str(certificate),
            "-days", "1", "-nodes", "-subj", "/CN=SAMLProbe local test IdP",
        ],
        check=True,
        capture_output=True,
    )
    return private_key, certificate


def _sign_lab_xml(xml: bytes, private_key_path):
    """Sign a test-built Response using the ephemeral certificate for lab checks."""
    import xmlsec
    from lxml import etree

    root = etree.fromstring(xml, parser=etree.XMLParser(strip_cdata=False))
    response_id = root.get("ID")
    assert response_id
    signature = xmlsec.template.create(
        root, xmlsec.Transform.EXCL_C14N, xmlsec.Transform.RSA_SHA256, ns="ds"
    )
    reference = xmlsec.template.add_reference(signature, xmlsec.Transform.SHA256, uri=f"#{response_id}")
    xmlsec.template.add_transform(reference, xmlsec.Transform.ENVELOPED)
    xmlsec.template.add_transform(reference, xmlsec.Transform.EXCL_C14N)
    response_issuer = root.find("{urn:oasis:names:tc:SAML:2.0:assertion}Issuer")
    insert_at = root.index(response_issuer) + 1 if response_issuer is not None else 0
    root.insert(insert_at, signature)
    xmlsec.tree.add_ids(root, ["ID"])
    signing_key = xmlsec.Key.from_file(str(private_key_path), xmlsec.KeyFormat.PEM, None)
    context = xmlsec.SignatureContext()
    context.key = signing_key
    context.sign(signature)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def _sign_lab_assertion(xml: bytes, private_key_path):
    """Sign the single plaintext Assertion while leaving the Response wrapper unsigned."""
    import xmlsec
    from lxml import etree

    root = etree.fromstring(xml)
    assertion = root.find("{urn:oasis:names:tc:SAML:2.0:assertion}Assertion")
    assert assertion is not None and assertion.get("ID")
    signature = xmlsec.template.create(
        assertion, xmlsec.Transform.EXCL_C14N, xmlsec.Transform.RSA_SHA256, ns="ds"
    )
    reference = xmlsec.template.add_reference(
        signature, xmlsec.Transform.SHA256, uri=f"#{assertion.get('ID')}"
    )
    xmlsec.template.add_transform(reference, xmlsec.Transform.ENVELOPED)
    xmlsec.template.add_transform(reference, xmlsec.Transform.EXCL_C14N)
    issuer = assertion.find("{urn:oasis:names:tc:SAML:2.0:assertion}Issuer")
    assertion.insert(assertion.index(issuer) + 1 if issuer is not None else 0, signature)
    xmlsec.tree.add_ids(root, ["ID"])
    signing_key = xmlsec.Key.from_file(str(private_key_path), xmlsec.KeyFormat.PEM, None)
    context = xmlsec.SignatureContext()
    context.key = signing_key
    context.sign(signature)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def _format_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def response_xml(*, conditions: str = '', audience_blocks: str | None = None, assertion_id: str = "_a1", extra: str = "", timestamp_now: datetime = NOW) -> bytes:
    if audience_blocks is None:
        audience_blocks = f"<saml:AudienceRestriction><saml:Audience>{AUDIENCE}</saml:Audience></saml:AudienceRestriction>"
    if not conditions:
        conditions = f'NotBefore="{_format_time(timestamp_now - timedelta(hours=1))}" NotOnOrAfter="{_format_time(timestamp_now + timedelta(hours=1))}"'
    confirmation_expiry = _format_time(timestamp_now + timedelta(minutes=30))
    xml = f'''<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
  xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
  ID="_r1" Version="2.0" IssueInstant="{_format_time(timestamp_now)}" InResponseTo="_q1" Destination="{RECIPIENT}">
  <saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://idp.example.test/metadata</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="{assertion_id}" Version="2.0" IssueInstant="{_format_time(timestamp_now)}">
    <saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://idp.example.test/metadata</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">lab-user@example.test</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData Recipient="{RECIPIENT}" InResponseTo="_q1" NotOnOrAfter="{confirmation_expiry}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions {conditions}>{audience_blocks}</saml:Conditions>
  </saml:Assertion>
  {extra}
</samlp:Response>'''
    return xml.encode("utf-8")


def probe(xml: bytes, **kwargs):
    return run_probe(xml, None, now=NOW, **kwargs)


def check(report, check_id: str):
    return next(item for item in report["checks"] if item["id"] == check_id)


def assert_complete_report(report):
    assert {item["id"] for item in report["checks"]} == set(CHECK_IDS)
    assert all(item["evidence"] for item in report["checks"])


def test_auto_detects_xml_and_reports_individual_checks():
    report = probe(response_xml(), expected_audience=AUDIENCE, expected_recipient=RECIPIENT)
    assert report["input"]["encoding"] == "xml"
    assert report["document_structure"]["root"]["local_name"] == "Response"
    assert any(child["local_name"] == "Assertion" for child in report["document_structure"]["children"])
    assert check(report, "xml.parse")["status"] == "PASS"
    assert check(report, "assertion.extraction")["status"] == "PASS"
    assert report["assertions"][0]["identifier"] == "_a1"
    assert report["assertions"][0]["issuer"][0]["value"] == "https://idp.example.test/metadata"
    assert check(report, "conditions.time_window")["status"] == "PASS"
    assert check(report, "audience")["status"] == "PASS"
    assert check(report, "recipient")["status"] == "PASS"
    assert check(report, "signature.validation")["status"] == "FAIL"  # fixture is intentionally unsigned


def test_auto_detects_base64():
    encoded = base64.b64encode(response_xml())
    decoded, mode = decode_payload(encoded)
    assert mode == "base64"
    assert decoded.startswith(b"<?xml")
    report = probe(encoded, expected_audience=AUDIENCE, expected_recipient=RECIPIENT)
    assert report["input"]["encoding"] == "base64"


def test_expired_conditions_fail_time_check():
    xml = response_xml(conditions='NotBefore="2024-01-01T00:00:00Z" NotOnOrAfter="2024-12-31T00:00:00Z"')
    report = probe(xml, expected_audience=AUDIENCE, expected_recipient=RECIPIENT)
    assert check(report, "conditions.time_window")["status"] == "FAIL"


def test_duplicate_identifier_is_flagged():
    xml = response_xml(extra='<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1"/>')
    report = probe(xml, expected_audience=AUDIENCE, expected_recipient=RECIPIENT)
    assert check(report, "xml.id_uniqueness")["status"] == "FAIL"
    assert any("_a1" in item for item in check(report, "xml.id_uniqueness")["evidence"])


def test_multiple_assertions_are_warned_and_uncovered_one_fails_signature_coverage():
    xml = response_xml(extra='<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a2"/>')
    report = probe(xml, expected_audience=AUDIENCE, expected_recipient=RECIPIENT)
    assert check(report, "assertion.count")["status"] == "WARN"
    assert check(report, "signature.validation")["status"] == "FAIL"


def test_comments_are_preserved_and_warned():
    xml = response_xml().replace(b"<saml:Assertion", b"<!-- inspect me -->\n  <saml:Assertion", 1)
    report = probe(xml, expected_audience=AUDIENCE, expected_recipient=RECIPIENT)
    assert check(report, "xml.comments")["status"] == "WARN"
    assert "inspect me" not in str(report)  # comment body is deliberately not copied to reports


def test_audience_restrictions_are_conjunctive():
    blocks = (
        f"<saml:AudienceRestriction><saml:Audience>urn:other</saml:Audience>"
        f"<saml:Audience>{AUDIENCE}</saml:Audience></saml:AudienceRestriction>"
        "<saml:AudienceRestriction><saml:Audience>urn:also-other</saml:Audience></saml:AudienceRestriction>"
    )
    report = probe(response_xml(audience_blocks=blocks), expected_audience=AUDIENCE, expected_recipient=RECIPIENT)
    assert check(report, "audience")["status"] == "FAIL"


def test_wrong_recipient_is_flagged():
    report = probe(response_xml(), expected_audience=AUDIENCE, expected_recipient="https://attacker.example.test/acs")
    assert check(report, "recipient")["status"] == "FAIL"


def test_expected_values_are_required_for_actual_matching():
    report = probe(response_xml())
    assert check(report, "audience")["status"] == "SKIP"
    assert check(report, "recipient")["status"] == "SKIP"
    assert check(report, "issuer")["status"] == "SKIP"
    assert check(report, "request.correlation")["status"] == "WARN"


def test_subject_redaction_and_private_report_permissions(tmp_path):
    report = run_probe(response_xml(), None, now=NOW, redact_subjects=True)
    name_id = report["assertions"][0]["subjects"][0]["identifiers"][0]
    assert name_id["value"] == "[REDACTED]"
    assert name_id["redacted"] is True
    assert "lab-user@example.test" not in json.dumps(report)
    path = tmp_path / "private-report.json"
    save_report(report, path)
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


def test_doctype_is_rejected():
    xml = b'''<!DOCTYPE x [<!ENTITY test "hello">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><samlp:Status>&test;</samlp:Status></samlp:Response>'''
    report = probe(xml)
    assert check(report, "xml.parse")["status"] == "FAIL"
    assert "DOCTYPE" in check(report, "xml.parse")["evidence"][0]


def test_encrypted_assertion_is_explicitly_reported_uninspectable():
    xml = b'''<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:EncryptedAssertion><ciphertext>not-decrypted</ciphertext></saml:EncryptedAssertion></samlp:Response>'''
    report = probe(xml)
    assert check(report, "assertion.encrypted")["status"] == "FAIL"
    assert report["encrypted_assertions"][0]["inspectable"] is False
    assert "not-decrypted" not in str(report)


def test_signed_response_verifies_with_supplied_certificate(tmp_path):
    import shutil
    import subprocess

    import pytest

    if shutil.which("openssl") is None:
        pytest.skip("OpenSSL is not available for generating an ephemeral test certificate")
    xmlsec = pytest.importorskip("xmlsec")
    from lxml import etree

    private_key = tmp_path / "test-idp.key"
    certificate = tmp_path / "test-idp.crt"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(private_key), "-out", str(certificate),
            "-days", "1", "-nodes", "-subj", "/CN=SAMLProbe ephemeral test IdP",
        ],
        check=True,
        capture_output=True,
    )

    test_now = datetime.now(timezone.utc)
    response_cache = tmp_path / "response-replay.sqlite3"
    root = etree.fromstring(response_xml(timestamp_now=test_now))
    signature = xmlsec.template.create(
        root, xmlsec.Transform.EXCL_C14N, xmlsec.Transform.RSA_SHA256, ns="ds"
    )
    reference = xmlsec.template.add_reference(signature, xmlsec.Transform.SHA256, uri="#_r1")
    xmlsec.template.add_transform(reference, xmlsec.Transform.ENVELOPED)
    xmlsec.template.add_transform(reference, xmlsec.Transform.EXCL_C14N)
    root.insert(1, signature)  # Response Issuer precedes the XML Signature in the SAML message sequence.
    xmlsec.tree.add_ids(root, ["ID"])
    signing_key = xmlsec.Key.from_file(str(private_key), xmlsec.KeyFormat.PEM, None)
    signing_context = xmlsec.SignatureContext()
    signing_context.key = signing_key
    signing_context.sign(signature)

    signed_xml = etree.tostring(root, xml_declaration=True, encoding="UTF-8")

    from samlprobe.cli import main

    valid_file = tmp_path / "lab-valid.xml"
    valid_file.write_bytes(signed_xml)
    cli_valid_report_path = tmp_path / "cli-valid-report.json"
    cli_valid_exit = main([
        str(valid_file), "--certificate", str(certificate),
        "--expected-audience", AUDIENCE, "--expected-recipient", RECIPIENT,
        "--expected-issuer", "https://idp.example.test/metadata", "--flow", "sp-initiated", "--expected-request-id", "_q1",
        "--now", _format_time(test_now), "--history-mode", "record-inspected", "--history-cache", str(tmp_path / "cli-valid-replay.sqlite3"),
        "--flow", "sp-initiated", "--output", str(cli_valid_report_path),
    ])
    assert cli_valid_exit == 0
    cli_valid_report = json.loads(cli_valid_report_path.read_text(encoding="utf-8"))
    assert_complete_report(cli_valid_report)
    assert cli_valid_report["document_structure"]["root"]["local_name"] == "Response"

    report = run_probe(
        signed_xml,
        certificate,
        expected_audience=AUDIENCE,
        expected_recipient=RECIPIENT,
        expected_issuer="https://idp.example.test/metadata",
        expected_request_id="_q1",
        sso_flow="sp-initiated",
        now=test_now,
        replay_cache_path=response_cache,
        inspection_history_mode="record-inspected",
        redact_subjects=False,
    )
    assert report["report_format"] == "samlprobe-report/v6"
    assert check(report, "xml.resource_limits")["status"] == "PASS"
    assert check(report, "xml.roundtrip")["status"] == "PASS"
    assert check(report, "response.status")["status"] == "PASS"
    assert check(report, "issuer")["status"] == "PASS"
    assert check(report, "request.correlation")["status"] == "PASS"
    signature_check = check(report, "signature.validation")
    assert signature_check["status"] == "PASS"
    assert signature_check["signature_scope"]["response_signature_verified"] is True
    assert signature_check["signature_scope"]["response_wrapper_unsigned"] is False
    assert signature_check["signature_scope"]["plaintext_assertions_covered"] is True
    assert check(report, "certificate.validation")["status"] == "PASS"
    assert check(report, "local.inspection_history")["status"] == "PASS"
    if os.name == "posix":
        assert response_cache.stat().st_mode & 0o777 == 0o600
    assert report["overall"] == "PASS"
    assert report["certificate"]["x509"]["key_type"] == "RSA"
    assert report["certificate"]["x509"]["key_size_bits"] == 2048
    assert report["assertions"][0]["identifier"] == "_a1"
    assert report["assertions"][0]["issuer"][0]["value"] == "https://idp.example.test/metadata"
    assert report["assertions"][0]["subjects"][0]["identifiers"][0]["value"] == "lab-user@example.test"
    assert report["assertions"][0]["conditions"][0]["audience_restrictions"] == [[AUDIENCE]]
    assert "signature_xml" not in report["response_signatures"][0]
    assert report["response_signatures"][0]["signature_xml_sha256"]
    forensic_report = run_probe(
        signed_xml,
        certificate,
        expected_audience=AUDIENCE,
        expected_recipient=RECIPIENT,
        expected_issuer="https://idp.example.test/metadata",
        expected_request_id="_q1",
        sso_flow="sp-initiated",
        now=test_now,
        include_signature_material=True,
    )
    assert forensic_report["response_signatures"][0]["signature_xml"].startswith("<ds:Signature")

    replay_report = run_probe(
        signed_xml,
        certificate,
        expected_audience=AUDIENCE,
        expected_recipient=RECIPIENT,
        expected_issuer="https://idp.example.test/metadata",
        expected_request_id="_q1",
        sso_flow="sp-initiated",
        now=test_now,
        replay_cache_path=response_cache,
        inspection_history_mode="check",
    )
    assert check(replay_report, "local.inspection_history")["status"] == "WARN"
    assert "not proof of authentication replay" in check(replay_report, "local.inspection_history")["message"]

    expired_certificate_report = run_probe(
        signed_xml,
        certificate,
        now=test_now + timedelta(days=2),
        replay_cache_path=tmp_path / "expired-cert-replay.sqlite3",
    )
    assert check(expired_certificate_report, "certificate.validation")["status"] == "FAIL"
    assert any("expired" in evidence for evidence in check(expired_certificate_report, "certificate.validation")["evidence"])

    tampered_root = etree.fromstring(signed_xml)
    audience_node = tampered_root.xpath(".//saml:Audience", namespaces={"saml": "urn:oasis:names:tc:SAML:2.0:assertion"})[0]
    audience_node.text = "urn:attacker:audience"
    tampered_xml = etree.tostring(tampered_root, xml_declaration=True, encoding="UTF-8")
    tampered_report = run_probe(
        tampered_xml,
        certificate,
        expected_audience=AUDIENCE,
        expected_recipient=RECIPIENT,
        expected_issuer="https://idp.example.test/metadata",
        expected_request_id="_q1",
        sso_flow="sp-initiated",
        now=test_now,
        replay_cache_path=response_cache,
        inspection_history_mode="check",
    )
    assert check(tampered_report, "signature.validation")["status"] == "FAIL"
    assert check(tampered_report, "audience")["status"] == "FAIL"

    flawed_file = tmp_path / "lab-flawed.xml"
    flawed_file.write_bytes(tampered_xml)
    cli_flawed_report_path = tmp_path / "cli-flawed-report.json"
    cli_flawed_exit = main([
        str(flawed_file), "--certificate", str(certificate),
        "--expected-audience", AUDIENCE, "--expected-recipient", RECIPIENT,
        "--expected-issuer", "https://idp.example.test/metadata", "--flow", "sp-initiated", "--expected-request-id", "_q1",
        "--now", _format_time(test_now), "--history-cache", str(tmp_path / "cli-flawed-replay.sqlite3"),
        "--flow", "sp-initiated", "--output", str(cli_flawed_report_path),
    ])
    assert cli_flawed_exit == 1
    cli_flawed_report = json.loads(cli_flawed_report_path.read_text(encoding="utf-8"))
    assert_complete_report(cli_flawed_report)
    assert check(cli_flawed_report, "signature.validation")["status"] == "FAIL"
    assert check(cli_flawed_report, "audience")["status"] == "FAIL"

    assertion_cache = tmp_path / "assertion-replay.sqlite3"
    assertion_root = etree.fromstring(response_xml(timestamp_now=test_now))
    assertion_node = assertion_root.xpath(".//saml:Assertion", namespaces={"saml": "urn:oasis:names:tc:SAML:2.0:assertion"})[0]
    assertion_signature = xmlsec.template.create(
        assertion_node, xmlsec.Transform.EXCL_C14N, xmlsec.Transform.RSA_SHA256, ns="ds"
    )
    assertion_reference = xmlsec.template.add_reference(assertion_signature, xmlsec.Transform.SHA256, uri="#_a1")
    xmlsec.template.add_transform(assertion_reference, xmlsec.Transform.ENVELOPED)
    xmlsec.template.add_transform(assertion_reference, xmlsec.Transform.EXCL_C14N)
    assertion_issuer = assertion_node.find("{urn:oasis:names:tc:SAML:2.0:assertion}Issuer")
    assertion_node.insert(assertion_node.index(assertion_issuer) + 1, assertion_signature)
    xmlsec.tree.add_ids(assertion_root, ["ID"])
    assertion_context = xmlsec.SignatureContext()
    assertion_context.key = signing_key
    assertion_context.sign(assertion_signature)
    assertion_report = run_probe(
        etree.tostring(assertion_root, xml_declaration=True, encoding="UTF-8"),
        certificate,
        expected_audience=AUDIENCE,
        expected_recipient=RECIPIENT,
        expected_issuer="https://idp.example.test/metadata",
        expected_request_id="_q1",
        sso_flow="sp-initiated",
        now=test_now,
        replay_cache_path=assertion_cache,
        inspection_history_mode="record-inspected",
    )
    assertion_signature_check = check(assertion_report, "signature.validation")
    assert assertion_signature_check["status"] == "WARN"
    assert assertion_signature_check["signature_scope"]["response_wrapper_unsigned"] is True
    assert assertion_signature_check["signature_scope"]["response_signature_verified"] is False
    assert assertion_signature_check["signature_scope"]["assertion_signatures_verified"] is True
    assert assertion_signature_check["signature_scope"]["plaintext_assertions_covered"] is True
    assert check(assertion_report, "local.inspection_history")["status"] == "WARN"
    assert not assertion_cache.exists()
    assert assertion_report["overall"] == "WARN"
    assert assertion_report["assertions"][0]["signature_blocks"][0]["signature_method"].endswith("rsa-sha256")


def test_assertion_signature_does_not_bind_mutable_response_wrapper(lab_signing_material):
    from lxml import etree

    private_key, certificate = lab_signing_material
    test_now = datetime.now(timezone.utc)
    assertion_signed = _sign_lab_assertion(response_xml(timestamp_now=test_now), private_key)
    root = etree.fromstring(assertion_signed)
    status_code = root.find(
        "./{urn:oasis:names:tc:SAML:2.0:protocol}Status/"
        "{urn:oasis:names:tc:SAML:2.0:protocol}StatusCode"
    )
    assert status_code is not None
    status_code.set("Value", "urn:oasis:names:tc:SAML:2.0:status:Responder")

    report = run_probe(
        etree.tostring(root, xml_declaration=True, encoding="UTF-8"),
        certificate,
        expected_audience=AUDIENCE,
        expected_recipient=RECIPIENT,
        expected_issuer=ISSUER,
        expected_request_id=REQUEST_ID,
        sso_flow="sp-initiated",
        now=test_now,
    )
    signature = check(report, "signature.validation")
    assert signature["status"] == "WARN"
    assert signature["signature_scope"]["response_wrapper_unsigned"] is True
    assert signature["signature_scope"]["response_signature_verified"] is False
    assert signature["signature_scope"]["assertion_signatures_verified"] is True
    assert signature["signature_scope"]["verified_assertion_signature_count"] == 1
    assert signature["signature_scope"]["plaintext_assertions_covered"] is True
    assert check(report, "response.status")["status"] == "FAIL"
    assert report["overall"] == "FAIL"


def test_signed_status_issuer_and_request_correlation_checks(tmp_path, lab_signing_material):
    private_key, certificate = lab_signing_material
    test_now = datetime.now(timezone.utc)

    def analyze(xml: bytes, cache_path=None):
        return run_probe(
            _sign_lab_xml(xml, private_key),
            certificate,
            expected_audience=AUDIENCE,
            expected_recipient=RECIPIENT,
            expected_issuer=ISSUER,
            expected_request_id=REQUEST_ID,
            sso_flow="sp-initiated",
            now=test_now,
            replay_cache_path=cache_path,
            inspection_history_mode="record-inspected" if cache_path is not None else "off",
        )

    valid_report = analyze(response_xml(timestamp_now=test_now))
    assert check(valid_report, "signature.validation")["status"] == "PASS"
    assert check(valid_report, "response.status")["status"] == "PASS"
    assert check(valid_report, "issuer")["status"] == "PASS"
    assert check(valid_report, "request.correlation")["status"] == "PASS"
    assert check(valid_report, "xml.roundtrip")["status"] == "PASS"

    error_xml = response_xml(timestamp_now=test_now).replace(
        b"urn:oasis:names:tc:SAML:2.0:status:Success",
        b"urn:oasis:names:tc:SAML:2.0:status:Responder",
    )
    rejected_cache = tmp_path / "rejected-response.sqlite3"
    error_report = analyze(error_xml, rejected_cache)
    assert check(error_report, "signature.validation")["status"] == "PASS"
    assert check(error_report, "response.status")["status"] == "FAIL"
    assert check(error_report, "local.inspection_history")["status"] == "WARN"
    assert "required profile checks were missing or not PASS" in check(error_report, "local.inspection_history")["message"]
    assert not rejected_cache.exists()
    assert not rejected_cache.exists()

    wrong_issuer_xml = response_xml(timestamp_now=test_now).replace(
        ISSUER.encode(), b"https://other-idp.example.test/metadata"
    )
    wrong_issuer_report = analyze(wrong_issuer_xml)
    assert check(wrong_issuer_report, "signature.validation")["status"] == "PASS"
    assert check(wrong_issuer_report, "issuer")["status"] == "FAIL"

    wrong_request_xml = response_xml(timestamp_now=test_now).replace(
        b'InResponseTo="_q1"', b'InResponseTo="_other-request"'
    )
    wrong_request_report = analyze(wrong_request_xml)
    assert check(wrong_request_report, "signature.validation")["status"] == "PASS"
    assert check(wrong_request_report, "request.correlation")["status"] == "FAIL"


@pytest.mark.parametrize("markup", [b"<!--split-->", b"<?probe data?>", b"<![CDATA[split]]>"])
def test_signed_identity_markup_is_reported_without_joining_ambiguous_text(lab_signing_material, markup):
    private_key, certificate = lab_signing_material
    test_now = datetime.now(timezone.utc)
    xml = response_xml(timestamp_now=test_now).replace(
        b"lab-user@example.test", b"lab-user" + markup + b"@example.test"
    )
    signed_xml = _sign_lab_xml(xml, private_key)
    report = run_probe(
        signed_xml,
        certificate,
        expected_audience=AUDIENCE,
        expected_recipient=RECIPIENT,
        expected_issuer=ISSUER,
        expected_request_id=REQUEST_ID,
        now=test_now,
    )
    assert check(report, "signature.validation")["status"] == "PASS"
    assert check(report, "xml.roundtrip")["status"] == "PASS"
    assert check(report, "xml.identity_markup")["status"] == "FAIL"
    assert report["assertions"][0]["subjects"][0]["identifiers"][0]["value"] is None


def test_signed_profile_rejects_unapproved_xslt_and_external_reference(lab_signing_material):
    from lxml import etree

    private_key, certificate = lab_signing_material
    test_now = datetime.now(timezone.utc)
    namespaces = {"ds": "http://www.w3.org/2000/09/xmldsig#"}
    for mutation in ("xslt", "external"):
        root = etree.fromstring(_sign_lab_xml(response_xml(timestamp_now=test_now), private_key))
        reference = root.xpath(".//ds:SignedInfo/ds:Reference", namespaces=namespaces)[0]
        if mutation == "xslt":
            transforms = reference.xpath("./ds:Transforms/ds:Transform", namespaces=namespaces)
            transforms[1].set("Algorithm", "http://www.w3.org/TR/1999/REC-xslt-19991116")
        else:
            reference.set("URI", "https://example.invalid/lab-only.xml")
        report = run_probe(
            etree.tostring(root, xml_declaration=True, encoding="UTF-8"),
            certificate,
            expected_audience=AUDIENCE,
            expected_recipient=RECIPIENT,
            expected_issuer=ISSUER,
            expected_request_id=REQUEST_ID,
            now=test_now,
        )
        assert check(report, "signature.validation")["status"] == "FAIL"
        assert any("preflight" in item.lower() or "unsupported" in item.lower() or "reference URI" in item.lower()
                   for item in check(report, "signature.validation")["evidence"])


def test_nested_assertion_in_extensions_fails_even_when_response_signature_verifies(lab_signing_material):
    from lxml import etree

    private_key, certificate = lab_signing_material
    test_now = datetime.now(timezone.utc)
    root = etree.fromstring(response_xml(timestamp_now=test_now))
    assertion = root.find("{urn:oasis:names:tc:SAML:2.0:assertion}Assertion")
    assert assertion is not None
    root.remove(assertion)
    extensions = etree.Element("{urn:oasis:names:tc:SAML:2.0:protocol}Extensions")
    root.insert(1, extensions)
    extensions.append(assertion)
    xml = etree.tostring(root, encoding="UTF-8")
    report = run_probe(
        _sign_lab_xml(xml, private_key),
        certificate,
        expected_audience=AUDIENCE,
        expected_recipient=RECIPIENT,
        expected_issuer=ISSUER,
        expected_request_id=REQUEST_ID,
        now=test_now,
    )
    assert check(report, "signature.validation")["status"] == "PASS"
    assert check(report, "saml.structure")["status"] == "FAIL"
    assert report["overall"] == "FAIL"


def test_xml_resource_limit_stops_before_signature_processing(lab_signing_material):
    from lxml import etree

    private_key, certificate = lab_signing_material
    test_now = datetime.now(timezone.utc)
    root = etree.fromstring(_sign_lab_xml(response_xml(timestamp_now=test_now), private_key))
    for _ in range(MAX_XML_NODES):
        root.append(etree.Comment("bounded lab node"))
    oversized_tree_xml = etree.tostring(root, xml_declaration=True, encoding="UTF-8")
    report = run_probe(oversized_tree_xml, certificate, now=test_now)
    assert check(report, "xml.resource_limits")["status"] == "FAIL"
    assert check(report, "signature.validation")["status"] == "SKIP"
    assert check(report, "xml.roundtrip")["status"] == "SKIP"
    assert report["document_structure"] is None
    assert report["assertions"] == []


def test_xml_depth_limit_stops_before_signature_processing(lab_signing_material):
    from lxml import etree

    private_key, certificate = lab_signing_material
    test_now = datetime.now(timezone.utc)
    root = etree.fromstring(response_xml(timestamp_now=test_now))
    extensions = etree.Element("{urn:oasis:names:tc:SAML:2.0:protocol}Extensions")
    root.insert(1, extensions)
    cursor = extensions
    for _ in range(MAX_XML_DEPTH):
        cursor = etree.SubElement(cursor, "{urn:example:lab}Nested")
    signed_xml = _sign_lab_xml(etree.tostring(root, encoding="UTF-8"), private_key)
    report = run_probe(signed_xml, certificate, now=test_now)
    assert check(report, "xml.resource_limits")["status"] == "FAIL"
    assert any("depth exceeds" in item for item in check(report, "xml.resource_limits")["evidence"])
    assert check(report, "signature.validation")["status"] == "SKIP"


def test_bundled_schema_validation_rejects_invalid_structure_and_ignores_message_schema_location():
    invalid_schema = response_xml().replace(b'ID="_r1"', b'', 1)
    invalid_report = probe(invalid_schema)
    assert check(invalid_report, "xml.schema")["status"] == "FAIL"
    assert check(invalid_report, "signature.validation")["status"] == "FAIL"
    assert "not invoked" in check(invalid_report, "signature.validation")["message"]

    invalid_profile = response_xml().replace(b'Version="2.0"', b'Version="1.0"', 1)
    profile_report = probe(invalid_profile)
    assert check(profile_report, "xml.schema")["status"] == "PASS"
    assert check(profile_report, "saml.required_fields")["status"] == "FAIL"

    with_remote_hint = response_xml().replace(
        b'ID="_r1"',
        b'ID="_r1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        b'xsi:schemaLocation="urn:oasis:names:tc:SAML:2.0:protocol https://invalid.example/schema.xsd"',
        1,
    )
    report = probe(with_remote_hint)
    assert check(report, "xml.schema")["status"] == "PASS"
    assert any("package-local" in item for item in check(report, "xml.schema")["evidence"])


def test_default_subject_output_is_redacted():
    report = probe(response_xml())
    identifier = report["assertions"][0]["subjects"][0]["identifiers"][0]
    assert identifier["value"] == "[REDACTED]"
    assert identifier["redacted"] is True
    assert "lab-user@example.test" not in json.dumps(report)


def test_sp_initiated_requires_request_id_and_idp_flow_rejects_correlation():
    missing_request = probe(response_xml(), expected_recipient=RECIPIENT, sso_flow="sp-initiated")
    assert check(missing_request, "request.correlation")["status"] == "FAIL"
    assert check(missing_request, "subject.confirmation")["status"] == "FAIL"

    from lxml import etree

    root = etree.fromstring(response_xml(timestamp_now=NOW))
    root.attrib.pop("InResponseTo")
    data = root.xpath(".//saml:SubjectConfirmationData", namespaces={"saml": "urn:oasis:names:tc:SAML:2.0:assertion"})[0]
    data.attrib.pop("InResponseTo")
    unsolicited = etree.tostring(root, encoding="UTF-8")
    report = probe(unsolicited, expected_recipient=RECIPIENT, sso_flow="idp-initiated")
    assert check(report, "request.correlation")["status"] == "PASS"
    assert check(report, "subject.confirmation")["status"] == "PASS"


def test_mixed_confirmation_candidates_cannot_combine_to_fake_a_match(tmp_path, lab_signing_material):
    from lxml import etree

    private_key, certificate = lab_signing_material
    root = etree.fromstring(response_xml(timestamp_now=NOW))
    subject = root.xpath(".//saml:Subject", namespaces={"saml": "urn:oasis:names:tc:SAML:2.0:assertion"})[0]
    for old_confirmation in list(subject.findall("{urn:oasis:names:tc:SAML:2.0:assertion}SubjectConfirmation")):
        subject.remove(old_confirmation)
    expiry = _format_time(NOW + timedelta(minutes=30))
    for recipient, request_id in (("https://wrong.example.test/acs", "_q1"), (RECIPIENT, "_wrong")):
        confirmation = etree.SubElement(subject, "{urn:oasis:names:tc:SAML:2.0:assertion}SubjectConfirmation")
        confirmation.set("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
        data = etree.SubElement(confirmation, "{urn:oasis:names:tc:SAML:2.0:assertion}SubjectConfirmationData")
        data.set("Recipient", recipient)
        data.set("InResponseTo", request_id)
        data.set("NotOnOrAfter", expiry)
    signed = _sign_lab_xml(etree.tostring(root, encoding="UTF-8"), private_key)
    cache = tmp_path / "must-not-record.sqlite3"
    report = run_probe(
        signed,
        certificate,
        expected_audience=AUDIENCE,
        expected_recipient=RECIPIENT,
        expected_issuer=ISSUER,
        expected_request_id=REQUEST_ID,
        sso_flow="sp-initiated",
        now=NOW,
        replay_cache_path=cache,
    )
    assert check(report, "xml.schema")["status"] == "PASS"
    assert check(report, "recipient")["status"] == "PASS"
    assert check(report, "request.correlation")["status"] == "PASS"
    assert check(report, "signature.validation")["status"] == "PASS"
    assert check(report, "subject.confirmation")["status"] == "FAIL"
    assert check(report, "local.inspection_history")["status"] == "SKIP"
    assert not cache.exists()


def test_replay_cache_expires_entries_only_after_signed_validity_window(tmp_path, lab_signing_material):
    private_key, certificate = lab_signing_material
    cache = tmp_path / "expiring-replay.sqlite3"
    base_time = datetime.now(timezone.utc)

    def analyze(assertion_id: str, evaluation_time: datetime):
        signed = _sign_lab_xml(response_xml(assertion_id=assertion_id, timestamp_now=evaluation_time), private_key)
        return run_probe(
            signed,
            certificate,
            expected_audience=AUDIENCE,
            expected_recipient=RECIPIENT,
            expected_issuer=ISSUER,
            expected_request_id=REQUEST_ID,
            sso_flow="sp-initiated",
            now=evaluation_time,
            replay_cache_path=cache,
            inspection_history_mode="record-inspected",
        )

    first = analyze("_expire1", base_time)
    assert check(first, "local.inspection_history")["status"] == "PASS"
    second_time = base_time + timedelta(hours=2)
    second = analyze("_expire2", second_time)
    assert check(second, "local.inspection_history")["status"] == "PASS"
    assert any("pruned: 1" in item for item in check(second, "local.inspection_history")["evidence"])
    import sqlite3
    with sqlite3.connect(cache) as database:
        rows = database.execute("SELECT identifier_hash FROM seen_assertions").fetchall()
    assert len(rows) == 1


def test_input_and_clock_skew_limits_have_hard_ceilings():
    with pytest.raises(ValueError, match="hard"):
        run_probe(b"<x/>", None, max_bytes=HARD_MAX_INPUT_BYTES + 1)
    with pytest.raises(ValueError, match="hard"):
        run_probe(b"<x/>", None, clock_skew_seconds=HARD_MAX_CLOCK_SKEW_SECONDS + 1)


def test_cli_refuses_to_overwrite_response_and_caps_max_bytes(tmp_path):
    from samlprobe.cli import main

    response_file = tmp_path / "response.xml"
    certificate_file = tmp_path / "lab.crt"
    response_file.write_bytes(b"keep me")
    certificate_file.write_text("not read for argument-validation test", encoding="utf-8")
    with pytest.raises(SystemExit) as overwrite_error:
        main([str(response_file), "--certificate", str(certificate_file), "--report", str(response_file)])
    assert overwrite_error.value.code == 2
    assert response_file.read_bytes() == b"keep me"

    with pytest.raises(SystemExit) as cap_error:
        main([
            str(response_file), "--certificate", str(certificate_file),
            "--max-bytes", str(HARD_MAX_INPUT_BYTES + 1), "--report", str(tmp_path / "report.json"),
        ])
    assert cap_error.value.code == 2


def test_policy_text_and_destination_are_not_silently_trimmed():
    whitespace_issuer = response_xml().replace(
        b'<saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">https://idp.example.test/metadata</saml:Issuer>',
        b'<saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity"> https://idp.example.test/metadata</saml:Issuer>',
        1,
    )
    issuer_report = probe(whitespace_issuer, expected_issuer=ISSUER)
    assert check(issuer_report, "issuer")["status"] == "FAIL"

    whitespace_destination = response_xml().replace(
        f'Destination="{RECIPIENT}"'.encode(),
        f'Destination=" {RECIPIENT}"'.encode(),
        1,
    )
    recipient_report = probe(
        whitespace_destination,
        expected_audience=AUDIENCE,
        expected_recipient=RECIPIENT,
        expected_issuer=ISSUER,
        expected_request_id=REQUEST_ID,
        sso_flow="sp-initiated",
    )
    assert check(recipient_report, "recipient")["status"] == "FAIL"
    assert check(recipient_report, "subject.confirmation")["status"] == "FAIL"


@pytest.mark.parametrize("mutation", ["namespaced_attribute", "child_element", "text", "tail", "confirmation_child"])
def test_unhandled_subject_confirmation_content_cannot_pass(mutation):
    from lxml import etree

    from samlprobe.core import (
        _profile_coverage_check,
        _subject_confirmation_check,
    )

    root = etree.fromstring(response_xml())
    assertion = root.find("{urn:oasis:names:tc:SAML:2.0:assertion}Assertion")
    confirmation = root.find(
        ".//{urn:oasis:names:tc:SAML:2.0:assertion}SubjectConfirmation"
    )
    data = confirmation.find("{urn:oasis:names:tc:SAML:2.0:assertion}SubjectConfirmationData")
    if mutation == "namespaced_attribute":
        data.set("{urn:example:extension}Policy", "allow")
    elif mutation == "child_element":
        etree.SubElement(data, "{urn:example:extension}Policy").text = "allow"
    elif mutation == "text":
        data.text = "uninterpreted policy text"
    elif mutation == "tail":
        data.tail = "uninterpreted trailing policy text"
    else:
        etree.SubElement(confirmation, "{urn:example:extension}Policy").text = "allow"

    coverage = _profile_coverage_check(root, [assertion])
    confirmation_check = _subject_confirmation_check(
        root,
        [assertion],
        expected_recipient=RECIPIENT,
        expected_request_id=REQUEST_ID,
        sso_flow="sp-initiated",
        now=NOW,
        clock_skew_seconds=120,
    )
    assert coverage["status"] == "WARN"
    assert confirmation_check["status"] == "FAIL"
    assert any("unhandled" in item.lower() or "unevaluated" in item.lower()
               for item in coverage["evidence"])
    assert any("unhandled" in item.lower() or "unevaluated" in item.lower()
               for item in confirmation_check["evidence"])


def test_expected_policy_values_are_trimmed_once_and_reported_normalized():
    report = probe(
        response_xml(),
        expected_audience=f"  {AUDIENCE}\t",
        expected_recipient=f"\n{RECIPIENT} ",
        expected_issuer=f" {ISSUER}  ",
        expected_request_id=f"\t{REQUEST_ID} ",
        sso_flow="sp-initiated",
    )
    assert check(report, "audience")["status"] == "PASS"
    assert check(report, "recipient")["status"] == "PASS"
    assert check(report, "issuer")["status"] == "PASS"
    assert check(report, "request.correlation")["status"] == "PASS"
    assert report["configuration"]["expected_audience"] == AUDIENCE
    assert report["configuration"]["expected_recipient"] == RECIPIENT
    assert report["configuration"]["expected_issuer"] == ISSUER
    assert report["configuration"]["expected_request_id"] == REQUEST_ID


def test_ambiguous_multi_certificate_pem_bundle_is_rejected(tmp_path, lab_signing_material):
    private_key, certificate = lab_signing_material
    test_now = datetime.now(timezone.utc)
    certificate_bundle = tmp_path / "two-certificates.pem"
    certificate_bytes = certificate.read_bytes()
    certificate_bundle.write_bytes(certificate_bytes + b"\n" + certificate_bytes)
    signed = _sign_lab_xml(response_xml(timestamp_now=test_now), private_key)

    report = run_probe(signed, certificate_bundle, now=test_now)
    assert check(report, "certificate.validation")["status"] == "FAIL"
    assert check(report, "signature.validation")["status"] == "FAIL"
    assert "exactly one" in " ".join(check(report, "certificate.validation")["evidence"])


def test_read_only_history_uses_a_private_wal_snapshot_without_touching_source_sidecars(tmp_path):
    import hashlib
    import sqlite3

    from samlprobe.core import _history_read_matches

    database_path = tmp_path / "history-wal.sqlite3"
    context_hash = "c" * 64
    identifier_hash = "d" * 64
    database = sqlite3.connect(database_path)
    try:
        assert database.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() == "wal"
        database.execute(
            "CREATE TABLE seen_assertions ("
            "context_hash TEXT NOT NULL, identifier_hash TEXT NOT NULL, first_seen_utc TEXT NOT NULL, "
            "expires_at_epoch REAL, PRIMARY KEY(context_hash, identifier_hash))"
        )
        database.execute(
            "INSERT INTO seen_assertions VALUES (?, ?, ?, ?)",
            (context_hash, identifier_hash, "2025-01-01T11:00:00Z", NOW.timestamp() + 3600),
        )
        database.commit()
        wal_path = Path(str(database_path) + "-wal")
        shm_path = Path(str(database_path) + "-shm")
        assert wal_path.is_file()
        assert shm_path.is_file()
        source_paths = [database_path, wal_path, shm_path]
        before = {
            path: (hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns, path.stat().st_size)
            for path in source_paths
        }

        scoped, legacy = _history_read_matches(
            database_path,
            context_hash,
            {identifier_hash},
            NOW,
        )
        assert legacy == []
        assert len(scoped) == 1
        assert identifier_hash[:12] in scoped[0]
        after = {
            path: (hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns, path.stat().st_size)
            for path in source_paths
        }
        assert after == before
    finally:
        database.close()


def test_doctype_preflight_rejects_before_lxml_tree_construction(tmp_path, monkeypatch):
    from lxml import etree

    from samlprobe import core

    secret = tmp_path / "entity-secret.txt"
    secret.write_text("must-not-be-expanded", encoding="utf-8")
    xml = (
        b'<!DOCTYPE samlp:Response [<!ENTITY leak SYSTEM "'
        + secret.as_uri().encode("ascii")
        + b'"><!ENTITY nested "&leak;">]>'
        b'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">'
        b'<samlp:Status>&nested;</samlp:Status></samlp:Response>'
    )

    def forbidden_tree_construction(*_args, **_kwargs):
        pytest.fail("lxml tree construction must not begin for a document containing DOCTYPE")

    monkeypatch.setattr(etree, "fromstring", forbidden_tree_construction)
    with pytest.raises(ValueError, match="DOCTYPE"):
        core._parse_xml(xml)


def test_bounded_worker_enforces_output_limit_while_streaming():
    import sys
    import time

    from samlprobe.core import _run_bounded_worker

    started = time.monotonic()
    with pytest.raises(RuntimeError, match="bounded stdout limit"):
        _run_bounded_worker(
            [sys.executable, "-c", "import sys,time; sys.stdout.write('x'*1000000); sys.stdout.flush(); time.sleep(20)"],
            b"",
            cwd=Path.cwd(),
            env=os.environ.copy(),
            timeout=5,
            stdout_limit=1024,
            stderr_limit=1024,
        )
    assert time.monotonic() - started < 4


@pytest.mark.skipif(os.name != "posix", reason="verifies POSIX process-group termination")
def test_bounded_worker_timeout_terminates_descendant_process_group(tmp_path):
    import sys
    import time

    from samlprobe.core import _run_bounded_worker

    marker = tmp_path / "child-terminated.txt"
    child_code = (
        "import pathlib,signal,sys,time; "
        "signal.signal(signal.SIGTERM, lambda *_: pathlib.Path(sys.argv[1]).write_text('terminated')); "
        "time.sleep(20)"
    )
    parent_code = (
        "import subprocess,sys,time; "
        f"subprocess.Popen([sys.executable, '-c', {child_code!r}, {str(marker)!r}]); "
        "time.sleep(20)"
    )
    started = time.monotonic()
    with pytest.raises(TimeoutError, match="process group was terminated"):
        _run_bounded_worker(
            [sys.executable, "-c", parent_code],
            b"",
            cwd=Path.cwd(),
            env=os.environ.copy(),
            timeout=0.5,
            stdout_limit=1024,
            stderr_limit=1024,
        )
    assert time.monotonic() - started < 4
    assert marker.read_text(encoding="utf-8") == "terminated"
