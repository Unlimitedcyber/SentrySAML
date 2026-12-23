from __future__ import annotations

import base64
import os
from datetime import timedelta
from pathlib import Path

import pytest
from lxml import etree
from test_probe import (
    AUDIENCE,
    ISSUER,
    NOW,
    RECIPIENT,
    REQUEST_ID,
    response_xml,
)

from samlprobe.core import run_probe

SAML = "{urn:oasis:names:tc:SAML:2.0:assertion}"
SAMLP = "{urn:oasis:names:tc:SAML:2.0:protocol}"
DS = "{http://www.w3.org/2000/09/xmldsig#}"
XSI = "http://www.w3.org/2001/XMLSchema-instance"


@pytest.fixture(scope="module")
def signing_material(tmp_path_factory):
    import xmlsec  # noqa: F401

    directory = tmp_path_factory.mktemp("semantic-signing")
    key = directory / "trusted.key"
    certificate = directory / "trusted.crt"
    attacker_key = directory / "attacker.key"
    attacker_certificate = directory / "attacker.crt"
    for key_path, cert_path, common_name in (
        (key, certificate, "Trusted pinned IdP"),
        (attacker_key, attacker_certificate, "Untrusted attacker"),
    ):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(private_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=1))
            .not_valid_after(NOW + timedelta(days=365))
            .sign(private_key, hashes.SHA256())
        )
        key_path.write_bytes(private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key, certificate, attacker_key, attacker_certificate


def sign_response(xml: bytes, key: Path) -> bytes:
    import xmlsec

    root = etree.fromstring(xml)
    signature = xmlsec.template.create(root, xmlsec.Transform.EXCL_C14N, xmlsec.Transform.RSA_SHA256, ns="ds")
    reference = xmlsec.template.add_reference(signature, xmlsec.Transform.SHA256, uri=f"#{root.get('ID')}")
    xmlsec.template.add_transform(reference, xmlsec.Transform.ENVELOPED)
    xmlsec.template.add_transform(reference, xmlsec.Transform.EXCL_C14N)
    issuer = root.find(f"{SAML}Issuer")
    root.insert(root.index(issuer) + 1 if issuer is not None else 0, signature)
    xmlsec.tree.add_ids(root, ["ID"])
    context = xmlsec.SignatureContext()
    context.key = xmlsec.Key.from_file(str(key), xmlsec.KeyFormat.PEM, None)
    context.sign(signature)
    return etree.tostring(root, encoding="UTF-8", xml_declaration=True)


def probe_signed(xml: bytes, certificate: Path):
    report = run_probe(
        xml, certificate, now=NOW, expected_audience=AUDIENCE,
        expected_recipient=RECIPIENT, expected_issuer=ISSUER, expected_request_id=REQUEST_ID,
        sso_flow="sp-initiated",
    )
    return report, {item["id"]: item for item in report["checks"]}


def statement(xml_type: str, body: str, attributes: str = "") -> etree._Element:
    return etree.fromstring(
        f'<saml:Statement xmlns:saml="{SAML[1:-1]}" xmlns:xsi="{XSI}" '
        f'xsi:type="saml:{xml_type}" {attributes}>{body}</saml:Statement>'.encode()
    )


def literal_statement(tag: str, body: str, attributes: str = "") -> etree._Element:
    return etree.fromstring(
        f'<saml:{tag} xmlns:saml="{SAML[1:-1]}" {attributes}>{body}</saml:{tag}>'.encode()
    )


def serialize(root: etree._Element) -> bytes:
    return etree.tostring(root, encoding="UTF-8", xml_declaration=True)


@pytest.mark.parametrize(
    ("xml_type", "literal_tag", "body", "attributes", "needle"),
    [
        (
            "AttributeStatementType", "AttributeStatement",
            '<saml:Attribute Name="role"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute>',
            "", "AttributeStatement",
        ),
        (
            "AuthzDecisionStatementType", "AuthzDecisionStatement",
            '<saml:Action Namespace="urn:example:action">read</saml:Action>',
            'Decision="Permit" Resource="https://sp.example.test/admin"', "AuthzDecisionStatement",
        ),
    ],
)
def test_polymorphic_and_literal_statements_are_never_unqualified_pass(
    signing_material, xml_type, literal_tag, body, attributes, needle,
):
    key, certificate, _, _ = signing_material
    for factory in (
        lambda root: root.find(f"{SAML}Assertion").append(statement(xml_type, body, attributes)),
        lambda root: root.find(f"{SAML}Assertion").append(literal_statement(literal_tag, body, attributes)),
    ):
        root = etree.fromstring(response_xml())
        factory(root)
        report, checks = probe_signed(sign_response(serialize(root), key), certificate)
        assert report["overall"] == "WARN"
        assert checks["profile.coverage"]["status"] == "WARN"
        assert needle in " ".join(checks["profile.coverage"]["evidence"])
        assert report["result_dimensions"]["profile_fully_evaluated"]["passed"] is False


def test_polymorphic_and_literal_expired_authn_sessions_fail(signing_material):
    key, certificate, _, _ = signing_material
    expired = (NOW - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    instant = (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    body = (
        '<saml:AuthnContext><saml:AuthnContextClassRef>'
        'urn:oasis:names:tc:SAML:2.0:ac:classes:Password'
        '</saml:AuthnContextClassRef></saml:AuthnContext>'
    )
    attributes = f'AuthnInstant="{instant}" SessionNotOnOrAfter="{expired}" SessionIndex="s1"'
    for maker in (statement, literal_statement):
        root = etree.fromstring(response_xml())
        if maker is statement:
            node = maker("AuthnStatementType", body, attributes)
        else:
            node = maker("AuthnStatement", body, attributes)
        root.find(f"{SAML}Assertion").append(node)
        report, checks = probe_signed(sign_response(serialize(root), key), certificate)
        assert checks["conditions.time_window"]["status"] == "FAIL"
        assert "SessionNotOnOrAfter has expired" in " ".join(checks["conditions.time_window"]["evidence"])
        assert report["overall"] == "FAIL"
        summary = report["assertions"][0]["statements"][0]
        assert summary["effective_type"] == "AuthnStatement"
        assert summary["session_not_on_or_after"] == expired


def test_missing_authn_instant_and_unbounded_session_are_not_silent_pass(signing_material):
    key, certificate, _, _ = signing_material
    root = etree.fromstring(response_xml())
    root.find(f"{SAML}Assertion").append(literal_statement(
        "AuthnStatement",
        '<saml:AuthnContext><saml:AuthnContextClassRef>urn:example:password</saml:AuthnContextClassRef></saml:AuthnContext>',
    ))
    _report, checks = probe_signed(sign_response(serialize(root), key), certificate)
    assert checks["conditions.time_window"]["status"] == "FAIL"
    evidence = " ".join(checks["conditions.time_window"]["evidence"])
    assert "AuthnInstant is missing" in evidence
    assert "SessionNotOnOrAfter is absent" in evidence


def test_nested_status_failure_and_success_cannot_hide_behind_top_level_success(signing_material):
    key, certificate, _, _ = signing_material
    for value, expected in (
        ("urn:oasis:names:tc:SAML:2.0:status:AuthnFailed", "FAIL"),
        ("urn:oasis:names:tc:SAML:2.0:status:Success", "WARN"),
    ):
        root = etree.fromstring(response_xml())
        top = root.find(f"{SAMLP}Status/{SAMLP}StatusCode")
        nested = etree.SubElement(top, f"{SAMLP}StatusCode")
        nested.set("Value", value)
        report, checks = probe_signed(sign_response(serialize(root), key), certificate)
        assert checks["response.status"]["status"] == expected
        assert report["overall"] != "PASS"


def test_nameid_and_issuer_policy_attributes_prevent_unqualified_pass(signing_material):
    key, certificate, _, _ = signing_material
    root = etree.fromstring(response_xml())
    name_id = root.find(f".//{SAML}NameID")
    name_id.set("Format", "urn:example:unsupported-format")
    name_id.set("NameQualifier", "untrusted-qualifier")
    name_id.set("SPNameQualifier", "other-sp")
    name_id.set("SPProvidedID", "other-provided-id")
    for issuer in root.findall(f".//{SAML}Issuer"):
        issuer.set("NameQualifier", "untrusted-qualifier")
    _report, checks = probe_signed(sign_response(serialize(root), key), certificate)
    assert checks["issuer"]["status"] == "WARN"
    assert checks["profile.coverage"]["status"] == "WARN"
    all_evidence = " ".join(checks["profile.coverage"]["evidence"] + checks["issuer"]["evidence"])
    assert "unsupported-format" in all_evidence
    assert "NameQualifier" in all_evidence
    assert "SPNameQualifier" in all_evidence
    assert "SPProvidedID" in all_evidence


def test_issuer_non_entity_format_fails_even_when_text_matches(signing_material):
    key, certificate, _, _ = signing_material
    root = etree.fromstring(response_xml())
    for issuer in root.findall(f".//{SAML}Issuer"):
        issuer.set("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
    report, checks = probe_signed(sign_response(serialize(root), key), certificate)
    assert checks["issuer"]["status"] == "FAIL"
    assert report["overall"] == "FAIL"


def test_unhandled_condition_and_confirmation_extensions_warn(signing_material):
    key, certificate, _, _ = signing_material
    root = etree.fromstring(response_xml())
    conditions = root.find(f".//{SAML}Conditions")
    conditions.set("{urn:example:extension}Policy", "allow")
    confirmation = root.find(f".//{SAML}SubjectConfirmation")
    confirmation.set("{urn:example:extension}Policy", "allow")
    report, checks = probe_signed(sign_response(serialize(root), key), certificate)
    assert checks["profile.coverage"]["status"] == "WARN"
    assert report["overall"] != "PASS"


def test_recognized_nameid_formats_are_opaque_not_unsupported(signing_material):
    key, certificate, _, _ = signing_material
    for value in (
        "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
    ):
        root = etree.fromstring(response_xml())
        root.find(f".//{SAML}NameID").set("Format", value)
        report, checks = probe_signed(sign_response(serialize(root), key), certificate)
        assert checks["profile.coverage"]["status"] == "PASS"
        assert report["overall"] == "PASS"
        assert report["overall_label"] == "DIAGNOSTIC_PASS"
        assert report["result_dimensions"]["web_sso_authentication_decision"]["status"] == "NOT_EVALUATED"


def _attacker_keyinfo(root: etree._Element, attacker_certificate: Path, kind: str) -> None:
    signature = root.find(f"{DS}Signature")
    key_info = etree.SubElement(signature, f"{DS}KeyInfo")
    if kind == "x509":
        data = etree.SubElement(key_info, f"{DS}X509Data")
        text = "".join(
            line for line in attacker_certificate.read_text().splitlines() if not line.startswith("-----")
        )
        etree.SubElement(data, f"{DS}X509Certificate").text = text
    else:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa

        certificate = x509.load_pem_x509_certificate(attacker_certificate.read_bytes())
        public = certificate.public_key()
        assert isinstance(public, rsa.RSAPublicKey)
        numbers = public.public_numbers()
        value = etree.SubElement(key_info, f"{DS}KeyValue")
        rsa_value = etree.SubElement(value, f"{DS}RSAKeyValue")
        for tag, number in (("Modulus", numbers.n), ("Exponent", numbers.e)):
            raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
            etree.SubElement(rsa_value, f"{DS}{tag}").text = base64.b64encode(raw).decode()


@pytest.mark.parametrize("kind", ["x509", "keyvalue"])
def test_document_attacker_keyinfo_is_ignored_by_pinned_trusted_key(signing_material, kind):
    key, certificate, _, attacker_certificate = signing_material
    root = etree.fromstring(sign_response(response_xml(), key))
    _attacker_keyinfo(root, attacker_certificate, kind)
    report, checks = probe_signed(serialize(root), certificate)
    assert checks["signature.validation"]["status"] == "PASS"
    assert report["overall"] == "PASS"
    scope = checks["signature.validation"]["signature_scope"]
    assert scope["document_key_info_present"] is True
    assert scope["enabled_document_key_data"] == []
    assert report["response_signatures"][0]["key_info"]["present"] is True


def test_attacker_signed_document_cannot_be_accepted_with_trusted_certificate(signing_material):
    _, certificate, attacker_key, _ = signing_material
    xml = sign_response(response_xml(), attacker_key)
    report, checks = probe_signed(xml, certificate)
    assert checks["signature.validation"]["status"] == "FAIL"
    assert report["overall"] == "FAIL"


def test_report_dimensions_explicitly_separate_authentication_from_diagnostics(signing_material):
    key, certificate, _, _ = signing_material
    report, _checks = probe_signed(sign_response(response_xml(), key), certificate)
    assert report["report_format"] == "samlprobe-report/v6"
    assert report["validation_profile"]["id"] == "sentrysaml-diagnostic-v2"
    assert report["tool"]["version"] == "0.7.0"
    for name in ("schema_valid", "signature_valid", "profile_fully_evaluated", "session_policy_evaluated"):
        assert report["result_dimensions"][name]["passed"] is True
    assert report["result_dimensions"]["web_sso_authentication_decision"] == {
        "check_id": None, "status": "NOT_EVALUATED", "passed": False, "conclusive": False,
    }


def test_consent_is_inventoried_and_never_silently_accepted(signing_material):
    key, certificate, _, _ = signing_material
    for consent in (
        "urn:oasis:names:tc:SAML:2.0:consent:obtained",
        "urn:example:consent:unknown",
    ):
        root = etree.fromstring(response_xml())
        root.set("Consent", consent)
        report, checks = probe_signed(sign_response(serialize(root), key), certificate)
        assert checks["signature.validation"]["status"] == "PASS"
        assert checks["profile.coverage"]["status"] == "WARN"
        assert "Consent" in " ".join(checks["profile.coverage"]["evidence"])
        assert report["overall"] == "WARN"


def test_status_message_and_detail_are_not_invisible(signing_material):
    key, certificate, _, _ = signing_material
    for tag in ("StatusMessage", "StatusDetail"):
        root = etree.fromstring(response_xml())
        status = root.find(f"{SAMLP}Status")
        node = etree.SubElement(status, f"{SAMLP}{tag}")
        if tag == "StatusMessage":
            node.text = "secondary diagnostic text"
        else:
            etree.SubElement(node, "{urn:example:extension}Detail").text = "extension text"
        report, checks = probe_signed(sign_response(serialize(root), key), certificate)
        assert checks["profile.coverage"]["status"] == "WARN"
        assert tag in " ".join(checks["profile.coverage"]["evidence"])
        assert report["overall"] == "WARN"


def test_valid_authn_instant_with_unbounded_session_warns(signing_material):
    key, certificate, _, _ = signing_material
    instant = (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    root = etree.fromstring(response_xml())
    root.find(f"{SAML}Assertion").append(literal_statement(
        "AuthnStatement",
        '<saml:AuthnContext><saml:AuthnContextClassRef>urn:example:password</saml:AuthnContextClassRef></saml:AuthnContext>',
        f'AuthnInstant="{instant}"',
    ))
    _report, checks = probe_signed(sign_response(serialize(root), key), certificate)
    assert checks["conditions.time_window"]["status"] == "WARN"
    assert "SessionNotOnOrAfter is absent" in " ".join(checks["conditions.time_window"]["evidence"])


def test_report_includes_python_and_native_library_versions(signing_material):
    key, certificate, _, _ = signing_material
    report, _checks = probe_signed(sign_response(response_xml(), key), certificate)
    runtime = report["tool"]["runtime"]
    assert runtime["xmlsec_python_binding"]
    assert runtime["xmlsec_native_runtime"]
    assert runtime["xmlsec_native_libxml2_runtime"]
    assert runtime["libxml2_runtime"]
    assert "xmlsec_native_compiled" not in runtime


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="requires a desktop or xvfb-run display")
def test_gui_window_enabled_history_modes_end_to_end(tmp_path, monkeypatch, signing_material):
    import time

    from samlprobe import gui

    key, certificate, _, _ = signing_material
    response = tmp_path / "window-response.xml"
    response.write_bytes(sign_response(response_xml(), key))
    history = tmp_path / "window-history.sqlite3"
    monkeypatch.setattr(
        gui.messagebox, "showerror",
        lambda *args, **kwargs: pytest.fail(f"unexpected GUI error dialog: {args} {kwargs}"),
    )
    root = gui.tk.Tk()
    try:
        app = gui.SentrySAMLGUI(root)
        app.response_var.set(str(response))
        app.certificate_var.set(str(certificate))
        app.audience_var.set(AUDIENCE)
        app.recipient_var.set(RECIPIENT)
        app.issuer_var.set(ISSUER)
        app.request_id_var.set(REQUEST_ID)
        app.flow_var.set("sp-initiated")
        app.now_var.set("2025-01-01T12:00:00Z")
        app.replay_cache_var.set(str(history))

        for mode, expected_overall, expected_history in (
            ("record-inspected", "PASS", "PASS"),
            ("check", "WARN", "WARN"),
        ):
            report_path = tmp_path / f"window-{mode}.json"
            app.report_var.set(str(report_path))
            app.history_mode_var.set(mode)
            app._toggle_replay()
            app._start_probe()
            deadline = time.monotonic() + 15
            while app._busy and time.monotonic() < deadline:
                root.update()
                time.sleep(0.01)
            root.update()
            assert not app._busy, f"GUI worker did not finish in {mode} mode"
            assert report_path.is_file()
            assert app.last_report is not None
            assert app.last_report["overall"] == expected_overall
            history_check = next(
                item for item in app.last_report["checks"] if item["id"] == "local.inspection_history"
            )
            assert history_check["status"] == expected_history
            assert app.check_tree.get_children()
            assert app.notebook.select() == str(app.report_tab)
    finally:
        root.destroy()
