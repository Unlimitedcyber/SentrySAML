from __future__ import annotations

import pytest
from lxml import etree

from samlprobe import core


@pytest.mark.parametrize(
    ("xml", "message"),
    [
        pytest.param(b"<r>" + b"a" * (core.HARD_MAX_INPUT_BYTES + 1) + b"</r>", "byte", id="bytes"),
        pytest.param(b"<r>" + b"<x/>" * (core.MAX_XML_NODES + 1) + b"</r>", "node", id="nodes"),
        pytest.param(b"<r>" + b"<x>" * (core.MAX_XML_DEPTH + 1) + b"</x>" * (core.MAX_XML_DEPTH + 1) + b"</r>", "depth", id="depth"),
        pytest.param(b'<r ' + b" ".join(f'a{i}="v"'.encode() for i in range(core.MAX_XML_ATTRIBUTES_PER_ELEMENT + 1)) + b"/>", "attribute", id="attributes-per-element"),
        pytest.param(b"<r>" + b"a" * (core.MAX_XML_TEXT_CHARACTERS + 1) + b"</r>", "text", id="text"),
        pytest.param(b"<r>" + b"<!--x-->" * (core.MAX_XML_COMMENTS + 1) + b"</r>", "comment", id="comments"),
        pytest.param(b"<r>" + b"<?p x?>" * (core.MAX_XML_PROCESSING_INSTRUCTIONS + 1) + b"</r>", "processing-instruction", id="processing-instructions"),
        pytest.param(b"<r>" + b"<![CDATA[x]]>" * (core.MAX_XML_CDATA_SECTIONS + 1) + b"</r>", "CDATA", id="cdata"),
        pytest.param(b'<r xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">' + b"<saml:Assertion/>" * (core.MAX_XML_ASSERTIONS + 1) + b"</r>", "assertion", id="assertions"),
        pytest.param(b'<r xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' + b"<ds:Signature/>" * (core.MAX_XML_SIGNATURES + 1) + b"</r>", "signature", id="signatures"),
        pytest.param(b'<r xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature>' + b"<ds:Reference/>" * (core.MAX_XML_REFERENCES + 1) + b"</ds:Signature></r>", "reference", id="references"),
    ],
)
def test_excessive_xml_is_rejected_before_lxml_tree_construction(xml, message, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("lxml tree construction started despite pre-tree resource rejection")

    monkeypatch.setattr(etree, "fromstring", forbidden)
    with pytest.raises(ValueError, match=message):
        core._parse_xml(xml)


def test_oversized_source_is_rejected_before_base64_decode(monkeypatch):
    def forbidden_decode(*args, **kwargs):
        pytest.fail("Base64 decoding started despite source byte limit")

    monkeypatch.setattr(core, "decode_payload", forbidden_decode)
    report = core.run_probe(b"A" * 1000, None, encoding="base64", max_bytes=100)
    check = next(item for item in report["checks"] if item["id"] == "input.decode")
    assert check["status"] == "FAIL"
    assert "exceeds the 100-byte" in check["message"]


def test_reference_resource_totals_are_bounded():
    assert core.MAX_XML_REFERENCES < core.MAX_XML_NODES
    assert core.MAX_XML_SIGNATURES < core.MAX_XML_NODES
