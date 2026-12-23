from __future__ import annotations

import json
import os
from urllib.error import URLError
from urllib.parse import urlsplit

import pytest

from samlprobe.references import (
    MAX_REFERENCE_BYTES,
    REFERENCE_SOURCES,
    _fetch_official_url,
    _OfficialRedirectHandler,
    check_official_references,
)


def test_reference_sources_are_fixed_https_official_urls():
    assert len(REFERENCE_SOURCES) == 6
    assert all(urlsplit(source["url"]).scheme == "https" for source in REFERENCE_SOURCES)
    assert all(source["url"].startswith(("https://cheatsheetseries.owasp.org/", "https://docs.oasis-open.org/", "https://www.w3.org/", "https://github.com/xmlsec/")) for source in REFERENCE_SOURCES)
    with pytest.raises(ValueError, match="not in the official reference allowlist"):
        _fetch_official_url("https://example.invalid/response.xml")


def test_reference_redirect_handler_rejects_non_official_destinations():
    handler = _OfficialRedirectHandler()
    with pytest.raises(URLError, match="outside the official HTTPS allowlist"):
        handler.redirect_request(None, None, 302, "Found", {}, "https://example.invalid/redirect")
    with pytest.raises(URLError, match="outside the official HTTPS allowlist"):
        handler.redirect_request(None, None, 302, "Found", {}, "http://www.w3.org/unsafe")


def test_reference_check_records_digest_and_compares_only_to_previous_check(tmp_path):
    cache = tmp_path / "cache" / "reference-digests.json"
    calls: list[str] = []

    def fetcher(url: str) -> tuple[int, bytes]:
        calls.append(url)
        return 200, ("official content for " + url).encode()

    first = check_official_references(baseline_path=cache, fetcher=fetcher)
    assert len(first) == len(REFERENCE_SOURCES)
    assert all(item["ok"] for item in first)
    assert all(item["comparison"].startswith("First check") for item in first)
    assert set(calls) == {source["url"] for source in REFERENCE_SOURCES}
    assert cache.exists()
    cache_text = cache.read_text(encoding="utf-8")
    stored = json.loads(cache_text)
    assert stored["format"] == "samlprobe-reference-cache/v1"
    assert all(source["url"] not in cache_text for source in REFERENCE_SOURCES)
    assert "official content" not in cache_text
    assert all(set(entry) == {"sha256", "checked_at"} for entry in stored["sources"].values())

    second = check_official_references(baseline_path=cache, fetcher=fetcher)
    assert all(item["comparison"] == "Unchanged since the previous check" for item in second)

    def changed_fetcher(url: str) -> tuple[int, bytes]:
        return 200, ("updated official content for " + url).encode()

    changed = check_official_references(baseline_path=cache, fetcher=changed_fetcher)
    assert all(item["comparison"] == "Changed since the previous check; review only" for item in changed)
    assert all(item["ok"] for item in changed)


def test_reference_check_is_bounded_and_one_failure_does_not_stop_others(tmp_path):
    source_urls = [source["url"] for source in REFERENCE_SOURCES]

    def fetcher(url: str) -> tuple[int, bytes]:
        if url == source_urls[0]:
            raise OSError("offline")
        if url == source_urls[1]:
            return 200, b"x" * (MAX_REFERENCE_BYTES + 1)
        return 200, b"small reference"

    results = check_official_references(baseline_path=tmp_path / "cache.json", fetcher=fetcher)
    assert len(results) == len(REFERENCE_SOURCES)
    assert results[0]["ok"] is False
    assert results[1]["ok"] is False
    assert "byte limit" in str(results[1]["error"])
    assert all(item["ok"] for item in results[2:])


def test_reference_cache_is_owner_only_on_posix(tmp_path):
    cache = tmp_path / "cache.json"
    check_official_references(baseline_path=cache, fetcher=lambda _url: (200, b"safe metadata only"))
    if os.name == "posix":
        assert cache.stat().st_mode & 0o777 == 0o600
