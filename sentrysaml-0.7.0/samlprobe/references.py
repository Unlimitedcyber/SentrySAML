"""User-initiated, metadata-only checks of pinned official reference URLs.

No SAML response, certificate, local path, or user-entered policy value is sent.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import tempfile
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from .core import VERSION

MAX_REFERENCE_BYTES = 2_000_000
MAX_REFERENCE_CACHE_BYTES = 1_000_000
REFERENCE_TIMEOUT_SECONDS = 10
REFERENCE_TOTAL_TIMEOUT_SECONDS = 30.0


REFERENCE_SOURCES: tuple[dict[str, str], ...] = (
    {
        "id": "owasp-saml",
        "title": "OWASP SAML Security Cheat Sheet",
        "url": "https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html",
    },
    {
        "id": "oasis-protocol-schema",
        "title": "OASIS SAML 2.0 Protocol Schema",
        "url": "https://docs.oasis-open.org/security/saml/v2.0/saml-schema-protocol-2.0.xsd",
    },
    {
        "id": "oasis-assertion-schema",
        "title": "OASIS SAML 2.0 Assertion Schema",
        "url": "https://docs.oasis-open.org/security/saml/v2.0/saml-schema-assertion-2.0.xsd",
    },
    {
        "id": "w3c-xmldsig-schema",
        "title": "W3C XML Signature Schema",
        "url": "https://www.w3.org/TR/2002/REC-xmldsig-core-20020212/xmldsig-core-schema.xsd",
    },
    {
        "id": "w3c-xmlenc-schema",
        "title": "W3C XML Encryption Schema",
        "url": "https://www.w3.org/TR/2002/REC-xmlenc-core-20021210/xenc-schema.xsd",
    },
    {
        "id": "python-xmlsec-releases",
        "title": "python-xmlsec release history",
        "url": "https://github.com/xmlsec/python-xmlsec/releases",
    },
)

_SOURCE_URLS = {source["url"] for source in REFERENCE_SOURCES}
_ALLOWED_HOSTS = {urlsplit(url).hostname for url in _SOURCE_URLS}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class _OfficialRedirectHandler(HTTPRedirectHandler):
    """Permit redirects only to HTTPS pages on the hard-coded official hosts."""

    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        parsed = urlsplit(new_url)
        if parsed.scheme != "https" or parsed.hostname not in _ALLOWED_HOSTS:
            raise URLError("redirect refused: destination is outside the official HTTPS allowlist")
        return super().redirect_request(request, file_pointer, code, message, headers, new_url)


def _fetch_official_url(url: str, *, timeout: float = REFERENCE_TIMEOUT_SECONDS) -> tuple[int, bytes]:
    if url not in _SOURCE_URLS:
        raise ValueError("URL is not in the official reference allowlist")
    if not 0 < timeout <= REFERENCE_TIMEOUT_SECONDS:
        raise ValueError("reference timeout must be positive and no greater than the per-source limit")
    request = Request(
        url,
        headers={
            "Accept": "text/html, application/xml, text/xml, application/xhtml+xml, */*;q=0.1",
            "User-Agent": f"SentrySAML official-reference-check/{VERSION}",
        },
        method="GET",
    )
    opener = build_opener(
        HTTPSHandler(context=ssl.create_default_context()),
        _OfficialRedirectHandler(),
    )
    with opener.open(request, timeout=timeout) as response:
        final_url = urlsplit(response.geturl())
        if final_url.scheme != "https" or final_url.hostname not in _ALLOWED_HOSTS:
            raise URLError("response URL is outside the official HTTPS allowlist")
        content = response.read(MAX_REFERENCE_BYTES + 1)
        if len(content) > MAX_REFERENCE_BYTES:
            raise ValueError(f"official reference exceeded the {MAX_REFERENCE_BYTES}-byte limit")
        return int(response.getcode()), content


def _default_cache_path() -> Path:
    configured = os.environ.get("XDG_CACHE_HOME")
    cache_home = Path(configured).expanduser() if configured else Path.home() / ".cache"
    return cache_home / "samlprobe" / "official-reference-digests.json"


def _load_baseline(path: Path) -> dict[str, str]:
    """Read at most the cache limit plus one byte; never slurp an unbounded file."""
    try:
        with path.open("rb") as stream:
            encoded = stream.read(MAX_REFERENCE_CACHE_BYTES + 1)
    except OSError:
        return {}
    if len(encoded) > MAX_REFERENCE_CACHE_BYTES:
        raise ValueError(f"reference cache exceeds the {MAX_REFERENCE_CACHE_BYTES}-byte safety limit")
    try:
        data = json.loads(encoded.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {}
    if not isinstance(data, dict) or data.get("format") != "samlprobe-reference-cache/v1":
        return {}
    sources = data.get("sources")
    if not isinstance(sources, dict):
        return {}
    return {
        source_id: entry["sha256"]
        for source_id, entry in sources.items()
        if source_id in {source["id"] for source in REFERENCE_SOURCES}
        and isinstance(entry, dict)
        and isinstance(entry.get("sha256"), str)
        and _SHA256_RE.fullmatch(entry["sha256"]) is not None
    }


def _store_baseline(path: Path, values: dict[str, dict[str, str]]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path.parent, 0o700)
    payload = json.dumps(
        {"format": "samlprobe-reference-cache/v1", "sources": values},
        indent=2,
        sort_keys=True,
    ) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(prefix=".samlprobe-reference-", dir=path.parent)
    try:
        if os.name == "posix":
            os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, path)
        if os.name == "posix":
            os.chmod(path, 0o600)
    except OSError:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


def check_official_references(
    *,
    baseline_path: str | Path | None = None,
    fetcher: Callable[[str], tuple[int, bytes]] | None = None,
    total_timeout_seconds: float = REFERENCE_TOTAL_TIMEOUT_SECONDS,
    cancel_check: Callable[[], bool] | None = None,
) -> list[dict[str, object]]:
    """Fetch pinned references within one deadline; never alter bundled rules.

    Normal network calls receive the smaller of their per-source timeout and the
    remaining whole-request budget. ``cancel_check`` is polled between sources
    and after each call. The one-argument ``fetcher`` test hook cannot be
    interrupted mid-call, so embedders needing hard cancellation should use the
    normal bounded fetcher or run this function in their own cancellable worker.
    """
    if not 0 < total_timeout_seconds <= 300:
        raise ValueError("total reference timeout must be positive and no greater than 300 seconds")
    cache_path = Path(baseline_path).expanduser() if baseline_path is not None else _default_cache_path()
    cache_warning: str | None = None
    try:
        previous = _load_baseline(cache_path)
    except ValueError as exc:
        previous = {}
        cache_warning = str(exc)
    current_entries: dict[str, dict[str, str]] = {}
    deadline = time.monotonic() + total_timeout_seconds
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    results: list[dict[str, object]] = []

    for source in REFERENCE_SOURCES:
        item: dict[str, object] = {
            **source,
            "ok": False,
            "http_status": None,
            "bytes": None,
            "sha256": None,
            "comparison": "Not checked",
            "error": None,
            "checked_at": checked_at,
            "cache_warning": cache_warning,
        }
        try:
            if cancel_check is not None and cancel_check():
                raise URLError("official reference check was cancelled")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("total official reference-check deadline was exceeded")
            if fetcher is None:
                status, content = _fetch_official_url(
                    source["url"], timeout=min(REFERENCE_TIMEOUT_SECONDS, remaining)
                )
            else:
                status, content = fetcher(source["url"])
            if cancel_check is not None and cancel_check():
                raise URLError("official reference check was cancelled")
            if time.monotonic() > deadline:
                raise TimeoutError("total official reference-check deadline was exceeded")
            if status < 200 or status >= 300:
                raise URLError(f"official reference returned HTTP {status}")
            if len(content) > MAX_REFERENCE_BYTES:
                raise ValueError(f"official reference exceeded the {MAX_REFERENCE_BYTES}-byte limit")
            digest = hashlib.sha256(content).hexdigest()
            old_digest = previous.get(source["id"])
            if old_digest is None:
                comparison = "First check; digest baseline recorded"
            elif old_digest == digest:
                comparison = "Unchanged since the previous check"
            else:
                comparison = "Changed since the previous check; review only"
            if cache_warning:
                comparison += f"; previous cache was not trusted ({cache_warning})"
            item.update({
                "ok": True,
                "http_status": status,
                "bytes": len(content),
                "sha256": digest,
                "comparison": comparison,
                "error": None,
            })
            current_entries[source["id"]] = {"sha256": digest, "checked_at": checked_at}
        except Exception as exc:  # noqa: BLE001 - a failed source must not stop other reference checks.
            item["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
            item["comparison"] = "Could not check; bundled copies remain unchanged"
        results.append(item)

    merged = {
        source["id"]: {
            "sha256": previous[source["id"]],
            "checked_at": "previous check",
        }
        for source in REFERENCE_SOURCES
        if source["id"] in previous
    }
    merged.update(current_entries)
    if current_entries:
        try:
            _store_baseline(cache_path, merged)
        except OSError as exc:
            for item in results:
                if item["ok"]:
                    item["comparison"] = f"{item['comparison']}; digest history could not be saved ({type(exc).__name__})"
    return results
