from __future__ import annotations

import time
from pathlib import Path

import pytest

from samlprobe import local_desktop, references


def _gui_form(tmp_path: Path, mode: str) -> dict[str, object]:
    response = tmp_path / f"response-{mode}.xml"
    certificate = tmp_path / f"idp-{mode}.crt"
    response.write_bytes(b"<not-a-saml-response/>")
    certificate.write_text("synthetic test certificate", encoding="utf-8")
    return {
        "response_path": str(response),
        "certificate_path": str(certificate),
        "report_path": str(tmp_path / f"report-{mode}.json"),
        "encoding": "auto",
        "expected_audience": "urn:example:sp",
        "expected_recipient": "https://sp.example.test/acs",
        "expected_issuer": "https://idp.example.test/metadata",
        "expected_request_id": "_lab-request-1",
        "sso_flow": "sp-initiated",
        "clock_skew_seconds": "120",
        "now": "2025-01-01T12:00:00Z",
        "max_bytes": "2000000",
        "inspection_history_mode": mode,
        "history_cache_path": str(tmp_path / f"history-{mode}.sqlite3"),
        "show_subjects": False,
        "include_signature_material": False,
    }


@pytest.mark.parametrize("mode", ["check", "record-inspected"])
def test_gui_enabled_history_modes_cross_json_worker_boundary(tmp_path, mode):
    pytest.importorskip("tkinter")
    from samlprobe import gui

    values = _gui_form(tmp_path, mode)
    options = gui.validate_options(values)
    assert isinstance(options.replay_cache_path, Path)
    report = gui.execute_inspection(options)
    assert report["overall"] == "FAIL"
    assert Path(values["report_path"]).is_file()
    assert not Path(values["history_cache_path"]).exists()


def test_local_report_opener_ignores_path_and_leading_dash(tmp_path, monkeypatch):
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()
    fake_opener = fake_bin / "xdg-open"
    fake_opener.write_text("#!/bin/sh\ntouch /tmp/should-not-run\n", encoding="utf-8")
    fake_opener.chmod(0o755)
    monkeypatch.setenv("PATH", str(fake_bin))
    report = tmp_path / "--help"
    report.write_text("{}", encoding="utf-8")
    calls = []

    class Process:
        pass

    def fake_popen(command, **kwargs):
        calls.append((command, kwargs))
        return Process()

    monkeypatch.setattr(local_desktop.subprocess, "Popen", fake_popen)
    local_desktop.open_local_file(report)
    assert len(calls) == 1
    command, kwargs = calls[0]
    assert command[0] in local_desktop._XDG_OPEN_CANDIDATES
    assert command[0] != str(fake_opener)
    assert command[1] == str(report.resolve())
    assert command[1].startswith("/")
    assert "shell" not in kwargs


def test_official_reference_opener_ignores_browser_environment_and_enforces_allowlist(monkeypatch):
    calls = []

    class Process:
        pass

    def fake_popen(command, **kwargs):
        calls.append((command, kwargs))
        return Process()

    monkeypatch.setenv("BROWSER", "/tmp/attacker-browser %s")
    monkeypatch.setenv("PATH", "/tmp/attacker-bin")
    monkeypatch.setattr(local_desktop, "trusted_xdg_open", lambda: "/usr/bin/xdg-open")
    monkeypatch.setattr(local_desktop.subprocess, "Popen", fake_popen)
    allowed = frozenset(source["url"] for source in references.REFERENCE_SOURCES)
    url = references.REFERENCE_SOURCES[0]["url"]
    local_desktop.open_official_reference(url, allowed)
    assert calls[0][0] == ["/usr/bin/xdg-open", url]
    assert "shell" not in calls[0][1]
    for rejected in ("file:///etc/passwd", "https://example.invalid/", url + "?added=1"):
        with pytest.raises(ValueError, match="allowlist"):
            local_desktop.open_official_reference(rejected, allowed)
    assert len(calls) == 1


def test_gui_reference_click_cannot_open_a_result_supplied_non_allowlisted_url(monkeypatch):
    pytest.importorskip("tkinter")
    from samlprobe import gui

    calls = []
    errors = []

    class Process:
        pass

    class Tree:
        def selection(self):
            return ("owasp-saml",)

    monkeypatch.setattr(local_desktop, "trusted_xdg_open", lambda: "/usr/bin/xdg-open")
    monkeypatch.setattr(
        local_desktop.subprocess,
        "Popen",
        lambda command, **kwargs: calls.append(command) or Process(),
    )
    monkeypatch.setattr(gui.messagebox, "showerror", lambda *args, **kwargs: errors.append(args))
    app = object.__new__(gui.SentrySAMLGUI)
    app.root = None
    app.reference_tree = Tree()
    app._reference_index = {"owasp-saml": {"url": "https://attacker.invalid/"}}
    app._open_reference()
    assert not calls
    assert len(errors) == 1

    app._reference_index["owasp-saml"]["url"] = references.REFERENCE_SOURCES[0]["url"]
    app._open_reference()
    assert calls == [["/usr/bin/xdg-open", references.REFERENCE_SOURCES[0]["url"]]]


def test_reference_cache_read_is_bounded(tmp_path, monkeypatch):
    cache = tmp_path / "oversized-cache.json"
    with cache.open("wb") as stream:
        stream.truncate(references.MAX_REFERENCE_CACHE_BYTES + 1)
    monkeypatch.setattr(Path, "read_text", lambda *_args, **_kwargs: pytest.fail("unbounded read_text used"))
    with pytest.raises(ValueError, match="cache exceeds"):
        references._load_baseline(cache)


def test_reference_check_has_a_whole_request_deadline(tmp_path):
    calls = []

    def slow_fetcher(url):
        calls.append(url)
        time.sleep(0.01)
        return 200, b"metadata"

    results = references.check_official_references(
        baseline_path=tmp_path / "cache.json",
        fetcher=slow_fetcher,
        total_timeout_seconds=0.001,
    )
    assert len(calls) == 1
    assert len(results) == len(references.REFERENCE_SOURCES)
    assert all(not item["ok"] for item in results)
    assert all("deadline" in str(item["error"]) for item in results)


def test_reference_check_honors_cancellation_between_sources(tmp_path):
    calls = []
    cancelled = False

    def cancel_check():
        return cancelled

    def fetcher(url):
        nonlocal cancelled
        calls.append(url)
        cancelled = True
        return 200, b"metadata"

    results = references.check_official_references(
        baseline_path=tmp_path / "cache.json",
        fetcher=fetcher,
        cancel_check=cancel_check,
    )
    assert len(calls) == 1
    assert all(not item["ok"] for item in results)
    assert all("cancelled" in str(item["error"]) for item in results)


def test_normal_reference_fetch_receives_remaining_timeout(tmp_path, monkeypatch):
    timeouts = []

    def fake_fetch(url, *, timeout):
        timeouts.append(timeout)
        return 200, b"metadata"

    monkeypatch.setattr(references, "_fetch_official_url", fake_fetch)
    results = references.check_official_references(
        baseline_path=tmp_path / "cache.json", total_timeout_seconds=30
    )
    assert all(item["ok"] for item in results)
    assert len(timeouts) == len(references.REFERENCE_SOURCES)
    assert all(0 < timeout <= references.REFERENCE_TIMEOUT_SECONDS for timeout in timeouts)
