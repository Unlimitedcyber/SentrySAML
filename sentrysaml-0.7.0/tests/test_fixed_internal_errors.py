from __future__ import annotations

import json
import queue

import pytest

from samlprobe import cli, core, gui


def test_worker_ipc_resolves_child_opened_paths_in_parent_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    captured = {}

    def fake_worker(command, request, **kwargs):
        captured.update(json.loads(request))
        captured["cwd"] = kwargs["cwd"]
        return 0, b'{"checks": []}', b""

    monkeypatch.setattr(core, "_run_bounded_worker", fake_worker)
    report = core.run_probe_isolated(
        b"<x/>", "relative-idp.crt",
        replay_cache_path="relative-history.sqlite3", source_name="relative-response.xml",
    )
    assert report == {"checks": []}
    assert captured["certificate_path"] == str(tmp_path / "relative-idp.crt")
    assert captured["replay_cache_path"] == str(tmp_path / "relative-history.sqlite3")
    assert captured["source_name"] == "relative-response.xml"
    assert captured["cwd"] != str(tmp_path)


def test_worker_exit_has_structured_category_and_details(monkeypatch):
    monkeypatch.setattr(core, "_run_bounded_worker", lambda *args, **kwargs: (7, b"", b"synthetic crash"))
    with pytest.raises(core.InspectionWorkerError) as caught:
        core.run_probe_isolated(b"<x/>", None)
    error = caught.value
    assert error.category == "worker_exit"
    assert error.details["returncode"] == 7
    assert error.as_dict() == {
        "type": "internal_inspection_error",
        "category": "worker_exit",
        "message": str(error),
        "details": {"returncode": 7},
    }


def test_worker_timeout_and_invalid_report_are_distinct(monkeypatch):
    def timeout(*args, **kwargs):
        raise TimeoutError("synthetic timeout")

    monkeypatch.setattr(core, "_run_bounded_worker", timeout)
    with pytest.raises(core.InspectionWorkerError) as caught:
        core.run_probe_isolated(b"<x/>", None)
    assert caught.value.category == "worker_timeout"

    monkeypatch.setattr(core, "_run_bounded_worker", lambda *args, **kwargs: (0, b"not-json", b""))
    with pytest.raises(core.InspectionWorkerError) as caught:
        core.run_probe_isolated(b"<x/>", None)
    assert caught.value.category == "invalid_worker_report"


def _arguments(tmp_path, *extra):
    return [
        str(tmp_path / "response.xml"), "--certificate", str(tmp_path / "certificate.pem"),
        "--report", str(tmp_path / "report.json"), *extra,
    ]


def test_cli_internal_error_exit_is_not_document_fail_or_warn(tmp_path, monkeypatch, capsys):
    def fail(*args, **kwargs):
        raise core.InspectionWorkerError("worker_timeout", "synthetic timeout", timeout_seconds=60)

    monkeypatch.setattr(cli, "run_probe_isolated", fail)
    assert cli.main(_arguments(tmp_path)) == 3
    captured = capsys.readouterr()
    assert "internal error [worker_timeout]" in captured.err
    line = next(line for line in captured.err.splitlines() if line.startswith("Internal error JSON: "))
    payload = json.loads(line.removeprefix("Internal error JSON: "))
    assert payload["type"] == "internal_inspection_error"
    assert payload["category"] == "worker_timeout"
    assert not (tmp_path / "report.json").exists()


def test_cli_report_io_error_has_its_own_exit(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "run_probe_isolated", lambda *args, **kwargs: {"overall": "PASS", "checks": []})
    def fail_save(*args, **kwargs):
        raise OSError("synthetic read-only destination")

    monkeypatch.setattr(cli, "save_report", fail_save)
    assert cli.main(_arguments(tmp_path)) == 4
    assert "Could not save JSON report" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("overall", "extra", "expected"),
    [("FAIL", (), 1), ("WARN", (), 2), ("WARN", ("--fail-on-warn",), 1), ("PASS", (), 0)],
)
def test_cli_document_result_exit_codes_remain_distinct(tmp_path, monkeypatch, overall, extra, expected):
    monkeypatch.setattr(cli, "run_probe_isolated", lambda *args, **kwargs: {"overall": overall, "checks": []})
    monkeypatch.setattr(cli, "save_report", lambda *args, **kwargs: None)
    assert cli.main(_arguments(tmp_path, *extra)) == expected


def test_gui_probe_worker_preserves_structured_internal_error(monkeypatch, tmp_path):
    events = queue.Queue()
    dummy = type("Dummy", (), {"events": events})()
    options = gui.ProbeOptions(
        response_path=tmp_path / "response.xml", certificate_path=tmp_path / "certificate.pem",
        report_path=tmp_path / "report.json", encoding="auto", expected_audience=None,
        expected_recipient=None, expected_issuer=None, expected_request_id=None,
        sso_flow="unspecified", clock_skew_seconds=120, evaluation_time=None, max_bytes=1000,
        redact_subjects=True, inspection_history_mode="off", replay_cache_path=tmp_path / "history.sqlite3",
        include_signature_material=False,
    )
    def fail(*args, **kwargs):
        raise core.InspectionWorkerError("invalid_worker_report", "bad child JSON")

    monkeypatch.setattr(gui, "execute_inspection", fail)
    gui.SentrySAMLGUI._probe_worker(dummy, options)
    kind, (report, path, error) = events.get_nowait()
    assert kind == "probe" and report is None and path == options.report_path
    assert json.loads(error)["category"] == "invalid_worker_report"
