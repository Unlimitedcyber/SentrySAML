from __future__ import annotations

import os
import time
from datetime import timezone
from pathlib import Path

import pytest

from samlprobe.core import HARD_MAX_CLOCK_SKEW_SECONDS, HARD_MAX_INPUT_BYTES


@pytest.fixture
def gui_module():
    pytest.importorskip("tkinter", reason="the Linux GUI requires the OS Tkinter package")
    from samlprobe import gui

    return gui


def _form(tmp_path: Path) -> dict[str, object]:
    response = tmp_path / "response.xml"
    certificate = tmp_path / "idp.crt"
    response.write_bytes(b"<response/>")
    certificate.write_text("synthetic test certificate", encoding="utf-8")
    return {
        "response_path": str(response),
        "certificate_path": str(certificate),
        "report_path": str(tmp_path / "report.json"),
        "encoding": "auto",
        "expected_audience": "urn:example:sp",
        "expected_recipient": "https://sp.example.test/acs",
        "expected_issuer": "https://idp.example.test/metadata",
        "expected_request_id": "_lab-request-1",
        "sso_flow": "sp-initiated",
        "clock_skew_seconds": "120",
        "now": "2025-01-01T12:00:00Z",
        "max_bytes": "2000000",
        "inspection_history_mode": "off",
        "history_cache_path": str(tmp_path / "inspection-history.sqlite3"),
        "show_subjects": False,
        "include_signature_material": False,
    }


def test_legacy_gui_class_name_remains_an_alias(gui_module):
    assert gui_module.SAMLProbeGUI is gui_module.SentrySAMLGUI


def test_gui_options_validate_and_redact_by_default(tmp_path, gui_module):
    options = gui_module.validate_options(_form(tmp_path))
    assert options.response_path == tmp_path / "response.xml"
    assert options.expected_request_id == "_lab-request-1"
    assert options.sso_flow == "sp-initiated"
    assert options.evaluation_time is not None
    assert options.evaluation_time.tzinfo == timezone.utc
    assert options.replay_cache_path is None
    assert options.inspection_history_mode == "off"
    assert options.redact_subjects is True


def test_gui_executes_local_inspection_and_saves_private_report(tmp_path, gui_module):
    values = _form(tmp_path)
    values["inspection_history_mode"] = "off"
    values["response_path"] = str(tmp_path / "malformed-response.xml")
    Path(values["response_path"]).write_bytes(b"<not-a-saml-response/>")
    options = gui_module.validate_options(values)
    report = gui_module.execute_inspection(options)
    saved = Path(values["report_path"])
    assert saved.is_file()
    assert report["report_format"] == "samlprobe-report/v6"
    assert report["tool"]["name"] == "SentrySAML"
    assert report["input"]["source"] == str(Path(values["response_path"]))
    if os.name == "posix":
        assert saved.stat().st_mode & 0o777 == 0o600


def test_gui_subject_output_is_explicit_opt_in(tmp_path, gui_module):
    values = _form(tmp_path)
    values["show_subjects"] = True
    assert gui_module.validate_options(values).redact_subjects is False


def test_gui_requires_expected_request_id_for_sp_initiated_flow(tmp_path, gui_module):
    values = _form(tmp_path)
    values["expected_request_id"] = ""
    with pytest.raises(ValueError, match="requires the expected AuthnRequest ID"):
        gui_module.validate_options(values)


def test_gui_rejects_request_id_for_idp_initiated_flow(tmp_path, gui_module):
    values = _form(tmp_path)
    values["sso_flow"] = "idp-initiated"
    with pytest.raises(ValueError, match="cannot include an expected request ID"):
        gui_module.validate_options(values)


def test_gui_enforces_hard_skew_and_input_caps(tmp_path, gui_module):
    values = _form(tmp_path)
    values["clock_skew_seconds"] = str(HARD_MAX_CLOCK_SKEW_SECONDS + 1)
    with pytest.raises(ValueError, match="Clock skew"):
        gui_module.validate_options(values)
    values = _form(tmp_path)
    values["max_bytes"] = str(HARD_MAX_INPUT_BYTES + 1)
    with pytest.raises(ValueError, match="Maximum input size"):
        gui_module.validate_options(values)


def test_gui_report_cannot_overwrite_selected_input_or_cache(tmp_path, gui_module):
    values = _form(tmp_path)
    values["report_path"] = values["response_path"]
    with pytest.raises(ValueError, match="must not overwrite the selected response"):
        gui_module.validate_options(values)
    values = _form(tmp_path)
    values["report_path"] = values["certificate_path"]
    with pytest.raises(ValueError, match="must not overwrite the selected certificate"):
        gui_module.validate_options(values)
    values = _form(tmp_path)
    values["inspection_history_mode"] = "check"
    values["report_path"] = values["history_cache_path"]
    with pytest.raises(ValueError, match="must not overwrite the active local inspection-history database"):
        gui_module.validate_options(values)


def test_gui_disabling_replay_cache_does_not_require_cache_path(tmp_path, gui_module):
    values = _form(tmp_path)
    values["inspection_history_mode"] = "off"
    values["replay_cache_path"] = ""
    assert gui_module.validate_options(values).replay_cache_path is None


def test_gui_timestamp_requires_timezone(gui_module):
    with pytest.raises(ValueError, match="include a timezone"):
        gui_module._parse_timestamp("2025-01-01T12:00:00")
    assert gui_module._parse_timestamp("2025-01-01T12:00:00Z") is not None
    assert gui_module._parse_timestamp("") is None


def test_gui_reports_unavailable_display_cleanly(monkeypatch, capsys, gui_module):
    def no_display():
        raise gui_module.tk.TclError("no test display")

    monkeypatch.setattr(gui_module.tk, "Tk", no_display)
    assert gui_module.main() == 1
    assert "could not open a desktop display" in capsys.readouterr().err


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="requires a desktop or xvfb-run display")
def test_gui_window_renders_scrollable_inspect_page(gui_module):
    root = gui_module.tk.Tk()
    try:
        app = gui_module.SentrySAMLGUI(root)
        root.update_idletasks()
        root.update()
        assert root.winfo_viewable()
        assert app._brand_icon is not None
        assert len(app.notebook.tabs()) == 3
        assert app.inspect_canvas.winfo_ismapped()
        before = app.inspect_canvas.yview()
        assert before[1] < 1.0
        app.inspect_canvas.yview_moveto(1.0)
        root.update_idletasks()
        assert app.inspect_canvas.yview()[0] > before[0]
        for tab in (app.report_tab, app.references_tab):
            app.notebook.select(tab)
            root.update_idletasks()
            assert app.notebook.select() == str(tab)
    finally:
        root.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="requires a desktop or xvfb-run display")
def test_gui_run_button_completes_and_populates_results(tmp_path, gui_module):
    root = gui_module.tk.Tk()
    try:
        app = gui_module.SentrySAMLGUI(root)
        response = tmp_path / "response.xml"
        certificate = tmp_path / "idp.pem"
        report = tmp_path / "report.json"
        response.write_bytes(b"<not-a-saml-response/>")
        certificate.write_text("not a certificate", encoding="utf-8")
        app.response_var.set(str(response))
        app.certificate_var.set(str(certificate))
        app.report_var.set(str(report))
        app.history_mode_var.set("off")
        app._start_probe()
        deadline = time.monotonic() + 5
        while app._busy and time.monotonic() < deadline:
            root.update()
            time.sleep(0.01)
        root.update()
        assert not app._busy
        assert report.is_file()
        assert app.last_report is not None
        assert app.check_tree.get_children()
        assert app.notebook.select() == str(app.report_tab)
        assert app.status_var.get().startswith("Inspection complete")
    finally:
        root.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="requires a desktop or xvfb-run display")
def test_gui_window_fits_available_linux_screen(gui_module):
    root = gui_module.tk.Tk()
    try:
        gui_module.SentrySAMLGUI(root)
        root.update_idletasks()
        assert root.winfo_width() <= root.winfo_screenwidth()
        assert root.winfo_height() <= root.winfo_screenheight()
    finally:
        root.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="requires a desktop or xvfb-run display")
def test_gui_inspection_button_is_visible_and_demo_action_is_removed(gui_module):
    root = gui_module.tk.Tk()
    try:
        app = gui_module.SentrySAMLGUI(root)
        root.update_idletasks()
        root.update()
        assert root.title().startswith("SentrySAML ")
        assert app.run_button.cget("text") == "RUN INSPECTION"
        assert app.run_button.winfo_viewable()
        assert app.run_button.winfo_rooty() + app.run_button.winfo_height() <= (
            root.winfo_rooty() + root.winfo_height()
        )
        assert not hasattr(app, "demo_button")
        assert not hasattr(app, "_run_demo")
    finally:
        root.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="requires a desktop or xvfb-run display")
def test_gui_reference_check_displays_mocked_results(monkeypatch, gui_module):
    root = gui_module.tk.Tk()
    try:
        app = gui_module.SentrySAMLGUI(root)
        fake_results = [
            {
                **source,
                "ok": True,
                "http_status": 200,
                "bytes": 123,
                "sha256": "a" * 64,
                "comparison": "First check; digest baseline recorded",
                "error": None,
                "checked_at": "2026-11-23T12:00:00Z",
            }
            for source in gui_module.REFERENCE_SOURCES
        ]
        monkeypatch.setattr(gui_module, "check_official_references", lambda: fake_results)
        app._start_reference_check()
        deadline = time.monotonic() + 5
        while app._busy and time.monotonic() < deadline:
            root.update()
            time.sleep(0.01)
        root.update()
        assert not app._busy
        assert app.reference_tree.item("owasp-saml", "values")[1] == "HTTP 200"
        assert app.reference_tree.item("owasp-saml", "tags") == ("OK",)
        assert app.open_reference_button.instate(["!disabled"])
        assert app.status_var.get().startswith("Reference check complete")
    finally:
        root.destroy()


@pytest.mark.skipif(not os.environ.get("DISPLAY"), reason="requires a desktop or xvfb-run display")
def test_gui_history_controls_are_initialized_from_the_off_mode(gui_module):
    root = gui_module.tk.Tk()
    try:
        app = gui_module.SentrySAMLGUI(root)
        root.update_idletasks()
        assert app.history_mode_var.get() == "off"
        assert app.replay_entry.instate(["disabled"])
        assert app.replay_browse_button.instate(["disabled"])
        app.history_mode_var.set("check")
        app._toggle_replay()
        assert app.replay_entry.instate(["!disabled"])
        assert app.replay_browse_button.instate(["!disabled"])
    finally:
        root.destroy()
