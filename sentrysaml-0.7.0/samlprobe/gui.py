"""Tk desktop interface for SentrySAML's local defensive inspection engine."""
from __future__ import annotations

import json
import os
import queue
import sys
import threading
import tkinter as tk
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from tkinter import END, filedialog, messagebox, ttk
from typing import Any

from .core import (
    HARD_MAX_CLOCK_SKEW_SECONDS,
    HARD_MAX_INPUT_BYTES,
    VERSION,
    InspectionWorkerError,
    run_probe_isolated,
    save_report,
)
from .local_desktop import open_local_file, open_official_reference
from .references import REFERENCE_SOURCES, check_official_references

DEFAULT_MAX_BYTES = 2_000_000
DEFAULT_CLOCK_SKEW = 120


def _default_replay_cache() -> Path:
    configured = os.environ.get("XDG_STATE_HOME")
    state_home = Path(configured).expanduser() if configured else Path.home() / ".local" / "state"
    return state_home / "samlprobe" / "replay.sqlite3"


def _same_file_or_path(left: Path, right: Path) -> bool:
    try:
        if left.expanduser().resolve() == right.expanduser().resolve():
            return True
    except OSError:
        pass
    try:
        return left.exists() and right.exists() and os.path.samefile(left, right)
    except OSError:
        return False


def _parse_timestamp(value: str) -> datetime | None:
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        result = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError("Evaluation time must be ISO 8601, for example 2026-11-23T12:00:00Z.") from exc
    if result.tzinfo is None or result.utcoffset() is None:
        raise ValueError("Evaluation time must include a timezone, such as Z or +05:00.")
    return result.astimezone(timezone.utc)


@dataclass(frozen=True)
class ProbeOptions:
    response_path: Path
    certificate_path: Path
    report_path: Path
    encoding: str
    expected_audience: str | None
    expected_recipient: str | None
    expected_issuer: str | None
    expected_request_id: str | None
    sso_flow: str
    clock_skew_seconds: int
    evaluation_time: datetime | None
    max_bytes: int
    replay_cache_path: Path | None
    inspection_history_mode: str
    redact_subjects: bool
    include_signature_material: bool


def validate_options(values: dict[str, Any]) -> ProbeOptions:
    """Validate form values without touching files, useful to UI and tests."""
    response_text = str(values.get("response_path", "")).strip()
    certificate_text = str(values.get("certificate_path", "")).strip()
    report_text = str(values.get("report_path", "")).strip()
    if not response_text:
        raise ValueError("Choose a SAML response file.")
    if not certificate_text:
        raise ValueError("Choose the trusted IdP PEM certificate.")
    if not report_text:
        raise ValueError("Choose a JSON report destination.")

    response_path = Path(response_text).expanduser()
    certificate_path = Path(certificate_text).expanduser()
    report_path = Path(report_text).expanduser()
    if not response_path.is_file():
        raise ValueError("The response path must point to a readable file.")
    if not certificate_path.is_file():
        raise ValueError("The certificate path must point to a readable PEM certificate file.")
    try:
        with response_path.open("rb") as response_file:
            response_file.read(1)
        with certificate_path.open("rb") as certificate_file:
            certificate_file.read(1)
    except OSError as exc:
        raise ValueError(f"Could not read a selected file: {exc}") from exc

    encoding = str(values.get("encoding", "auto"))
    if encoding not in {"auto", "xml", "base64"}:
        raise ValueError("Input encoding must be auto, XML, or Base64.")
    flow = str(values.get("sso_flow", "unspecified"))
    if flow not in {"unspecified", "sp-initiated", "idp-initiated"}:
        raise ValueError("Choose a valid SSO flow policy.")

    request_id = str(values.get("expected_request_id", "")).strip() or None
    if flow == "idp-initiated" and request_id is not None:
        raise ValueError("IdP-initiated flow cannot include an expected request ID.")
    if flow == "sp-initiated" and request_id is None:
        raise ValueError("SP-initiated flow requires the expected AuthnRequest ID.")

    try:
        skew = int(str(values.get("clock_skew_seconds", DEFAULT_CLOCK_SKEW)).strip())
    except ValueError as exc:
        raise ValueError("Clock skew must be a whole number of seconds.") from exc
    if not 0 <= skew <= HARD_MAX_CLOCK_SKEW_SECONDS:
        raise ValueError(f"Clock skew must be between 0 and {HARD_MAX_CLOCK_SKEW_SECONDS} seconds.")

    try:
        max_bytes = int(str(values.get("max_bytes", DEFAULT_MAX_BYTES)).strip())
    except ValueError as exc:
        raise ValueError("Maximum input size must be a whole number of bytes.") from exc
    if not 1 <= max_bytes <= HARD_MAX_INPUT_BYTES:
        raise ValueError(f"Maximum input size must be between 1 and {HARD_MAX_INPUT_BYTES} bytes.")

    evaluation_time = _parse_timestamp(str(values.get("now", "")))
    requested_history_mode = values.get("inspection_history_mode", values.get("history_mode"))
    if requested_history_mode is None:
        # Older integrations used replay_enabled; map it to read-only checking, never auto-writing.
        requested_history_mode = "check" if bool(values.get("replay_enabled", False)) else "off"
    history_mode = str(requested_history_mode)
    if history_mode not in {"off", "check", "record-inspected"}:
        raise ValueError("Local history mode must be off, check, or record-inspected.")
    history_text = str(values.get("history_cache_path", values.get("replay_cache_path", ""))).strip()
    if history_mode != "off" and not history_text:
        raise ValueError("Choose a local history-cache path or turn local history off.")
    replay_path = Path(history_text).expanduser() if history_mode != "off" else None
    include_signature_material = bool(values.get("include_signature_material", False))

    for label, protected in (
        ("response", response_path),
        ("certificate", certificate_path),
    ):
        if _same_file_or_path(report_path, protected):
            raise ValueError(f"The report must not overwrite the selected {label} file.")
    if replay_path is not None and _same_file_or_path(report_path, replay_path):
        raise ValueError("The report must not overwrite the active local inspection-history database.")

    return ProbeOptions(
        response_path=response_path,
        certificate_path=certificate_path,
        report_path=report_path,
        encoding=encoding,
        expected_audience=str(values.get("expected_audience", "")).strip() or None,
        expected_recipient=str(values.get("expected_recipient", "")).strip() or None,
        expected_issuer=str(values.get("expected_issuer", "")).strip() or None,
        expected_request_id=request_id,
        sso_flow=flow,
        clock_skew_seconds=skew,
        evaluation_time=evaluation_time,
        max_bytes=max_bytes,
        replay_cache_path=replay_path,
        inspection_history_mode=history_mode,
        redact_subjects=not bool(values.get("show_subjects", False)),
        include_signature_material=include_signature_material,
    )


def execute_inspection(options: ProbeOptions) -> dict[str, Any]:
    """Run one validated inspection and save its private JSON report locally."""
    input_error: str | None = None
    raw: bytes | None = None
    try:
        with options.response_path.open("rb") as stream:
            raw = stream.read(options.max_bytes + 1)
    except OSError as exc:
        input_error = f"{type(exc).__name__}: {exc}"
    report = run_probe_isolated(
        raw,
        options.certificate_path,
        source_name=str(options.response_path),
        encoding=options.encoding,
        expected_audience=options.expected_audience,
        expected_recipient=options.expected_recipient,
        expected_issuer=options.expected_issuer,
        expected_request_id=options.expected_request_id,
        sso_flow=options.sso_flow,
        clock_skew_seconds=options.clock_skew_seconds,
        now=options.evaluation_time,
        max_bytes=options.max_bytes,
        input_error=input_error,
        replay_cache_path=options.replay_cache_path,
        inspection_history_mode=options.inspection_history_mode,
        redact_subjects=options.redact_subjects,
        include_signature_material=options.include_signature_material,
    )
    save_report(report, options.report_path)
    return report


class SentrySAMLGUI:
    """Desktop window. XML, certificates, and JSON reports stay on the machine."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"SentrySAML {VERSION} — Defensive SAML Inspector")
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        window_width = max(640, min(1180, screen_width - 80))
        window_height = max(480, min(790, screen_height - 100))
        self.root.geometry(f"{window_width}x{window_height}")
        self.root.minsize(min(950, window_width), min(680, window_height))
        self.root.configure(bg="#070a14")
        self._window_icon = None
        self._brand_icon = None
        try:
            self._window_icon = tk.PhotoImage(file=str(Path(__file__).with_name("sentrysaml.png")))
            self._brand_icon = self._window_icon.subsample(6, 6)
            self.root.iconphoto(True, self._window_icon)
        except (OSError, tk.TclError):
            self._window_icon = None
            self._brand_icon = None
        self._set_style()
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self._busy = False
        self.last_report: dict[str, Any] | None = None
        self.last_report_path: Path | None = None
        self.reference_results: list[dict[str, object]] = []
        self._reference_index: dict[str, dict[str, object]] = {}
        self._build_window()
        self.root.after(100, self._drain_events)

    def _set_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        bg = "#070a14"
        panel = "#0c1425"
        panel_high = "#111d32"
        text = "#eaf7ff"
        muted = "#8fa8c4"
        cyan = "#39e7ff"
        magenta = "#ff4fd8"
        green = "#9cff6a"
        border = "#21415f"
        self.colors = {
            "bg": bg,
            "panel": panel,
            "panel_high": panel_high,
            "text": text,
            "muted": muted,
            "cyan": cyan,
            "magenta": magenta,
            "green": green,
            "border": border,
            "amber": "#ffd166",
            "red": "#ff5577",
            "skip": "#9aabc7",
        }
        style.configure(".", font=("TkDefaultFont", 10), foreground=text, background=bg)
        style.configure("TFrame", background=bg)
        style.configure("Card.TFrame", background=panel)
        style.configure("TLabel", background=panel, foreground=text)
        style.configure("Muted.TLabel", background=panel, foreground=muted)
        style.configure("HeaderMeta.TLabel", background=bg, foreground=muted, font=("TkDefaultFont", 9, "bold"))
        style.configure("Footer.TLabel", background=bg, foreground=cyan, font=("TkFixedFont", 9))
        style.configure("Header.TLabel", background=bg, foreground=cyan, font=("TkDefaultFont", 22, "bold"))
        style.configure("Icon.TLabel", background=bg)
        style.configure("Subheader.TLabel", background=bg, foreground=green, font=("TkFixedFont", 9))
        style.configure(
            "TLabelframe",
            background=panel,
            bordercolor=border,
            borderwidth=2,
            lightcolor="#2e607a",
            darkcolor="#030711",
            relief="ridge",
        )
        style.configure("TLabelframe.Label", background=panel, foreground=cyan, font=("TkFixedFont", 9, "bold"))
        style.configure(
            "TEntry",
            fieldbackground="#080f1e",
            foreground=text,
            insertcolor=cyan,
            bordercolor="#2e5274",
            borderwidth=2,
            lightcolor="#41647e",
            darkcolor="#02050c",
            relief="sunken",
        )
        style.map("TEntry", bordercolor=[("focus", cyan)])
        style.configure(
            "TCombobox",
            fieldbackground="#080f1e",
            foreground=text,
            background=panel_high,
            arrowcolor=cyan,
            borderwidth=2,
            lightcolor="#41647e",
            darkcolor="#02050c",
            relief="sunken",
        )
        style.map("TCombobox", fieldbackground=[("readonly", "#080f1e")], foreground=[("readonly", text)])
        style.configure("TCheckbutton", background=panel, foreground=text)
        style.map("TCheckbutton", background=[("active", panel)])
        style.configure(
            "TButton",
            background=panel_high,
            foreground=text,
            padding=(10, 7),
            bordercolor=border,
            borderwidth=2,
            lightcolor="#477b96",
            darkcolor="#030711",
            relief="raised",
        )
        style.map(
            "TButton",
            background=[("active", "#17314b"), ("disabled", "#111827")],
            relief=[("pressed", "sunken"), ("disabled", "flat")],
        )
        style.configure(
            "Accent.TButton",
            background=cyan,
            foreground="#04111c",
            padding=(14, 9),
            font=("TkFixedFont", 10, "bold"),
            bordercolor=cyan,
            borderwidth=3,
            lightcolor="#d5ffff",
            darkcolor="#08778f",
            relief="raised",
        )
        style.map(
            "Accent.TButton",
            background=[("active", "#7cf2ff"), ("disabled", "#26384b")],
            relief=[("pressed", "sunken"), ("disabled", "flat")],
        )
        style.configure("TNotebook", background=bg, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background="#111a2b",
            foreground=muted,
            padding=(14, 9),
            font=("TkFixedFont", 9, "bold"),
            borderwidth=2,
            lightcolor="#31506e",
            darkcolor="#030711",
            relief="raised",
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", panel_high), ("active", "#182943")],
            foreground=[("selected", cyan)],
            relief=[("selected", "ridge"), ("active", "raised")],
        )
        style.configure(
            "Treeview",
            background="#080f1e",
            fieldbackground="#080f1e",
            foreground=text,
            rowheight=28,
            bordercolor=border,
            borderwidth=2,
            relief="sunken",
            font=("TkFixedFont", 9),
        )
        style.configure("Treeview.Heading", background="#14243a", foreground=cyan, font=("TkFixedFont", 9, "bold"), relief="raised")
        style.map("Treeview", background=[("selected", "#174c68")], foreground=[("selected", "#ffffff")])
        style.configure("TScrollbar", background="#12344b", troughcolor="#050b16", arrowcolor=cyan,
                       bordercolor=border, borderwidth=1, lightcolor="#39e7ff", darkcolor="#030711",
                       relief="raised", arrowsize=12)
        style.map("TScrollbar", background=[("active", "#1e7893"), ("pressed", "#0a4e66")],
                  relief=[("pressed", "sunken")])
        style.configure("Horizontal.TProgressbar", troughcolor="#142238", background=magenta, bordercolor=border, borderwidth=1, relief="sunken")
        style.configure("TSeparator", background=border)

    def _build_window(self) -> None:
        outer = ttk.Frame(self.root, padding=(22, 15, 22, 12))
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(2, weight=1)

        header = ttk.Frame(outer)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        title_column = ttk.Frame(header)
        title_column.pack(side="left", fill="x", expand=True)
        brand_line = ttk.Frame(title_column)
        brand_line.pack(anchor="w")
        if self._brand_icon is not None:
            ttk.Label(brand_line, image=self._brand_icon, style="Icon.TLabel").pack(
                side="left", padx=(0, 10)
            )
        ttk.Label(brand_line, text="SentrySAML", style="Header.TLabel").pack(
            side="left", anchor="center"
        )
        ttk.Label(
            title_column,
            text="DEFENSIVE SAML TELEMETRY  //  LOCAL ONLY  //  NO LIVE TARGETS",
            style="Subheader.TLabel",
            wraplength=max(260, min(650, self.root.winfo_screenwidth() - 380)),
            justify="left",
        ).pack(anchor="w", pady=(2, 0))
        actions = ttk.Frame(header)
        actions.pack(side="right", anchor="ne", padx=(12, 0))
        ttk.Label(actions, text=f"BUILD {VERSION}", style="HeaderMeta.TLabel").pack(
            anchor="e", pady=(0, 4)
        )
        self.run_button_glow = tk.Frame(
            actions,
            background="#06121f",
            highlightthickness=2,
            highlightbackground="#39e7ff",
            highlightcolor="#c9fcff",
        )
        self.run_button = tk.Button(
            self.run_button_glow,
            text="RUN INSPECTION",
            command=self._start_probe,
            font=("TkFixedFont", 10, "bold"),
            bg="#39e7ff",
            fg="#04111c",
            activebackground="#c5fbff",
            activeforeground="#04111c",
            relief="raised",
            bd=4,
            highlightthickness=1,
            highlightbackground="#08778f",
            highlightcolor="#ecffff",
            padx=15,
            pady=7,
            cursor="hand2",
        )
        self.run_button.pack(padx=3, pady=3)
        self.run_button_glow.pack(anchor="e")
        tk.Frame(outer, height=2, background="#39e7ff", highlightthickness=0).grid(
            row=1, column=0, sticky="ew", pady=(0, 9)
        )

        self.notebook = ttk.Notebook(outer)
        self.notebook.grid(row=2, column=0, sticky="nsew")
        self.inspect_tab = ttk.Frame(self.notebook, padding=16)
        self.report_tab = ttk.Frame(self.notebook, padding=16)
        self.references_tab = ttk.Frame(self.notebook, padding=16)
        self.notebook.add(self.inspect_tab, text="  Inspect  ")
        self.notebook.add(self.report_tab, text="  Results  ")
        self.notebook.add(self.references_tab, text="  Official references  ")
        self._build_inspect_tab()
        self._build_report_tab()
        self._build_references_tab()

        footer = ttk.Frame(outer)
        footer.grid(row=3, column=0, sticky="ew", pady=(10, 0))
        self.status_var = tk.StringVar(value="SYSTEM READY  ·  RESPONSE DATA STAYS LOCAL")
        ttk.Label(footer, textvariable=self.status_var, style="Footer.TLabel").pack(
            side="left", fill="x", expand=True
        )
        self.progress = ttk.Progressbar(footer, mode="indeterminate", length=135)
        self.progress.pack(side="right", padx=(12, 0))
        self.progress.pack_forget()

    def _file_row(
        self,
        parent: ttk.LabelFrame,
        row: int,
        label: str,
        variable: tk.StringVar,
        browse_command,
        *,
        hint: str | None = None,
    ) -> None:
        ttk.Label(parent, text=label).grid(row=row * 2, column=0, sticky="w", padx=12, pady=(10, 3))
        line = ttk.Frame(parent)
        line.grid(row=row * 2 + 1, column=0, sticky="ew", padx=12, pady=(0, 2))
        entry = ttk.Entry(line, textvariable=variable)
        entry.pack(side="left", fill="x", expand=True)
        ttk.Button(line, text="Browse…", command=browse_command).pack(side="left", padx=(7, 0))
        if hint:
            ttk.Label(parent, text=hint, style="Muted.TLabel", wraplength=480, justify="left").grid(
                row=row * 2 + 2, column=0, sticky="w", padx=12, pady=(2, 7)
            )
        parent.columnconfigure(0, weight=1)

    def _build_inspect_tab(self) -> None:
        self.inspect_tab.columnconfigure(0, weight=1)
        self.inspect_tab.rowconfigure(0, weight=1)
        canvas = tk.Canvas(self.inspect_tab, background=self.colors["bg"], highlightthickness=0, yscrollincrement=24)
        self.inspect_canvas = canvas
        scrollbar = ttk.Scrollbar(self.inspect_tab, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        content = ttk.Frame(canvas)
        content_id = canvas.create_window((0, 0), window=content, anchor="nw")
        content.bind("<Configure>", lambda _event: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda event: canvas.itemconfigure(content_id, width=event.width))

        def scroll_wheel(event):
            if getattr(event, "num", None) == 4:
                canvas.yview_scroll(-1, "units")
            elif getattr(event, "num", None) == 5:
                canvas.yview_scroll(1, "units")
            elif getattr(event, "delta", 0):
                canvas.yview_scroll(int(-event.delta / 120), "units")

        def bind_scroll(_event):
            self.root.bind_all("<MouseWheel>", scroll_wheel)
            self.root.bind_all("<Button-4>", scroll_wheel)
            self.root.bind_all("<Button-5>", scroll_wheel)

        def unbind_scroll(_event):
            self.root.unbind_all("<MouseWheel>")
            self.root.unbind_all("<Button-4>")
            self.root.unbind_all("<Button-5>")

        canvas.bind("<Enter>", bind_scroll)
        canvas.bind("<Leave>", unbind_scroll)

        content.columnconfigure(0, weight=1, uniform="column")
        content.columnconfigure(1, weight=1, uniform="column")
        content.rowconfigure(0, weight=1)
        content.rowconfigure(1, weight=1)

        def raised_card(title: str, row: int, column: int, padding: tuple[int, ...], padx, pady):
            shadow = tk.Frame(content, background="#02050c", highlightthickness=1, highlightbackground="#24435c")
            shadow.grid(row=row, column=column, sticky="nsew", padx=padx, pady=pady)
            bevel = tk.Frame(shadow, background="#39e7ff")
            bevel.pack(fill="both", expand=True, padx=(0, 7), pady=(0, 7))
            card = ttk.LabelFrame(bevel, text=title, padding=padding)
            card.pack(fill="both", expand=True, padx=(2, 0), pady=(2, 0))
            return card

        self.response_var = tk.StringVar()
        self.certificate_var = tk.StringVar()
        self.report_var = tk.StringVar(value=str(Path.home() / "sentrysaml-report.json"))
        self.audience_var = tk.StringVar()
        self.recipient_var = tk.StringVar()
        self.issuer_var = tk.StringVar()
        self.flow_var = tk.StringVar(value="unspecified")
        self.request_id_var = tk.StringVar()
        self.skew_var = tk.StringVar(value=str(DEFAULT_CLOCK_SKEW))
        self.now_var = tk.StringVar()
        self.max_bytes_var = tk.StringVar(value=str(DEFAULT_MAX_BYTES))
        self.history_mode_var = tk.StringVar(value="off")
        self.replay_cache_var = tk.StringVar(value=str(_default_replay_cache()))
        self.show_subjects_var = tk.BooleanVar(value=False)
        self.include_signature_material_var = tk.BooleanVar(value=False)
        self.encoding_var = tk.StringVar(value="auto")

        input_box = raised_card(
            "01 // LOCAL RESPONSE + TRUSTED KEY",
            0,
            0,
            padding=(0, 4, 0, 8),
            padx=(0, 9),
            pady=(0, 9),
        )
        self._file_row(
            input_box, 0, "SAML response XML or standard Base64 file", self.response_var,
            self._browse_response,
            hint="The selected file is read locally; it is never sent to the internet.",
        )
        ttk.Label(input_box, text="Input format").grid(row=3, column=0, sticky="w", padx=12, pady=(8, 3))
        ttk.Combobox(
            input_box, textvariable=self.encoding_var, values=("auto", "xml", "base64"), state="readonly", width=14
        ).grid(row=4, column=0, sticky="w", padx=12, pady=(0, 9))
        self._file_row(
            input_box, 3, "Trusted IdP certificate (PEM)", self.certificate_var,
            self._browse_certificate,
            hint="Use a certificate obtained from trusted lab configuration, not from the response.",
        )

        trust_box = raised_card(
            "02 // TRUST ANCHORS",
            0,
            1,
            padding=(12, 10),
            padx=(9, 0),
            pady=(0, 9),
        )
        self._entry_field(trust_box, 0, "Expected SP audience (entity ID)", self.audience_var)
        self._entry_field(trust_box, 1, "Expected ACS recipient URL", self.recipient_var)
        self._entry_field(trust_box, 2, "Expected trusted IdP issuer", self.issuer_var)
        ttk.Label(
            trust_box,
            text="Enter these values from trusted configuration. Leaving them blank makes related checks incomplete.",
            style="Muted.TLabel",
            wraplength=480,
        ).grid(row=6, column=0, sticky="w", pady=(4, 2))
        trust_box.columnconfigure(0, weight=1)

        policy_box = raised_card(
            "03 // FLOW + CLOCK POLICY",
            1,
            0,
            padding=(12, 10),
            padx=(0, 9),
            pady=(9, 0),
        )
        ttk.Label(policy_box, text="SSO flow").grid(row=0, column=0, sticky="w", pady=(0, 4))
        self.flow_combo = ttk.Combobox(
            policy_box,
            textvariable=self.flow_var,
            values=("unspecified", "sp-initiated", "idp-initiated"),
            state="readonly",
            width=22,
        )
        self.flow_combo.grid(row=1, column=0, sticky="w")
        self.flow_combo.bind("<<ComboboxSelected>>", self._flow_changed)
        ttk.Label(policy_box, text="Expected AuthnRequest ID (SP-initiated)").grid(
            row=2, column=0, sticky="w", pady=(12, 4)
        )
        self.request_id_entry = ttk.Entry(policy_box, textvariable=self.request_id_var)
        self.request_id_entry.grid(row=3, column=0, sticky="ew")
        self._entry_field(policy_box, 4, "Allowed clock skew in seconds (0–900)", self.skew_var)
        self._entry_field(policy_box, 6, "Fixed evaluation time (optional, ISO 8601 with timezone)", self.now_var)
        self._entry_field(policy_box, 8, "Maximum input bytes (1–16,000,000)", self.max_bytes_var)
        policy_box.columnconfigure(0, weight=1)

        output_box = raised_card(
            "04 // OUTPUT + PRIVACY",
            1,
            1,
            padding=(0, 4, 0, 8),
            padx=(9, 0),
            pady=(9, 0),
        )
        self._file_row(
            output_box, 0, "JSON report destination", self.report_var,
            self._browse_report,
            hint="The report is private on POSIX systems. Existing files require confirmation before replacement.",
        )
        ttk.Label(output_box, text="Local inspection history").grid(
            row=3, column=0, sticky="w", padx=12, pady=(7, 4)
        )
        self.history_combo = ttk.Combobox(
            output_box,
            textvariable=self.history_mode_var,
            values=("off", "check", "record-inspected"),
            state="readonly",
            width=28,
        )
        self.history_combo.grid(row=4, column=0, sticky="w", padx=12, pady=(0, 6))
        self.history_combo.bind("<<ComboboxSelected>>", self._toggle_replay)
        history_line = ttk.Frame(output_box)
        history_line.grid(row=5, column=0, sticky="ew", padx=12, pady=(0, 4))
        self.replay_entry = ttk.Entry(history_line, textvariable=self.replay_cache_var)
        self.replay_entry.pack(side="left", fill="x", expand=True)
        self.replay_browse_button = ttk.Button(history_line, text="Browse…", command=self._browse_replay_cache)
        self.replay_browse_button.pack(side="left", padx=(7, 0))
        ttk.Label(
            output_box,
            text="off does not access history. check reads prior local observations; record-inspected explicitly writes one after all required checks pass. This is not ACS replay prevention.",
            style="Muted.TLabel",
            wraplength=480,
        ).grid(row=6, column=0, sticky="w", padx=12, pady=(2, 5))
        ttk.Checkbutton(
            output_box,
            text="Show plaintext subject identifiers (privacy-sensitive opt-in)",
            variable=self.show_subjects_var,
        ).grid(row=7, column=0, sticky="w", padx=12, pady=(4, 4))
        ttk.Checkbutton(
            output_box,
            text="Include full XML signature material in report (sensitive opt-in)",
            variable=self.include_signature_material_var,
        ).grid(row=8, column=0, sticky="w", padx=12, pady=(2, 4))
        ttk.Label(
            output_box,
            text="Subject values are redacted and signature XML is omitted by default. Other report evidence may still be sensitive.",
            style="Muted.TLabel",
            wraplength=480,
        ).grid(row=9, column=0, sticky="w", padx=12, pady=(2, 10))
        output_box.columnconfigure(0, weight=1)
        self._flow_changed()
        self._toggle_replay()

    def _entry_field(self, parent: ttk.LabelFrame, row: int, label: str, variable: tk.StringVar) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=(7 if row else 0, 4))
        ttk.Entry(parent, textvariable=variable).grid(row=row + 1, column=0, sticky="ew")

    def _build_report_tab(self) -> None:
        self.report_tab.columnconfigure(0, weight=1)
        self.report_tab.rowconfigure(1, weight=1)
        summary = ttk.Frame(self.report_tab)
        summary.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        self.overall_var = tk.StringVar(value="No report yet")
        self.report_location_var = tk.StringVar(value="Run an inspection to see results here.")
        self.overall_label = ttk.Label(summary, textvariable=self.overall_var, font=("TkDefaultFont", 15, "bold"))
        self.overall_label.pack(side="left", anchor="w")
        ttk.Label(summary, textvariable=self.report_location_var, style="Muted.TLabel").pack(side="left", padx=(16, 0))
        self.open_report_button = ttk.Button(summary, text="Open JSON report", command=self._open_report, state="disabled")
        self.open_report_button.pack(side="right")

        split = ttk.Panedwindow(self.report_tab, orient="vertical")
        split.grid(row=1, column=0, sticky="nsew")
        table_box = ttk.Frame(split)
        details_box = ttk.Frame(split)
        split.add(table_box, weight=3)
        split.add(details_box, weight=2)
        table_box.rowconfigure(0, weight=1)
        table_box.columnconfigure(0, weight=1)
        self.check_tree = ttk.Treeview(
            table_box,
            columns=("status", "check", "summary"),
            show="headings",
            selectmode="browse",
        )
        self.check_tree.heading("status", text="STATUS")
        self.check_tree.heading("check", text="CHECK")
        self.check_tree.heading("summary", text="RESULT")
        self.check_tree.column("status", width=90, minwidth=78, stretch=False, anchor="center")
        self.check_tree.column("check", width=220, minwidth=160, stretch=False)
        self.check_tree.column("summary", width=700, minwidth=280, stretch=True)
        self.check_tree.tag_configure("PASS", foreground=self.colors["green"])
        self.check_tree.tag_configure("WARN", foreground=self.colors["amber"])
        self.check_tree.tag_configure("FAIL", foreground=self.colors["red"])
        self.check_tree.tag_configure("SKIP", foreground=self.colors["skip"])
        self.check_tree.grid(row=0, column=0, sticky="nsew")
        yscroll = ttk.Scrollbar(table_box, orient="vertical", command=self.check_tree.yview)
        yscroll.grid(row=0, column=1, sticky="ns")
        self.check_tree.configure(yscrollcommand=yscroll.set)
        self.check_tree.bind("<<TreeviewSelect>>", self._show_selected_check)
        ttk.Label(details_box, text="Selected check details", style="Muted.TLabel").pack(anchor="w", pady=(8, 4))
        self.check_detail = tk.Text(
            details_box,
            height=8,
            wrap="word",
            background="#080f1e",
            foreground="#d9f7ff",
            insertbackground=self.colors["cyan"],
            relief="flat",
            padx=10,
            pady=8,
            font=("TkFixedFont", 9),
        )
        self.check_detail.pack(fill="both", expand=True)
        self.check_detail.configure(state="disabled")

    def _build_references_tab(self) -> None:
        self.references_tab.columnconfigure(0, weight=1)
        self.references_tab.rowconfigure(2, weight=1)
        ttk.Label(
            self.references_tab,
            text="Check trusted guidance and schema sources",
            font=("TkDefaultFont", 16, "bold"),
        ).grid(row=0, column=0, sticky="w")
        ttk.Label(
            self.references_tab,
            text=(
                "Online checks happen only when you click the button. They send plain HTTPS requests to the official URLs below; "
                "SAML XML, certificates, local paths, replay IDs, and policy values are never sent. "
                "Downloaded pages are hashed for change detection, not installed or used to change inspection results."
            ),
            style="Muted.TLabel",
            wraplength=990,
            justify="left",
        ).grid(row=1, column=0, sticky="w", pady=(6, 14))
        controls = ttk.Frame(self.references_tab)
        controls.grid(row=2, column=0, sticky="nsew")
        controls.columnconfigure(0, weight=1)
        controls.rowconfigure(0, weight=1)
        self.reference_tree = ttk.Treeview(
            controls,
            columns=("name", "status", "digest", "comparison"),
            show="headings",
            selectmode="browse",
        )
        for column, title in (
            ("name", "OFFICIAL SOURCE"),
            ("status", "CHECK"),
            ("digest", "SHA-256 (prefix)"),
            ("comparison", "CHANGE SIGNAL"),
        ):
            self.reference_tree.heading(column, text=title)
        self.reference_tree.column("name", width=300, minwidth=200)
        self.reference_tree.column("status", width=120, minwidth=100, stretch=False)
        self.reference_tree.column("digest", width=170, minwidth=150, stretch=False)
        self.reference_tree.column("comparison", width=440, minwidth=240)
        self.reference_tree.grid(row=0, column=0, columnspan=3, sticky="nsew")
        ref_scroll = ttk.Scrollbar(controls, orient="vertical", command=self.reference_tree.yview)
        ref_scroll.grid(row=0, column=3, sticky="ns")
        self.reference_tree.configure(yscrollcommand=ref_scroll.set)
        self.reference_tree.bind("<<TreeviewSelect>>", self._show_reference_details)
        self.reference_tree.tag_configure("OK", foreground=self.colors["green"])
        self.reference_tree.tag_configure("ERROR", foreground=self.colors["red"])
        self.reference_tree.tag_configure("NOTCHECKED", foreground=self.colors["skip"])

        self.reference_detail_var = tk.StringVar(value="Choose a source row to view its official URL and full digest.")
        ttk.Label(
            controls,
            textvariable=self.reference_detail_var,
            style="Muted.TLabel",
            wraplength=990,
            justify="left",
        ).grid(row=1, column=0, columnspan=4, sticky="ew", pady=(12, 8))
        self.reference_button = ttk.Button(
            controls,
            text="Check official sources now",
            style="Accent.TButton",
            command=self._start_reference_check,
        )
        self.reference_button.grid(row=2, column=0, sticky="w", pady=(5, 0))
        self.open_reference_button = ttk.Button(
            controls,
            text="Open selected source in browser",
            command=self._open_reference,
            state="disabled",
        )
        self.open_reference_button.grid(row=2, column=1, sticky="w", padx=(8, 0), pady=(5, 0))
        ttk.Label(
            controls,
            text="A changed digest is a review signal only. The bundled, checksum-listed local schemas remain active.",
            style="Muted.TLabel",
            wraplength=400,
        ).grid(row=2, column=2, columnspan=2, sticky="e", padx=(16, 0), pady=(5, 0))
        for source in REFERENCE_SOURCES:
            self.reference_tree.insert(
                "",
                END,
                iid=source["id"],
                values=(source["title"], "Not checked", "—", "—"),
                tags=("NOTCHECKED",),
            )
            self._reference_index[source["id"]] = {**source}

    def _browse_response(self) -> None:
        path = filedialog.askopenfilename(
            title="Select a SAML Response file",
            filetypes=(("SAML/XML or Base64 files", "*.xml *.saml *.txt *.b64"), ("All files", "*")),
        )
        if path:
            self.response_var.set(path)

    def _browse_certificate(self) -> None:
        path = filedialog.askopenfilename(
            title="Select the trusted IdP PEM certificate",
            filetypes=(("PEM/X.509 certificates", "*.pem *.crt *.cer"), ("All files", "*")),
        )
        if path:
            self.certificate_var.set(path)

    def _browse_report(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Save private JSON report",
            defaultextension=".json",
            initialfile=Path(self.report_var.get() or "sentrysaml-report.json").name,
            filetypes=(("JSON report", "*.json"), ("All files", "*")),
        )
        if path:
            self.report_var.set(path)

    def _browse_replay_cache(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Select local inspection-history database",
            defaultextension=".sqlite3",
            initialfile=Path(self.replay_cache_var.get() or "inspection-history.sqlite3").name,
            filetypes=(("SQLite database", "*.sqlite3 *.db"), ("All files", "*")),
        )
        if path:
            self.replay_cache_var.set(path)

    def _toggle_replay(self, _event=None) -> None:
        state = "normal" if self.history_mode_var.get() != "off" else "disabled"
        self.replay_entry.configure(state=state)
        self.replay_browse_button.configure(state=state)

    def _flow_changed(self, _event=None) -> None:
        if self.flow_var.get() == "idp-initiated":
            self.request_id_var.set("")
            self.request_id_entry.configure(state="disabled")
        else:
            self.request_id_entry.configure(state="normal")

    def _form_values(self) -> dict[str, Any]:
        return {
            "response_path": self.response_var.get(),
            "certificate_path": self.certificate_var.get(),
            "report_path": self.report_var.get(),
            "encoding": self.encoding_var.get(),
            "expected_audience": self.audience_var.get(),
            "expected_recipient": self.recipient_var.get(),
            "expected_issuer": self.issuer_var.get(),
            "expected_request_id": self.request_id_var.get(),
            "sso_flow": self.flow_var.get(),
            "clock_skew_seconds": self.skew_var.get(),
            "now": self.now_var.get(),
            "max_bytes": self.max_bytes_var.get(),
            "inspection_history_mode": self.history_mode_var.get(),
            "history_cache_path": self.replay_cache_var.get(),
            "show_subjects": self.show_subjects_var.get(),
            "include_signature_material": self.include_signature_material_var.get(),
        }

    def _set_busy(self, busy: bool, status: str | None = None) -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self.run_button.configure(state=state)
        self.reference_button.configure(state=state)
        if busy:
            self.progress.pack(side="right", padx=(12, 0))
            self.progress.start(12)
        else:
            self.progress.stop()
            self.progress.pack_forget()
        if status is not None:
            self.status_var.set(status)

    def _start_probe(self) -> None:
        if self._busy:
            return
        try:
            options = validate_options(self._form_values())
        except (OSError, ValueError) as exc:
            messagebox.showerror("Cannot start inspection", str(exc), parent=self.root)
            return
        if options.report_path.exists() and not messagebox.askyesno(
            "Replace report?",
            f"The report file already exists:\n{options.report_path}\n\nReplace it with the new private report?",
            parent=self.root,
        ):
            return
        self._set_busy(True, "Inspecting locally · no network requests are made for SAML analysis")
        self.notebook.select(self.report_tab)
        worker = threading.Thread(target=self._probe_worker, args=(options,), daemon=True)
        worker.start()

    def _probe_worker(self, options: ProbeOptions) -> None:
        try:
            report = execute_inspection(options)
            self.events.put(("probe", (report, options.report_path, None)))
        except InspectionWorkerError as exc:
            self.events.put(("probe", (None, options.report_path, json.dumps(exc.as_dict(), ensure_ascii=False))))
        except Exception as exc:  # noqa: BLE001 - surface worker failures in the GUI instead of losing them.
            self.events.put(("probe", (None, options.report_path, f"{type(exc).__name__}: {exc}")))

    def _start_reference_check(self) -> None:
        if self._busy:
            return
        self._set_busy(True, "Checking official reference URLs · no local SAML data is sent")
        worker = threading.Thread(target=self._reference_worker, daemon=True)
        worker.start()

    def _reference_worker(self) -> None:
        try:
            results = check_official_references()
            self.events.put(("references", results))
        except Exception as exc:  # noqa: BLE001 - convert network/runtime failures into a safe UI message.
            self.events.put(("references_error", f"{type(exc).__name__}: {exc}"))

    def _drain_events(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "probe":
                    self._finish_probe(payload)
                elif kind == "references":
                    self._finish_references(payload)
                elif kind == "references_error":
                    self._set_busy(False, "Official reference check did not complete")
                    messagebox.showerror("Reference check failed", str(payload), parent=self.root)
        except queue.Empty:
            pass
        self.root.after(100, self._drain_events)

    def _finish_probe(self, payload: tuple[dict[str, Any] | None, Path, str | None]) -> None:
        report, report_path, error = payload
        self._set_busy(False)
        if error is not None or report is None:
            self.status_var.set("Inspection failed before a report could be saved")
            messagebox.showerror("Inspection failed", error or "Unknown inspection error.", parent=self.root)
            return
        self.last_report = report
        self.last_report_path = report_path
        raw_overall = str(report.get("overall", "WARN")).upper()
        overall = str(report.get("overall_label", "INCONCLUSIVE" if raw_overall == "WARN" else raw_overall)).upper()
        self.overall_var.set(f"Overall: {overall}")
        self.overall_label.configure(foreground=self._status_color(raw_overall))
        self.report_location_var.set(f"Saved private report: {report_path}")
        self.open_report_button.configure(state="normal")
        for item in self.check_tree.get_children():
            self.check_tree.delete(item)
        checks = report.get("checks", [])
        for index, check in enumerate(checks):
            status = str(check.get("status", "WARN")).upper()
            self.check_tree.insert(
                "",
                END,
                iid=str(index),
                values=(status, check.get("id", "unknown"), check.get("message", "")),
                tags=(status,),
            )
        if self.check_tree.get_children():
            self.check_tree.selection_set(self.check_tree.get_children()[0])
            self._show_selected_check()
        self.status_var.set(f"Inspection complete · {overall} · report saved locally")

    def _status_color(self, status: str) -> str:
        return {
            "PASS": self.colors["green"],
            "WARN": self.colors["amber"],
            "FAIL": self.colors["red"],
        }.get(status, self.colors["text"])

    def _show_selected_check(self, _event=None) -> None:
        selection = self.check_tree.selection()
        if not selection or self.last_report is None:
            return
        try:
            check = self.last_report["checks"][int(selection[0])]
        except (IndexError, KeyError, ValueError):
            return
        lines = [f"{check.get('status', 'WARN')} · {check.get('id', 'unknown')}", "", str(check.get("message", "")), ""]
        evidence = check.get("evidence", [])
        if evidence:
            lines.append("Evidence:")
            lines.extend(f"• {entry}" for entry in evidence)
        self.check_detail.configure(state="normal")
        self.check_detail.delete("1.0", END)
        self.check_detail.insert("1.0", "\n".join(lines))
        self.check_detail.configure(state="disabled")

    def _open_report(self) -> None:
        if self.last_report_path is None or not self.last_report_path.exists():
            messagebox.showinfo("Report", "No saved report is available.", parent=self.root)
            return
        try:
            open_local_file(self.last_report_path)
        except (OSError, RuntimeError, ValueError) as exc:
            messagebox.showerror("Could not open report", str(exc), parent=self.root)

    def _finish_references(self, results: list[dict[str, object]]) -> None:
        self._set_busy(False)
        self.reference_results = results
        for result in results:
            source_id = str(result["id"])
            self._reference_index[source_id] = result
            ok = bool(result.get("ok"))
            digest = str(result.get("sha256") or "")
            self.reference_tree.item(
                source_id,
                values=(
                    result.get("title", source_id),
                    f"HTTP {result.get('http_status')}" if ok else "Unavailable",
                    digest[:16] + "…" if digest else "—",
                    result.get("comparison", ""),
                ),
                tags=("OK" if ok else "ERROR",),
            )
        self.status_var.set("Reference check complete · bundled schemas were not changed")
        selected = next((result for result in results if result.get("ok")), results[0] if results else None)
        if selected is not None:
            source_id = str(selected["id"])
            self.reference_tree.selection_set(source_id)
            self.reference_tree.focus(source_id)
            self._show_reference_details()

    def _show_reference_details(self, _event=None) -> None:
        selection = self.reference_tree.selection()
        if not selection:
            return
        result = self._reference_index.get(selection[0])
        if result is None:
            return
        detail = [
            str(result.get("title", "Official reference")),
            str(result.get("url", "")),
            f"Comparison: {result.get('comparison', 'Not checked')}",
        ]
        if result.get("sha256"):
            detail.append(f"SHA-256: {result['sha256']}")
        if result.get("checked_at"):
            detail.append(f"Checked: {result['checked_at']}")
        if result.get("error"):
            detail.append(f"Error: {result['error']}")
        self.reference_detail_var.set("  ·  ".join(detail))
        self.open_reference_button.configure(state="normal")

    def _open_reference(self) -> None:
        selection = self.reference_tree.selection()
        if not selection:
            return
        result = self._reference_index.get(selection[0])
        url = str(result.get("url", "")) if result else ""
        if url:
            allowed_urls = frozenset(source["url"] for source in REFERENCE_SOURCES)
            try:
                open_official_reference(url, allowed_urls)
            except (OSError, RuntimeError, ValueError) as exc:
                messagebox.showerror("Could not open reference", str(exc), parent=self.root)


# Keep the previous Python class name as a compatibility alias.
SAMLProbeGUI = SentrySAMLGUI


def main() -> int:
    """Open the Linux desktop window; no terminal input is required."""
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(
            "SentrySAML GUI could not open a desktop display. Start it from a Linux desktop session; "
            "on Debian/Kali, install the system tkinter package (python3-tk) if missing. "
            f"Details: {exc}",
            file=sys.stderr,
        )
        return 1
    SentrySAMLGUI(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
