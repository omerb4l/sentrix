"""Full-screen terminal app (Textual). Opens when `sentrix` runs without arguments."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widget import Widget
from textual.widgets import (
    Button,
    ContentSwitcher,
    DataTable,
    Input,
    Label,
    ListItem,
    ListView,
    ProgressBar,
    RadioButton,
    RadioSet,
    Static,
    Switch,
)

from sentrix.i18n import load_lang, render, save_lang, t
from sentrix.modules.netscan import is_root
from sentrix.report import Finding, Severity, findings_to_json, sort_findings
from sentrix.tui import theme

PANELS = ("scan", "web", "password", "logs", "demo")


def tr(widget: Widget, key: str, attr: str = "update") -> Widget:
    """Mark a widget as translatable: `attr` is update, placeholder or label."""
    widget.tr_key = key  # type: ignore[attr-defined]
    widget.tr_attr = attr  # type: ignore[attr-defined]
    return widget


class LangToggle(Static):
    def on_click(self) -> None:
        self.app.action_toggle_lang()  # type: ignore[attr-defined]


class SentrixApp(App):
    CSS_PATH = "sentrix.tcss"
    TITLE = "sentrix"
    BINDINGS = [
        Binding("ctrl+q", "quit", show=False, priority=True),
        Binding("ctrl+c", "quit", show=False, priority=True),
        Binding("q", "quit", show=False),
        Binding("ctrl+s", "save", show=False, priority=True),
        Binding("f2", "toggle_lang", show=False, priority=True),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.lang = load_lang()
        self.root = is_root()
        self.findings: dict[str, list[Finding]] = {p: [] for p in PANELS}
        self.notes: dict[str, list[tuple[str, dict[str, Any]]]] = {p: [] for p in PANELS}
        self.errors: dict[str, tuple[str, str] | None] = {p: None for p in PANELS}
        self.demo_server = None
        self.demo_url = ""
        self.pw_report = None
        self.stop = threading.Event()

    # ---------- layout ----------

    def compose(self) -> ComposeResult:
        with Horizontal(id="topbar"):
            yield Static("sentrix", id="brand")
            yield tr(Static(t("app.subtitle", self.lang), id="subtitle"), "app.subtitle")
            yield LangToggle(id="lang-toggle")
        with Horizontal(id="body"):
            yield ListView(
                *[ListItem(tr(Label(t(f"nav.{p}", self.lang)), f"nav.{p}"), id=f"nav-{p}") for p in PANELS],
                id="nav",
            )
            with ContentSwitcher(initial="scan", id="panels"):
                yield from self._scan_panel()
                yield from self._web_panel()
                yield from self._password_panel()
                yield from self._logs_panel()
                yield from self._demo_panel()
        yield Static(id="statusbar")

    def _label(self, key: str) -> Label:
        return tr(Label(t(key, self.lang), classes="field-label"), key)  # type: ignore[return-value]

    def _input(self, id: str, hint: str, value: str = "", password: bool = False) -> Input:
        return tr(Input(value=value, placeholder=t(hint, self.lang), id=id, password=password), hint, "placeholder")  # type: ignore[return-value]

    def _button(self, id: str, key: str, primary: bool = False) -> Button:
        return tr(Button(t(key, self.lang), id=id, classes="primary" if primary else ""), key, "label")  # type: ignore[return-value]

    def _results(self, panel: str) -> ComposeResult:
        yield Static(id=f"{panel}-error", classes="error")
        yield Static(id=f"{panel}-status", classes="status")
        table = DataTable(id=f"{panel}-results", cursor_type="row", zebra_stripes=False)
        yield table
        yield Static(id=f"{panel}-detail", classes="detail")

    def _scan_panel(self) -> ComposeResult:
        with Vertical(id="scan", classes="panel"):
            with Vertical(classes="form"):
                yield tr(Static(t("common.authorized_only", self.lang), classes="notice"), "common.authorized_only")
                if not self.root:
                    yield tr(Static(t("scan.need_root", self.lang), classes="warning"), "scan.need_root")
                with Horizontal(classes="field-row"):
                    with Vertical(classes="field-wide"):
                        yield self._label("scan.target")
                        yield self._input("scan-target", "scan.target_hint")
                    with Vertical(classes="field-narrow"):
                        yield self._label("scan.ports")
                        yield self._input("scan-ports", "scan.ports", value="1-1024")
                yield self._label("scan.type")
                with RadioSet(id="scan-type"):
                    yield tr(RadioButton(t("scan.type.syn", self.lang), value=self.root, id="type-syn"), "scan.type.syn", "label")
                    yield tr(RadioButton(t("scan.type.connect", self.lang), value=not self.root, id="type-connect"), "scan.type.connect", "label")
                    yield tr(RadioButton(t("scan.type.udp", self.lang), id="type-udp"), "scan.type.udp", "label")
                with Horizontal(classes="switch-row"):
                    yield Switch(value=False, id="scan-vulns")
                    yield tr(Label(t("scan.vulns_option", self.lang), id="scan-vulns-label"), "scan.vulns_option")
                with Horizontal(classes="actions"):
                    yield self._button("scan-run", "common.run", primary=True)
                yield ProgressBar(id="scan-progress", show_eta=False)
            yield from self._results("scan")

    def _web_panel(self) -> ComposeResult:
        with Vertical(id="web", classes="panel"):
            with Vertical(classes="form"):
                yield tr(Static(t("common.authorized_only", self.lang), classes="notice"), "common.authorized_only")
                yield self._label("web.url")
                yield self._input("web-url", "web.url_hint")
                with Horizontal(classes="switch-row"):
                    yield Switch(value=True, id="web-probe")
                    yield tr(Label(t("web.probe", self.lang)), "web.probe")
                with Horizontal(classes="actions"):
                    yield self._button("web-run", "common.run", primary=True)
            yield from self._results("web")

    def _password_panel(self) -> ComposeResult:
        with Vertical(id="password", classes="panel"):
            with Vertical(classes="form"):
                yield tr(Static(t("pw.input_hint", self.lang), classes="notice"), "pw.input_hint")
                yield self._label("pw.input")
                yield self._input("password-input", "pw.input", password=True)
                yield Static(id="password-score", classes="strength")
                with Horizontal(classes="actions"):
                    yield self._button("password-breach", "pw.breach_button")
            yield from self._results("password")

    def _logs_panel(self) -> ComposeResult:
        with Vertical(id="logs", classes="panel"):
            with Vertical(classes="form"):
                yield self._label("logs.path")
                yield self._input("logs-path", "logs.path_hint")
                with Horizontal(classes="actions"):
                    yield self._button("logs-run", "common.run", primary=True)
                    yield self._button("logs-sample", "logs.use_sample")
            yield from self._results("logs")

    def _demo_panel(self) -> ComposeResult:
        with Vertical(id="demo", classes="panel"):
            yield tr(Static(t("demo.about", self.lang), classes="notice"), "demo.about")
            with Horizontal(classes="actions"):
                yield Button(t("demo.start", self.lang), id="demo-toggle", classes="primary")
            yield Static(t("demo.stopped", self.lang), id="demo-status", classes="status")

    def on_mount(self) -> None:
        for p in PANELS:
            if p == "demo":
                continue
            table = self.query_one(f"#{p}-results", DataTable)
            table.add_column("", width=9, key="sev")
            table.add_column("", width=40, key="finding")
            table.add_column("", width=20, key="target")
        self.apply_lang()
        self.query_one("#nav", ListView).focus()
        self.call_after_refresh(self._fit_columns)

    def on_resize(self) -> None:
        self.call_after_refresh(self._fit_columns)

    def _fit_columns(self) -> None:
        """Give the finding column whatever width is left so the target column stays visible."""
        for p in PANELS:
            if p == "demo":
                continue
            table = self.query_one(f"#{p}-results", DataTable)
            width = table.size.width or self.query_one("#panels").size.width
            if not width:
                continue
            target = max(14, min(30, width // 4))
            finding = max(10, width - 9 - target - 2 * table.cell_padding * 3 - 1)
            cols = table.columns
            cols["target"].width, cols["target"].auto_width = target, False
            cols["finding"].width, cols["finding"].auto_width = finding, False
            table._require_update_dimensions = True
            table.refresh(layout=True)

    # ---------- language ----------

    def apply_lang(self) -> None:
        for w in self.query("*"):
            key = getattr(w, "tr_key", None)
            if key is None:
                continue
            text = t(key, self.lang)
            attr = getattr(w, "tr_attr", "update")
            if attr == "placeholder":
                w.placeholder = text  # type: ignore[attr-defined]
            elif attr == "label":
                w.label = text  # type: ignore[attr-defined]
            else:
                w.update(text)  # type: ignore[attr-defined]

        toggle = Text()
        for code in ("EN", "TR"):
            active = code.lower() == self.lang
            toggle.append(f" {code} ", style=f"bold {theme.ACCENT}" if active else theme.MUTED)
        self.query_one("#lang-toggle", Static).update(toggle)

        root = t("footer.root_yes" if self.root else "footer.root_no", self.lang)
        self.query_one("#statusbar", Static).update(
            f"{root}   ·   tab {t('footer.nav', self.lang)}   ·   ctrl+s {t('footer.save', self.lang)}"
            f"   ·   f2 {t('footer.lang', self.lang)}   ·   ctrl+q {t('footer.quit', self.lang)}"
        )
        demo_btn = self.query_one("#demo-toggle", Button)
        demo_btn.label = t("demo.stop" if self.demo_server else "demo.start", self.lang)
        self.query_one("#demo-status", Static).update(
            t("demo.running", self.lang, url=self.demo_url) if self.demo_server else t("demo.stopped", self.lang)
        )

        for p in PANELS:
            if p == "demo":
                continue
            table = self.query_one(f"#{p}-results", DataTable)
            for col, key in zip(table.ordered_columns, ("common.severity", "common.finding", "common.target")):
                col.label = Text(t(key, self.lang).upper())
            self._render_panel(p)
        if self.pw_report is not None:
            self._render_strength()
        self.refresh(layout=True)

    def action_toggle_lang(self) -> None:
        self.lang = "tr" if self.lang == "en" else "en"
        save_lang(self.lang)
        self.apply_lang()

    # ---------- navigation ----------

    def show_panel(self, name: str) -> None:
        self.query_one("#panels", ContentSwitcher).current = name
        self.call_after_refresh(self._fit_columns)
        nav = self.query_one("#nav", ListView)
        index = PANELS.index(name)
        if nav.index != index:
            nav.index = index

    @on(ListView.Highlighted, "#nav")
    def _nav_highlighted(self, event: ListView.Highlighted) -> None:
        if event.item is not None and event.item.id:
            self.show_panel(event.item.id.removeprefix("nav-"))

    @on(ListView.Selected, "#nav")
    def _nav_selected(self, event: ListView.Selected) -> None:
        panel = event.item.id.removeprefix("nav-") if event.item.id else "scan"
        first = self.query_one(f"#{panel}").query("Input, Button").first()
        first.focus()

    # ---------- results ----------

    def _set_error(self, panel: str, key: str | None, value: str = "") -> None:
        self.errors[panel] = (key, value) if key else None
        self._render_panel(panel)

    def _render_panel(self, panel: str) -> None:
        err = self.query_one(f"#{panel}-error", Static)
        if self.errors[panel]:
            key, value = self.errors[panel]  # type: ignore[misc]
            short = value if len(value) <= 60 else value[:57] + "…"
            err.update(t(key, self.lang, value=short))
            err.display = True
        else:
            err.display = False

        status = self.query_one(f"#{panel}-status", Static)
        lines = [t(k, self.lang, **params) for k, params in self.notes[panel]]
        status.update("\n".join(lines))

        table = self.query_one(f"#{panel}-results", DataTable)
        table.clear()
        for f in self.findings[panel]:
            title, _ = render(f, self.lang)
            table.add_row(
                Text(t(f"sev.{f.severity.value}", self.lang), style=theme.SEVERITY[f.severity]),
                Text(title, no_wrap=True, overflow="ellipsis"),
                Text(f.target.split("://", 1)[-1], style=theme.MUTED, no_wrap=True, overflow="ellipsis"),
            )
        self._render_detail(panel, 0 if self.findings[panel] else None)

    def _render_detail(self, panel: str, row: int | None) -> None:
        detail = self.query_one(f"#{panel}-detail", Static)
        if row is None or row >= len(self.findings[panel]):
            detail.update("")
            return
        _, text = render(self.findings[panel][row], self.lang)
        detail.update(text)

    @on(DataTable.RowHighlighted)
    def _row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        panel = (event.data_table.id or "").removesuffix("-results")
        if panel in self.findings:
            self._render_detail(panel, event.cursor_row)

    def _show(self, panel: str, findings: list[Finding], notes: list[tuple[str, dict[str, Any]]]) -> None:
        self.findings[panel] = sort_findings(findings)
        high = sum(1 for f in findings if f.severity.rank >= Severity.HIGH.rank)
        summary = ("common.summary", {"count": len(findings), "high": high}) if findings else ("common.no_findings", {})
        self.notes[panel] = notes + [summary]
        self._set_busy(panel, False)
        self._render_panel(panel)

    def _set_busy(self, panel: str, busy: bool) -> None:
        for btn in self.query_one(f"#{panel}").query(Button):
            btn.disabled = busy
        if busy:
            self.notes[panel] = [("common.running", {})]
            self.findings[panel] = []
            self._render_panel(panel)

    # ---------- actions ----------

    def _start(self, panel: str, job) -> None:
        """Run `job` in a thread; any unexpected error is shown in the panel instead of killing the app."""

        def guarded() -> None:
            try:
                job()
            except Exception as exc:  # noqa: BLE001 - last line of defence for the UI
                self.call_from_thread(self._worker_failed, panel, exc)

        self.run_worker(guarded, thread=True, group=panel, exclusive=True)

    def _worker_failed(self, panel: str, exc: Exception) -> None:
        if panel == "scan":
            self.query_one("#scan-progress", ProgressBar).display = False
        self.notes[panel] = []
        self._set_busy(panel, False)
        for btn in self.query_one(f"#{panel}").query(Button):
            btn.disabled = False
        self._set_error(panel, "err.unexpected", str(exc) or type(exc).__name__)

    @on(Button.Pressed, "#scan-run")
    @on(Input.Submitted, "#scan-target, #scan-ports")
    def run_scan(self) -> None:
        from sentrix.modules.netscan import TargetError, parse_ports, parse_targets

        raw_target = self.query_one("#scan-target", Input).value
        raw_ports = self.query_one("#scan-ports", Input).value
        if not raw_target.strip():
            return self._set_error("scan", "err.empty")
        try:
            targets = parse_targets(raw_target)
        except TargetError as e:
            return self._set_error("scan", e.key, e.value)
        try:
            ports = parse_ports(raw_ports)
        except ValueError:
            return self._set_error("scan", "err.invalid_ports", raw_ports)
        pressed = self.query_one("#scan-type", RadioSet).pressed_button
        scan_type = (pressed.id or "type-connect").removeprefix("type-") if pressed else "connect"
        self._set_error("scan", None)
        self._set_busy("scan", True)
        bar = self.query_one("#scan-progress", ProgressBar)
        bar.update(total=len(targets) * len(ports), progress=0)
        bar.display = True
        vulns = self.query_one("#scan-vulns", Switch).value
        self._start("scan", lambda: self._scan_worker(targets, ports, scan_type, vulns))

    def _scan_worker(self, targets: list[str], ports: list[int], scan_type: str, vulns: bool = False) -> None:
        from sentrix.modules.netscan import scan

        bar = self.query_one("#scan-progress", ProgressBar)
        last = [0.0]

        def progress(done: int, total: int) -> None:
            now = time.monotonic()
            if done == total or now - last[0] > 0.1:
                last[0] = now
                self.call_from_thread(bar.update, progress=done, total=total)

        result = scan(targets, ports, scan_type, progress=progress, stop=self.stop, vulns=vulns)
        notes = [(w, {}) for w in result.warnings]
        self.call_from_thread(setattr, bar, "display", False)
        self.call_from_thread(self._show, "scan", result.findings, notes)

    @on(Button.Pressed, "#web-run")
    @on(Input.Submitted, "#web-url")
    def run_web(self) -> None:
        from sentrix.modules.webscan import normalize_url

        raw = self.query_one("#web-url", Input).value
        if not raw.strip():
            return self._set_error("web", "err.empty")
        try:
            url = normalize_url(raw)
        except ValueError:
            return self._set_error("web", "err.invalid_url", raw)
        probe = self.query_one("#web-probe", Switch).value
        self._set_error("web", None)
        self._set_busy("web", True)
        self._start("web", lambda: self._web_worker(url, probe))

    def _web_worker(self, url: str, probe: bool) -> None:
        from sentrix.modules.webscan import scan_web

        self.call_from_thread(self._show, "web", scan_web(url, probe=probe), [])

    @on(Input.Changed, "#password-input")
    def _password_changed(self, event: Input.Changed) -> None:
        from sentrix.modules.password import analyze_password

        self.pw_report = analyze_password(event.value)
        self.findings["password"] = sort_findings(self.pw_report.findings) if event.value else []
        self.notes["password"] = []
        self._render_strength()
        self._render_panel("password")

    def _render_strength(self) -> None:
        from sentrix.modules.password import format_duration

        r = self.pw_report
        if r is None:
            return
        label = t(f"pw.score.{r.score}", self.lang)
        color = theme.SCORE[r.score]
        filled = (r.score + 1) * 6 if self.query_one("#password-input", Input).value else 0
        bar = Text("━" * filled, style=color)
        bar.append("━" * (30 - filled), style=theme.LINE)
        bar.append(f"  {label}", style=f"bold {color}")
        bar.append(
            "\n" + t("pw.summary", self.lang, label=label, entropy=r.entropy_bits, time=format_duration(r.crack_seconds, self.lang)),
            style=theme.MUTED,
        )
        self.query_one("#password-score", Static).update(bar)

    @on(Button.Pressed, "#password-breach")
    def run_breach(self) -> None:
        pw = self.query_one("#password-input", Input).value
        if not pw:
            return self._set_error("password", "err.empty")
        self._set_error("password", None)
        for btn in self.query_one("#password").query(Button):
            btn.disabled = True
        self._start("password", lambda: self._breach_worker(pw))

    def _breach_worker(self, pw: str) -> None:
        from sentrix.modules.password import analyze_password, check_breach

        count = check_breach(pw)
        findings = list(analyze_password(pw).findings)
        if count is None:
            notes = [("pw.breach_error", {})]
        elif count == 0:
            notes = [("pw.not_breached", {})]
        else:
            notes = []
            findings.append(Finding(Severity.CRITICAL, "pw.breached", "password", {"count": f"{count:,}"}))
        self.call_from_thread(self._show, "password", findings, notes)

    @on(Button.Pressed, "#logs-sample")
    def use_sample(self) -> None:
        from sentrix.modules.logs import sample_log_path

        self.query_one("#logs-path", Input).value = str(sample_log_path())
        self.run_logs()

    @on(Button.Pressed, "#logs-run")
    @on(Input.Submitted, "#logs-path")
    def run_logs(self) -> None:
        raw = self.query_one("#logs-path", Input).value.strip()
        if not raw:
            return self._set_error("logs", "err.empty")
        path = Path(raw).expanduser()
        if not path.is_file():
            return self._set_error("logs", "err.file_not_found", raw)
        self._set_error("logs", None)
        self._set_busy("logs", True)
        self._start("logs", lambda: self._logs_worker(path))

    def _logs_worker(self, path: Path) -> None:
        from sentrix.modules.logs import analyze_log

        findings, skipped = analyze_log(path)
        notes = [("logs.skipped", {"n": skipped})] if skipped else []
        self.call_from_thread(self._show, "logs", findings, notes)

    @on(Button.Pressed, "#demo-toggle")
    def toggle_demo(self) -> None:
        from sentrix.demo_server import start_demo_server_thread

        if self.demo_server:
            self.demo_server.shutdown()
            self.demo_server.server_close()
            self.demo_server = None
        else:
            try:
                self.demo_server = start_demo_server_thread(8000)
            except OSError:
                self.demo_server = start_demo_server_thread(0)
            self.demo_url = f"http://127.0.0.1:{self.demo_server.server_address[1]}"
            web_url = self.query_one("#web-url", Input)
            if not web_url.value:
                web_url.value = self.demo_url
        self.apply_lang()

    def action_save(self) -> None:
        panel = self.query_one("#panels", ContentSwitcher).current or "scan"
        findings = self.findings.get(panel, [])
        if not findings:
            self.notify(t("common.nothing_to_save", self.lang), severity="warning")
            return
        path = Path.cwd() / f"sentrix-report-{time.strftime('%Y%m%d-%H%M%S')}.json"
        try:
            path.write_text(findings_to_json(findings, self.lang))
        except OSError as e:
            self.notify(str(e), severity="error")
            return
        self.notify(t("common.saved", self.lang, path=str(path)))

    def on_unmount(self) -> None:
        self.stop.set()
        if self.demo_server:
            self.demo_server.shutdown()
            self.demo_server.server_close()


def run() -> None:
    SentrixApp().run()
