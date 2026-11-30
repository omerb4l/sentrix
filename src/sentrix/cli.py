"""Command line entry point. `sentrix` alone opens the terminal app;
`sentrix <command>` runs a single task (English output)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.progress import BarColumn, Progress, TaskProgressColumn, TextColumn
from rich.table import Table
from rich.text import Text

from sentrix import __version__
from sentrix.i18n import render, t
from sentrix.report import Finding, Severity, findings_to_json, sort_findings

LANG = "en"
SEVERITY_STYLE = {
    Severity.CRITICAL: "bold #f25f5c",
    Severity.HIGH: "#f25f5c",
    Severity.MEDIUM: "#f2a65a",
    Severity.LOW: "#e9d36c",
    Severity.INFO: "#7d8590",
}

app = typer.Typer(
    help="Sentrix: network scan, web checks, password strength and log beacon detection. "
    "Run without arguments to open the interactive app.",
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode=None,
)
console = Console(highlight=False)
err = Console(stderr=True, highlight=False)

JsonOpt = typer.Option(None, "--json", help="Write findings to this JSON file.")


def _fail(key: str, value: str = "") -> None:
    console.print(f"[#f25f5c]error:[/] {escape(t(key, LANG, value=value))}")
    raise typer.Exit(2)


def _warn(text: str) -> None:
    console.print(f"[#f2a65a]![/] {escape(text)}")


def _authorized() -> None:
    console.print(f"[#7d8590]{escape(t('common.authorized_only', LANG))}[/]")


def print_findings(findings: list[Finding], json_path: Optional[Path] = None) -> None:
    findings = sort_findings(findings)
    if not findings:
        console.print(t("common.no_findings", LANG))
    else:
        table = Table(box=None, header_style="#7d8590", pad_edge=False, expand=False)
        table.add_column(t("common.severity", LANG).upper(), no_wrap=True)
        table.add_column(t("common.finding", LANG).upper(), ratio=3)
        table.add_column(t("common.target", LANG).upper(), overflow="fold", ratio=1)
        for f in findings:
            title, detail = render(f, LANG)
            body = Text(title)
            if detail:
                body.append("\n" + detail, style="#7d8590")
            table.add_row(Text(t(f"sev.{f.severity.value}", LANG), style=SEVERITY_STYLE[f.severity]), body, Text(f.target))
        console.print(table)
        high = sum(1 for f in findings if f.severity.rank >= Severity.HIGH.rank)
        console.print()
        console.print(t("common.summary", LANG, count=len(findings), high=high))
    if json_path:
        try:
            json_path.write_text(findings_to_json(findings, LANG))
        except OSError as e:
            _fail("err.cannot_write", f"{json_path} ({e.strerror or e})")
        console.print(t("common.saved", LANG, path=str(json_path)))


def _version(value: bool) -> None:
    if value:
        console.print(f"sentrix {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: bool = typer.Option(False, "--version", callback=_version, is_eager=True, help="Show version and exit."),
) -> None:
    pass


@app.command()
def scan(
    target: str = typer.Argument(..., help="IP address, hostname or network (max /24)."),
    ports: str = typer.Option("1-1024", "--ports", "-p", help="Ports, e.g. 22,80,8000-8100."),
    scan_type: str = typer.Option("auto", "--type", "-t", help="auto, syn, connect or udp. SYN/UDP need root."),
    timeout: float = typer.Option(0.5, help="Per-port timeout in seconds."),
    vulns: bool = typer.Option(False, "--vulns", help="Look up known vulnerabilities for detected versions (NVD + CISA KEV, needs internet)."),
    json_out: Optional[Path] = JsonOpt,
) -> None:
    """Scan a host or small network for open ports."""
    from sentrix.modules.netscan import TargetError, parse_ports, parse_targets
    from sentrix.modules.netscan import scan as run_scan

    if scan_type not in ("auto", "syn", "connect", "udp"):
        _fail("err.invalid_scan_type", scan_type)
    try:
        targets = parse_targets(target)
    except TargetError as e:
        _fail(e.key, e.value)
    try:
        port_list = parse_ports(ports)
    except ValueError:
        _fail("err.invalid_ports", ports)

    import threading

    stop = threading.Event()
    _authorized()
    with Progress(TextColumn("{task.description}"), BarColumn(), TaskProgressColumn(), console=console, transient=True) as bar:
        task = bar.add_task("scanning", total=len(targets) * len(port_list))
        try:
            result = run_scan(
                targets,
                port_list,
                scan_type,
                timeout=timeout,
                progress=lambda d, n: bar.update(
                    task, completed=d, total=n, description=t("scan.vulns_running", LANG) if vulns and d == n else "scanning"
                ),
                vulns=vulns,
                stop=stop,
            )
        except KeyboardInterrupt:
            stop.set()
            console.print("interrupted")
            raise typer.Exit(130)
    for w in result.warnings:
        _warn(t(w, LANG))
    console.print(f"[#7d8590]{result.scan_type} scan · {len(targets)} host(s) · {len(port_list)} port(s)[/]")
    print_findings(result.findings, json_out)


@app.command()
def web(
    url: str = typer.Argument(..., help="Site address, e.g. http://127.0.0.1:8000"),
    no_probe: bool = typer.Option(False, "--no-probe", help="Skip active XSS / SQL injection probes."),
    json_out: Optional[Path] = JsonOpt,
) -> None:
    """Check a website for common security problems."""
    from sentrix.modules.webscan import normalize_url, scan_web

    try:
        url = normalize_url(url)
    except ValueError:
        _fail("err.invalid_url", url)
    _authorized()
    with console.status("checking"):
        findings = scan_web(url, probe=not no_probe)
    print_findings(findings, json_out)


@app.command()
def password(
    check_breach: bool = typer.Option(False, "--check-breach", help="Look the password up in known breaches (sends 5 hash characters only)."),
    json_out: Optional[Path] = JsonOpt,
) -> None:
    """Analyse password strength. The password is asked for without echo."""
    from sentrix.modules.password import analyze_password, format_duration
    from sentrix.modules.password import check_breach as breach_lookup

    pw = typer.prompt("Password", hide_input=True, default="", show_default=False)
    report = analyze_password(pw)
    label = t(f"pw.score.{report.score}", LANG)
    console.print(
        f"{label} · " + t("pw.summary", LANG, entropy=report.entropy_bits, time=format_duration(report.crack_seconds, LANG))
    )
    findings = list(report.findings)
    if check_breach and pw:
        count = breach_lookup(pw)
        if count is None:
            _warn(t("pw.breach_error", LANG))
        elif count == 0:
            console.print(t("pw.not_breached", LANG))
        else:
            findings.append(Finding(Severity.CRITICAL, "pw.breached", "password", {"count": f"{count:,}"}))
    print_findings(findings, json_out)


@app.command()
def logs(
    file: str = typer.Argument(..., help="Connection log (CSV or Zeek conn.log). Use 'sample' for the bundled demo log."),
    fmt: str = typer.Option("auto", "--format", "-f", help="auto, csv or zeek."),
    json_out: Optional[Path] = JsonOpt,
) -> None:
    """Find C2 beacons and anomalies in a connection log."""
    from sentrix.modules.logs import analyze_log, sample_log_path

    path = sample_log_path() if file == "sample" else Path(file).expanduser()
    if not path.is_file():
        _fail("err.file_not_found", file)
    try:
        findings, skipped = analyze_log(path, fmt)
    except OSError as e:
        _fail("err.cannot_read", f"{file} ({e.strerror or e})")
    console.print(f"[#7d8590]{escape(str(path))}[/]")
    if skipped:
        _warn(t("logs.skipped", LANG, n=skipped))
    print_findings(findings, json_out)


@app.command()
def demo(port: int = typer.Option(8000, help="Port to listen on (127.0.0.1 only).")) -> None:
    """Start a deliberately vulnerable web server on localhost for practice."""
    from sentrix.demo_server import run_demo_server

    try:
        server = run_demo_server("127.0.0.1", port)
    except OSError as e:
        console.print(f"[#f25f5c]error:[/] cannot listen on port {port}: {escape(e.strerror or str(e))}")
        raise typer.Exit(2)
    url = f"http://127.0.0.1:{port}"
    console.print(f"Demo server running at {url}")
    console.print(f"[#7d8590]Try: sentrix web {url}  ·  Ctrl+C to stop[/]")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main() -> None:
    if len(sys.argv) == 1:
        from sentrix.tui.app import run

        run()
        return
    app()


if __name__ == "__main__":
    main()
