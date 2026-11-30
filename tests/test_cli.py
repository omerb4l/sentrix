import json

from typer.testing import CliRunner

from sentrix.cli import app

runner = CliRunner()


def test_help_lists_commands():
    out = runner.invoke(app, ["--help"]).output
    for cmd in ("scan", "web", "password", "logs", "demo"):
        assert cmd in out


def test_version():
    r = runner.invoke(app, ["--version"])
    assert r.exit_code == 0 and "0.1.0" in r.output


def test_logs_sample():
    r = runner.invoke(app, ["logs", "sample"])
    assert r.exit_code == 0, r.output
    assert "Possible C2 beacon" in r.output
    assert "10.0.0.23" in r.output


def test_logs_missing_file():
    r = runner.invoke(app, ["logs", "/nonexistent/x.csv"])
    assert r.exit_code == 2
    assert "Traceback" not in r.output


def test_scan_invalid_target():
    r = runner.invoke(app, ["scan", "999.1.1.1"])
    assert r.exit_code == 2
    assert "Invalid target" in r.output
    assert "Traceback" not in r.output


def test_scan_invalid_ports():
    r = runner.invoke(app, ["scan", "127.0.0.1", "--ports", "abc"])
    assert r.exit_code == 2 and "Invalid port list" in r.output


def test_web_invalid_url():
    r = runner.invoke(app, ["web", "ftp://x"])
    assert r.exit_code == 2 and "Invalid URL" in r.output


def test_password_weak():
    r = runner.invoke(app, ["password"], input="123456\n")
    assert r.exit_code == 0
    assert "Very weak" in r.output
    assert "123456" not in r.output.split("Password:")[-1]


def test_json_export(tmp_path):
    out = tmp_path / "r.json"
    r = runner.invoke(app, ["logs", "sample", "--json", str(out)])
    assert r.exit_code == 0
    data = json.loads(out.read_text())
    assert data[0]["severity"] == "critical"


def test_logs_unreadable_file(tmp_path):
    p = tmp_path / "locked.csv"
    p.write_text("timestamp,src_ip,dst_ip,dst_port,bytes\n")
    p.chmod(0)
    try:
        r = runner.invoke(app, ["logs", str(p)])
    finally:
        p.chmod(0o600)
    assert r.exit_code == 2
    assert "Traceback" not in r.output and r.exception is None or isinstance(r.exception, SystemExit)


def test_json_to_bad_path():
    r = runner.invoke(app, ["logs", "sample", "--json", "/nonexistent/dir/x.json"])
    assert r.exit_code == 2
    assert isinstance(r.exception, SystemExit)


def test_invalid_scan_type_message():
    r = runner.invoke(app, ["scan", "127.0.0.1", "--type", "foo"])
    assert r.exit_code == 2 and "Invalid target" not in r.output


def test_scan_help_lists_vulns():
    out = runner.invoke(app, ["scan", "--help"]).output
    assert "--vulns" in out
