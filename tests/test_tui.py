import pytest

from sentrix import i18n
from sentrix.tui.app import SentrixApp


@pytest.fixture(autouse=True)
def config_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTRIX_CONFIG_DIR", str(tmp_path))


def cell_text(table):
    return " ".join(str(c) for row in range(table.row_count) for c in table.get_row_at(row))


async def test_logs_sample_finds_beacon():
    app = SentrixApp()
    async with app.run_test(size=(120, 40)) as pilot:
        app.show_panel("logs")
        await pilot.pause()
        await pilot.click("#logs-sample")
        await app.workers.wait_for_complete()
        await pilot.pause()
        table = app.query_one("#logs-results")
        assert "10.0.0.23" in cell_text(table)


async def test_language_toggle_persists():
    app = SentrixApp()
    async with app.run_test(size=(120, 40)) as pilot:
        assert app.lang == "en"
        await pilot.click("#lang-toggle")
        await pilot.pause()
        assert app.lang == "tr"
        assert str(app.query_one("#nav-logs Label").render()) == i18n.t("nav.logs", "tr")
    assert i18n.load_lang() == "tr"


async def test_results_survive_language_switch():
    app = SentrixApp()
    async with app.run_test(size=(120, 40)) as pilot:
        app.show_panel("logs")
        await pilot.pause()
        await pilot.click("#logs-sample")
        await app.workers.wait_for_complete()
        await pilot.pause()
        await pilot.click("#lang-toggle")
        await pilot.pause()
        assert "Olası C2 beacon" in cell_text(app.query_one("#logs-results"))


async def test_scan_invalid_target_shows_error():
    app = SentrixApp()
    async with app.run_test(size=(120, 40)) as pilot:
        app.show_panel("scan")
        await pilot.pause()
        app.query_one("#scan-target").value = "999.1.1.1"
        await pilot.click("#scan-run")
        await pilot.pause()
        err = app.query_one("#scan-error")
        assert err.display and "999.1.1.1" in str(err.render())


async def test_password_live_score():
    app = SentrixApp()
    async with app.run_test(size=(120, 40)) as pilot:
        app.show_panel("password")
        await pilot.pause()
        app.query_one("#password-input").focus()
        await pilot.press(*"123456")
        await pilot.pause()
        assert i18n.t("pw.score.0", "en") in str(app.query_one("#password-score").render())


async def test_small_terminal_does_not_crash():
    app = SentrixApp()
    async with app.run_test(size=(60, 20)) as pilot:
        for panel in ("scan", "web", "password", "logs", "demo"):
            app.show_panel(panel)
            await pilot.pause()


async def test_worker_error_does_not_kill_app(monkeypatch):
    import sentrix.modules.logs as logs_mod

    def boom(*a, **k):
        raise PermissionError("denied")

    monkeypatch.setattr(logs_mod, "analyze_log", boom)
    app = SentrixApp()
    async with app.run_test(size=(120, 40)) as pilot:
        app.show_panel("logs")
        await pilot.pause()
        await pilot.click("#logs-sample")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert app.is_running
        err = app.query_one("#logs-error")
        assert err.display and "denied" in str(err.render())
        assert not app.query_one("#logs-run").disabled


async def test_ctrl_c_quits():
    app = SentrixApp()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.press("ctrl+c")
        await pilot.pause()
    assert app.return_code == 0 or app.return_code is None
    assert not app.is_running


def test_bad_config_json(tmp_path, monkeypatch):
    (tmp_path / "config.json").write_text("[]")
    assert i18n.load_lang() == "en"


async def test_scan_panel_has_vulns_switch():
    app = SentrixApp()
    async with app.run_test(size=(120, 40)) as pilot:
        app.show_panel("scan")
        await pilot.pause()
        sw = app.query_one("#scan-vulns")
        assert sw.value is False
        label = app.query_one("#scan-vulns-label")
        assert str(label.render()) == i18n.t("scan.vulns_option", app.lang)
