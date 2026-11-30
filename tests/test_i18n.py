from sentrix import i18n
from sentrix.report import Finding, Severity


def test_tr_and_en_have_same_keys():
    assert set(i18n.MESSAGES["tr"]) == set(i18n.MESSAGES["en"])


def test_t_formats_params():
    assert "23/tcp" in i18n.t("scan.port_open.title", "en", port=23, proto="tcp", service="telnet", banner="")


def test_t_falls_back_to_key():
    assert i18n.t("no.such.key", "tr") == "no.such.key"


def test_render_finding():
    title, detail = i18n.render(Finding(Severity.MEDIUM, "web.missing_header", "x", {"header": "HSTS"}), "en")
    assert "HSTS" in title
    assert detail


def test_lang_persist(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTRIX_CONFIG_DIR", str(tmp_path))
    assert i18n.load_lang() == "en"
    i18n.save_lang("tr")
    assert i18n.load_lang() == "tr"
