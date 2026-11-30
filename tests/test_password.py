from sentrix.modules import password
from sentrix.modules.password import analyze_password, check_breach, format_duration


def keys(report):
    return {f.key for f in report.findings}


def test_common_password_scores_zero():
    r = analyze_password("123456")
    assert r.score == 0
    assert "pw.common" in keys(r)


def test_keyboard_sequence():
    assert "pw.keyboard_seq" in keys(analyze_password("qwertyuiop"))


def test_repeat():
    assert "pw.repeat" in keys(analyze_password("aaaaaaa"))


def test_strong_password():
    r = analyze_password("T7#vq!Lm2@xR9zPw")
    assert r.score == 4
    assert r.crack_seconds > 3600 * 24 * 365 * 100


def test_empty_password():
    r = analyze_password("")
    assert r.score == 0
    assert "pw.empty" in keys(r)


def test_check_breach_sends_only_prefix(monkeypatch):
    seen = {}

    class Resp:
        status_code = 200
        text = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\nAAAA:1"

        def raise_for_status(self):
            pass

    def fake_get(url, timeout, headers=None):
        seen["url"] = url
        return Resp()

    monkeypatch.setattr(password.requests, "get", fake_get)
    assert check_breach("password") == 42
    assert seen["url"].endswith("/5BAA6")


def test_check_breach_network_error(monkeypatch):
    def boom(*a, **k):
        raise password.requests.ConnectionError("down")

    monkeypatch.setattr(password.requests, "get", boom)
    assert check_breach("x") is None


def test_format_duration():
    assert format_duration(0.001, "en") == "instantly"
    assert "minutes" in format_duration(600, "en")
    assert format_duration(1e20, "tr") == "yüzyıllar"


def test_turkish_letters_count_toward_entropy():
    r = analyze_password("çğüşöıÇĞÜŞÖİçğüş")
    assert r.entropy_bits > 60
    assert r.score >= 2
