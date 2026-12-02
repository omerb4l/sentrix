import socket
import threading

import pytest

from sentrix.demo_server import start_demo_server_thread
from sentrix.modules.fingerprint import grab_banner, guess_os, parse_banner


@pytest.mark.parametrize(
    "banner,product,version,cpe,os_hint",
    [
        ("SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13", "OpenSSH", "6.6.1p1", "cpe:2.3:a:openbsd:openssh:6.6.1:p1", "Ubuntu"),
        ("SSH-2.0-OpenSSH_9.0", "OpenSSH", "9.0", "cpe:2.3:a:openbsd:openssh:9.0", None),
        ("SSH-2.0-dropbear_2019.78", "Dropbear", "2019.78", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2019.78", None),
        ("Apache/2.4.29 (Ubuntu)", "Apache", "2.4.29", "cpe:2.3:a:apache:http_server:2.4.29", "Ubuntu"),
        ("nginx/1.18.0", "nginx", "1.18.0", "cpe:2.3:a:f5:nginx:1.18.0", None),
        ("Microsoft-IIS/8.5", "IIS", "8.5", "cpe:2.3:a:microsoft:internet_information_services:8.5", "Windows"),
        ("lighttpd/1.4.55", "lighttpd", "1.4.55", "cpe:2.3:a:lighttpd:lighttpd:1.4.55", None),
        ("220 (vsFTPd 2.3.4)", "vsftpd", "2.3.4", "cpe:2.3:a:beasts:vsftpd:2.3.4", None),
        ("220 ProFTPD 1.3.5 Server (Debian)", "ProFTPD", "1.3.5", "cpe:2.3:a:proftpd:proftpd:1.3.5", "Debian"),
        ("220 mail.example.com ESMTP Exim 4.92", "Exim", "4.92", "cpe:2.3:a:exim:exim:4.92", None),
        ("J 5.7.33-log mysql_native_password", "MySQL", "5.7.33", "cpe:2.3:a:oracle:mysql:5.7.33", None),
        ("Jetty/9.4", "Jetty", "9.4", None, None),
    ],
)
def test_parse_banner(banner, product, version, cpe, os_hint):
    sv = parse_banner(banner)
    assert sv is not None
    assert (sv.product, sv.version, sv.cpe, sv.os_hint) == (product, version, cpe, os_hint)


def test_label():
    assert parse_banner("SSH-2.0-OpenSSH_6.6.1p1").label == "OpenSSH 6.6.1p1"


@pytest.mark.parametrize("banner", ["", "hello", "\x00\xff garbage", "HTTP/1.1"])
def test_parse_banner_unknown(banner):
    assert parse_banner(banner) is None


@pytest.fixture
def ssh_like():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()

    def serve():
        try:
            conn, _ = srv.accept()
            conn.sendall(b"SSH-2.0-OpenSSH_9.0\r\n")
            conn.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    yield srv.getsockname()[1]
    srv.close()


def test_grab_banner_ssh(ssh_like):
    assert "OpenSSH_9.0" in grab_banner("127.0.0.1", ssh_like)


def test_grab_banner_http_server_header(monkeypatch):
    from sentrix.modules import fingerprint

    server = start_demo_server_thread(0)
    port = server.server_address[1]
    monkeypatch.setattr(fingerprint, "HTTP_PORTS", fingerprint.HTTP_PORTS | {port})
    try:
        assert grab_banner("127.0.0.1", port) == "Apache/2.4.29"
    finally:
        server.shutdown()


def test_grab_banner_closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert grab_banner("127.0.0.1", port, timeout=0.5) == ""


def test_guess_os():
    assert "Linux" in guess_os([64], [])[0]
    assert "Windows" in guess_os([117], [])[0]
    assert "network device" in guess_os([250], [])[0]
    label, evidence = guess_os([64], ["Ubuntu"])
    assert "Ubuntu" in label and "TTL 64" in evidence
    assert "Windows" in guess_os([], ["Windows"])[0]
    assert guess_os([], []) is None


def test_mariadb_is_not_reported_as_mysql():
    sv = parse_banner("J 5.5.5-10.3.29-MariaDB-0ubuntu0.20.04.1 mysql_native_password")
    assert sv.product == "MariaDB" and sv.version == "10.3.29"
    assert sv.cpe == "cpe:2.3:a:mariadb:mariadb:10.3.29"


def test_grab_banner_binary_greeting_is_empty():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()

    def serve():
        conn, _ = s.accept()
        conn.sendall(bytes(range(128, 200)))
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    assert grab_banner("127.0.0.1", s.getsockname()[1]) == ""
    s.close()
