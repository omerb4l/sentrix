import random

from sentrix.modules.logs import (
    Conn,
    analyze_log,
    detect_anomalies,
    detect_beacons,
    parse_log,
    sample_log_path,
)


def by_key(findings, key):
    return [f for f in findings if f.key == key]


def test_sample_log_findings():
    findings, skipped = analyze_log(sample_log_path())
    assert skipped == 0
    beacons = by_key(findings, "log.beacon")
    assert len(beacons) == 1
    assert beacons[0].params["src"] == "10.0.0.23"
    scans = by_key(findings, "log.portscan")
    assert [f.params["src"] for f in scans] == ["10.0.0.66"]
    exfil = by_key(findings, "log.exfil")
    assert [f.params["src"] for f in exfil] == ["10.0.0.77"]
    unusual = by_key(findings, "log.unusual_port")
    assert [f.params["port"] for f in unusual] == [4444]


def test_random_traffic_has_no_beacon():
    rng = random.Random(1)
    conns, t = [], 0.0
    for _ in range(300):
        t += rng.expovariate(1 / 120)
        conns.append(Conn(t, "10.1.1.1", "8.8.8.8", 443, rng.randint(100, 5000)))
    assert detect_beacons(conns) == []


def test_nine_periodic_conns_not_enough():
    conns = [Conn(i * 60.0, "a", "b", 443, 200) for i in range(9)]
    assert detect_beacons(conns) == []


def test_ten_periodic_conns_is_beacon():
    conns = [Conn(i * 60.0, "a", "b", 443, 200) for i in range(10)]
    assert len(detect_beacons(conns)) == 1


def test_csv_skips_bad_lines(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text(
        "timestamp,src_ip,dst_ip,dst_port,bytes\n"
        "2026-11-29T00:00:00,1.1.1.1,2.2.2.2,80,10\n"
        "garbage\n"
        "\n"
        "1764374400,1.1.1.1,2.2.2.2,80,10\n"
    )
    conns, skipped = parse_log(p)
    assert len(conns) == 2
    assert skipped == 2


def test_empty_and_header_only(tmp_path):
    e = tmp_path / "e.csv"
    e.write_text("")
    assert parse_log(e) == ([], 0)
    h = tmp_path / "h.csv"
    h.write_text("timestamp,src_ip,dst_ip,dst_port,bytes\n")
    assert parse_log(h) == ([], 0)
    assert analyze_log(h) == ([], 0)


def test_zeek_conn_log(tmp_path):
    p = tmp_path / "conn.log"
    p.write_text(
        "#separator \\x09\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\n"
        "1764374400.1\tC1\t10.0.0.1\t5000\t1.2.3.4\t443\ttcp\t100\n"
        "1764374460.1\tC2\t10.0.0.1\t5001\t1.2.3.4\t443\ttcp\t-\n"
        "1764374520.1\tC3\t10.0.0.1\t5002\t1.2.3.4\t443\ttcp\t120\n"
        "#close\t2026-11-29-00-00-00\n"
    )
    conns, skipped = parse_log(p)
    assert len(conns) == 3 and skipped == 0
    assert conns[1].bytes == 0 and conns[0].dport == 443


def test_night_activity():
    from datetime import datetime

    base = datetime(2026, 11, 29, 2, 0).timestamp()  # 02:00 local time
    conns = [Conn(base + i * 37.3 + (i % 7) * 11, "10.9.9.9", f"1.1.1.{i % 9}", 443, 100) for i in range(40)]
    assert by_key(detect_anomalies(conns), "log.night")


def test_non_finite_and_huge_timestamps_are_skipped(tmp_path):
    p = tmp_path / "bad.csv"
    p.write_text(
        "timestamp,src_ip,dst_ip,dst_port,bytes\n"
        "nan,1.1.1.1,2.2.2.2,80,10\n"
        "1e20,1.1.1.1,2.2.2.2,80,10\n"
        "inf,1.1.1.1,2.2.2.2,80,10\n"
        "1764374400,1.1.1.1,2.2.2.2,80,10\n"
    )
    findings, skipped = analyze_log(p)
    assert skipped == 3
