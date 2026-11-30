"""Generate src/sentrix/data/sample_conn.csv: one day of ordinary traffic with
an embedded C2 beacon, a port scan, a data exfiltration host and a
connection to an unusual port. Deterministic (seeded)."""

import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(7)
START = datetime(2026, 11, 29, 0, 0, 0)
DAY = 24 * 3600
OUT = Path(__file__).resolve().parent.parent / "src" / "sentrix" / "data" / "sample_conn.csv"

hosts = [f"10.0.0.{i}" for i in range(10, 30)] + ["10.0.0.77"]
dsts = [f"{random.randint(20, 220)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}" for _ in range(30)]
ports = [443] * 6 + [80, 80, 53, 123, 22]
rows = []

# ordinary traffic: exponential gaps, random destination
for h in hosts:
    t = random.expovariate(1 / 300)
    while t < DAY:
        rows.append((t, h, random.choice(dsts), random.choice(ports), int(random.lognormvariate(8.5, 1.0))))
        t += random.expovariate(1 / 300)

# C2 beacon: every 60 s (+-2 s jitter) from 08:00 to 14:00, small fixed-size check-ins
t = 8 * 3600.0
while t < 14 * 3600:
    rows.append((t, "10.0.0.23", "185.199.110.42", 443, random.randint(215, 225)))
    t += 60 + random.uniform(-2, 2)

# port scan: ports 1-200 against one internal host in 30 s
for i, p in enumerate(range(1, 201)):
    rows.append((15 * 3600 + i * 0.15, "10.0.0.66", "10.0.0.5", p, 60))

# exfiltration: a few very large uploads
for k in range(6):
    rows.append((16 * 3600 + k * 400, "10.0.0.77", "203.0.113.50", 443, random.randint(150_000_000, 220_000_000)))

# unusual port (classic reverse shell port), irregular timing
t = 10 * 3600.0
for _ in range(8):
    rows.append((t, "10.0.0.45", "198.51.100.9", 4444, random.randint(300, 3000)))
    t += random.uniform(200, 2400)

rows.sort()
with OUT.open("w") as f:
    f.write("timestamp,src_ip,dst_ip,dst_port,bytes\n")
    for ts, src, dst, port, size in rows:
        stamp = (START + timedelta(seconds=ts)).isoformat(timespec="milliseconds")
        f.write(f"{stamp},{src},{dst},{port},{size}\n")
print(f"wrote {len(rows)} rows to {OUT}")
