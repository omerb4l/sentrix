# sentrix

A terminal security toolkit with four modules: network scanning, web vulnerability
checks, password strength analysis and connection-log analysis that detects C2
beaconing and traffic anomalies.

Run `sentrix` to open the full-screen app (English / Turkish), or call a single
command such as `sentrix scan 192.168.1.1` for scripted use (English output).

## Install

```bash
pip install git+https://github.com/omerb4l/sentrix
```

or, to keep it isolated from other Python packages:

```bash
pipx install git+https://github.com/omerb4l/sentrix
```

Requires Python 3.10 or newer.

## Usage

### App mode

```bash
sentrix
```

Pick a module on the left, fill in the fields and press **Run**. Press `F2` or click
`EN TR` to switch language, `Ctrl+S` to save the current results as JSON, `Ctrl+Q`
to quit.

### Command mode

```bash
sentrix scan 192.168.1.0/28 --ports 1-1024
sentrix scan scanme.nmap.org -p 22,80 --vulns
sentrix web http://127.0.0.1:8000
sentrix password --check-breach
sentrix logs conn.log
sentrix logs sample            # bundled demo log
sentrix demo                   # vulnerable practice server on 127.0.0.1:8000
```

Every command accepts `--json FILE` to export findings. Run `sentrix <command> --help`
for all options.

### Root and scan types

| Scan type | Needs root | Notes |
|---|---|---|
| TCP connect | no | Completes the handshake. Accurate for open TCP ports. |
| SYN | yes | Half-open scan, faster and quieter. Default when root. |
| UDP | yes | Reports ports that answer over UDP. |

```bash
sudo sentrix              # app with SYN / UDP available
sudo sentrix scan 10.0.0.5 --type syn
```

Without root, SYN and UDP requests fall back to TCP connect with a warning. The other
modules never need root.

## Modules

**Network scan.** Open ports, service names, banners, and a high-severity flag on
commonly attacked services (Telnet, FTP, SMB, RDP, Redis, MongoDB, VNC, databases).
Product versions are read from banners and the HTTP `Server` header (OpenSSH, Apache,
nginx, IIS, lighttpd, vsftpd, ProFTPD, Exim, MySQL, …), and each host gets an OS guess
from the reply TTL (root) and banner hints. With `--vulns` (or the switch in the app)
detected versions are checked against the NVD CVE database and the CISA Known Exploited
Vulnerabilities list; vulnerable versions are flagged with their CVE count, top CVSS
score and an update recommendation. Only product names and versions are sent, never the
scanned addresses. Results are cached for 7 days in `~/.cache/sentrix`; set
`NVD_API_KEY` for faster lookups.

**Web checks.** Missing security headers, cookie flags, server version disclosure,
plain HTTP, exposed files such as `/.env` and `/.git/HEAD`, and two light active
probes for reflected XSS and SQL error messages (`--no-probe` to disable).

**Password strength.** Entropy, character variety, keyboard sequences, repeats, the
10,000 most common passwords, and an estimated offline cracking time. The optional
breach lookup uses the Have I Been Pwned range API and sends only the first five
characters of the password's SHA-1 hash.

**Log analysis.** Reads CSV (`timestamp,src_ip,dst_ip,dst_port,bytes`) or Zeek
`conn.log`.

- **Beacons.** Connections are grouped by source, destination and port. A group with
  at least 10 connections whose intervals vary by less than 20% is reported as a
  possible C2 beacon.
- **Data exfiltration.** Sources whose outbound bytes are far above the rest
  (z-score > 3).
- **Port scans.** 20 or more ports contacted within 60 seconds.
- **Night-time activity.** Heavy traffic between 00:00 and 05:00.
- **Unusual ports.** High ports used by a single host.

## Demo walkthrough

1. `sentrix`, then open **Log analysis**, choose **Use sample log**: the embedded beacon
   `10.0.0.23 → 185.199.110.42:443` is reported as critical, along with a port scan,
   an exfiltration host and a connection to port 4444.
2. **Demo server**: start it, then go to **Web checks** and run against the filled-in
   address.
3. **Network scan** against `127.0.0.1`.
4. **Password strength**: compare `123456` with a long random passphrase.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest
```

`scripts/make_sample_log.py` regenerates the bundled sample log.

## Legal

Only scan systems you own or have written permission to test. Unauthorized scanning
may be illegal where you live.

## License

MIT. The common password list comes from
[SecLists](https://github.com/danielmiessler/SecLists) (MIT).
