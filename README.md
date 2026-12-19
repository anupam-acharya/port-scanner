Intern ID : CIS 1227
# Advanced Async Port Scanner

A fast, defensive-security TCP port scanner written in pure Python (standard library only).
Built as **Project 1** of the Codtech Cybersecurity & Ethical Hacking internship.

> **Legal notice:** Scan only systems you own or have written permission to test.
> Unauthorised scanning may be illegal. The tool refuses public IP addresses unless you
> explicitly confirm authorisation with `--authorized`.

![Sample report](docs/report.png)

## Features

- **Async engine (`asyncio`)**: hundreds of simultaneous connections, so 1,000 ports scan in seconds
- **Flexible targets**: single IP, hostname, or CIDR range (up to /24 = 256 hosts)
- **Host discovery** on ranges: skips machines that are down (a refused connection still proves a host is up)
- **Service identification by probing**: recognises SSH, HTTP, FTP, SMTP, POP3 and IMAP by what they say, not only by port number, so a web server on an unusual port is still detected
- **Version extraction** from banners (e.g. `OpenSSH_9.6`, HTTP `Server` header)
- **Risk rating** for each open port (high / medium / low / info) with a plain-English explanation
- **Reports**: console, JSON, text and a self-contained HTML report
- **Safety guard**: public targets need `--authorized`
- **Unit tests** (12) using only `unittest`

## Requirements

- Python 3.9+ (developed on 3.14)
- No external packages

## Usage

```bash
# Scan common ports on your own machine
py port_scanner_v2.py 127.0.0.1

# Ports 1-1024 plus 5432, with service probing and all report formats
py port_scanner_v2.py 127.0.0.1 -p 1-1024,5432 --probe --html report.html --txt scan_report.txt --json scan_report.json

# Scan a home network range (hosts that are down are skipped)
py port_scanner_v2.py 192.168.1.0/24 -p 22,80,443,445 --probe

# Practice target that allows light scanning
py port_scanner_v2.py scanme.nmap.org -p 20-100 --probe
```

(On Linux/macOS use `python3` instead of `py`.)

| Option | Meaning |
|---|---|
| `-p, --ports` | `80`, `22,80,443` or `1-1024` (default: 24 common ports) |
| `-c, --concurrency` | Simultaneous connections (default 500) |
| `--timeout` | Connect timeout in seconds (default 1.0) |
| `--probe` | Identify services and versions by probing |
| `--no-discovery` | Skip host discovery on ranges |
| `--authorized` | Confirm permission to scan a public target |
| `--json / --txt / --html FILE` | Save a report |

## Example result

Scan of `127.0.0.1`, ports 1-1024 and 5432 (Windows 11):

| Port | Service | Risk | Why it matters |
|---|---|---|---|
| 110 | pop3 | medium | POP3 sends mail and passwords unencrypted |
| 135 | msrpc | low | Windows RPC; should not be reachable from the internet |
| 445 | microsoft-ds | medium | SMB is a common attack target; never expose to the internet |
| 5432 | postgresql | medium | Database port; restrict to trusted hosts |

Risk ratings describe exposure on a real network. On localhost they are informational.

### Verifying the results

Scanner output was cross-checked against the operating system with PowerShell:

- **Port 5432:** `Get-NetTCPConnection` showed a real listener owned by the `postgres` process, bound to `0.0.0.0` and `::` (all network interfaces). This matches the scanner's finding and its *medium* rating. Mitigation: bind PostgreSQL to `127.0.0.1` (`listen_addresses` in `postgresql.conf`) if it is only used locally.
- **Port 110:** the scanner reported it open, but the OS showed no listening process. A connect scan cannot tell a real mail server from a local proxy, so this is most likely security software intercepting mail traffic rather than a POP3 server. This is a known limitation of connect scans, and a reminder to verify scanner results instead of trusting them blindly.

## How it works

1. **Parse** the target and ports; expand CIDR ranges; check authorisation.
2. **Discover** live hosts (ranges only) by trying a few common ports.
3. **Connect** to every port using `asyncio.open_connection`, limited by a semaphore so the system is not overloaded.
4. **Probe** open ports: listen for a greeting, and if the service is silent, send an HTTP `HEAD` request.
5. **Identify** the service and version from the response, falling back to a port-name table.
6. **Rate** the risk and write the reports.

## Tests

```bash
py -m unittest -v
```

The tests cover port parsing, target expansion, the authorisation guard, service
identification, and live scans against a local test server.

## Limitations

- TCP connect scan only (no SYN or UDP scanning)
- Services that stay silent show no banner or version
- TLS-wrapped services (HTTPS) are not probed deeply
- Risk ratings are rule-based, not a full vulnerability assessment

## Ideas for future work

- Look up detected versions in the NVD vulnerability database
- TLS certificate inspection
- UDP scanning for common services

## Author

Anupam Acharya, Cybersecurity & Ethical Hacking Intern, Codtech IT Solutions
