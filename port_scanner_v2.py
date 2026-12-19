#!/usr/bin/env python3
"""
Advanced Async Port Scanner (v2)
================================
Defensive security tool - Cybersecurity internship, Project 1.

Features
  * asyncio engine: hundreds of connections at once
  * targets: single IP, hostname, or CIDR range (max /24 = 256 hosts)
  * host discovery for ranges (skips hosts that are down)
  * service identification by probing (not just by port number)
  * version extraction from banners (SSH, HTTP Server header, ...)
  * risk rating per open port (feeds Project 4's dashboard)
  * reports: console, JSON, text, self-contained HTML
  * safety: refuses public targets unless you confirm authorisation

LEGAL: scan only systems you own or have written permission to test.

Examples
  py port_scanner_v2.py 127.0.0.1
  py port_scanner_v2.py 127.0.0.1 -p 1-1024 --probe --html report.html
  py port_scanner_v2.py 192.168.1.0/24 -p 22,80,443,445 --probe --json out.json
  py port_scanner_v2.py scanme.nmap.org -p 20-100 --probe
"""

import argparse
import asyncio
import html
import ipaddress
import json
import re
import socket
import sys
import time
from datetime import datetime

__version__ = "2.0"

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1723, 3306, 3389, 5432, 5900, 8000, 8080, 8443,
]

# Windows' built-in service list misses many names, so we keep our own.
SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    443: "https", 445: "microsoft-ds", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1723: "pptp", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 5900: "vnc", 8000: "http-alt", 8080: "http-alt",
    8443: "https-alt",
}

# port -> (risk level, explanation). Risk describes exposure on a real network.
RISK = {
    21: ("medium", "FTP sends credentials in clear text"),
    23: ("high", "Telnet is unencrypted and obsolete; use SSH"),
    110: ("medium", "POP3 sends mail and passwords unencrypted"),
    135: ("low", "Windows RPC; should not be reachable from the internet"),
    139: ("medium", "NetBIOS exposes Windows network information"),
    445: ("medium", "SMB is a common attack target; never expose to the internet"),
    1433: ("medium", "Database port; restrict to trusted hosts"),
    3306: ("medium", "Database port; restrict to trusted hosts"),
    3389: ("medium", "RDP is heavily brute-forced; use VPN and strong auth"),
    5432: ("medium", "Database port; restrict to trusted hosts"),
    5900: ("high", "VNC often has weak or no authentication"),
}
RISK_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

DISCOVERY_PORTS = [80, 443, 22, 445, 135, 3389]
SAFE_PUBLIC_HOSTS = {"scanme.nmap.org"}  # explicitly allows light scanning
MAX_HOSTS = 256


# ---------------------------------------------------------------- parsing
def parse_ports(spec: str) -> list[int]:
    """'22,80,100-200' -> sorted unique ports."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            if a > b:
                a, b = b, a
            ports.update(range(a, b + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Port(s) out of range 1-65535: {bad[:5]}")
    return sorted(ports)


def expand_targets(spec: str) -> list[tuple[str, str]]:
    """Return [(label, ip), ...] for an IP, CIDR range or hostname."""
    try:
        net = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        try:
            return [(spec, socket.gethostbyname(spec))]
        except socket.gaierror:
            raise ValueError(f"cannot resolve '{spec}'")
    if net.num_addresses > MAX_HOSTS:
        raise ValueError(f"range too large ({net.num_addresses} addresses); max is {MAX_HOSTS} (/24)")
    if net.num_addresses == 1:
        ip = str(net.network_address)
        return [(ip, ip)]
    return [(str(h), str(h)) for h in net.hosts()]


def is_authorised(label: str, ip: str, confirmed: bool) -> bool:
    """Private/loopback targets are fine; public ones need --authorized."""
    addr = ipaddress.ip_address(ip)
    if addr.is_private or addr.is_loopback:
        return True
    return confirmed or label.lower() in SAFE_PUBLIC_HOSTS


# ------------------------------------------------------ service detection
def _lookup(port: int) -> str:
    if port in SERVICE_NAMES:
        return SERVICE_NAMES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def identify_service(port: int, text: str) -> tuple[str, str]:
    """Decide the service and version from what it said, falling back to the port number."""
    first = text.splitlines()[0].strip() if text else ""
    m = re.match(r"SSH-\d\.\d-(\S+)", first)
    if m:
        return "ssh", m.group(1)
    if first.startswith("HTTP/"):
        sm = re.search(r"^Server:\s*(.+)$", text, re.I | re.M)
        return "http", sm.group(1).strip()[:60] if sm else ""
    if first.startswith("220") and re.search(r"ftp", first, re.I):
        return "ftp", first[4:70]
    if first.startswith("220") and re.search(r"smtp", first, re.I):
        return "smtp", first[4:70]
    if first.startswith("+OK"):
        return "pop3", ""
    if first.startswith("* OK") and re.search(r"imap", first, re.I):
        return "imap", ""
    return _lookup(port), ""


def rate_risk(port: int) -> tuple[str, str]:
    return RISK.get(port, ("info", ""))


async def probe_service(reader, writer) -> str:
    """Listen for a greeting; if silent, poke with an HTTP request."""
    try:
        data = await asyncio.wait_for(reader.read(512), 0.6)
    except asyncio.TimeoutError:
        data = b""
    if not data:
        writer.write(b"HEAD / HTTP/1.0\r\nHost: scan\r\n\r\n")
        await writer.drain()
        try:
            data = await asyncio.wait_for(reader.read(512), 0.8)
        except asyncio.TimeoutError:
            data = b""
    return data.decode("utf-8", errors="ignore")


# ---------------------------------------------------------------- scanning
async def scan_port(ip: str, port: int, timeout: float, sem: asyncio.Semaphore, probe: bool):
    async with sem:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        except (OSError, asyncio.TimeoutError):
            return None
        text = ""
        if probe:
            try:
                text = await probe_service(reader, writer)
            except (OSError, asyncio.TimeoutError):
                pass
        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass

    service, version = identify_service(port, text)
    risk, note = rate_risk(port)
    first = text.splitlines()[0] if text else ""
    banner = "".join(c for c in first if c.isprintable())[:100]
    return {"port": port, "service": service, "version": version,
            "banner": banner, "risk": risk, "note": note}


async def host_is_up(ip: str, timeout: float) -> bool:
    """A refused connection still proves the host is alive."""
    for port in DISCOVERY_PORTS:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
            w.close()
            return True
        except ConnectionRefusedError:
            return True
        except (OSError, asyncio.TimeoutError):
            continue
    return False


async def scan_host(label, ip, ports, timeout, concurrency, probe):
    sem = asyncio.Semaphore(concurrency)
    results = await asyncio.gather(*(scan_port(ip, p, timeout, sem, probe) for p in ports))
    open_ports = sorted((r for r in results if r), key=lambda r: r["port"])
    return {"host": label, "ip": ip, "up": True, "open_ports": open_ports}


async def run_scan(targets, ports, timeout, concurrency, probe, discover):
    hosts = []
    if discover and len(targets) > 1:
        print(f"Host discovery on {len(targets)} addresses...")
        flags = await asyncio.gather(*(host_is_up(ip, min(timeout, 0.7)) for _, ip in targets))
        alive = [t for t, up in zip(targets, flags) if up]
        print(f"  {len(alive)} host(s) up\n")
    else:
        alive = targets
    for label, ip in alive:
        print(f"Scanning {label} ({ip}) ...")
        h = await scan_host(label, ip, ports, timeout, concurrency, probe)
        for p in h["open_ports"]:
            ver = f" {p['version']}" if p["version"] else ""
            print(f"  [OPEN] {p['port']:>5}/tcp  {p['service']:<12}{ver:<28} risk={p['risk']}")
        if not h["open_ports"]:
            print("  no open ports found")
        hosts.append(h)
    return hosts


# ----------------------------------------------------------------- reports
def summarise(hosts):
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    total = 0
    for h in hosts:
        for p in h["open_ports"]:
            counts[p["risk"]] += 1
            total += 1
    return {"hosts_scanned": len(hosts), "open_ports": total, "by_risk": counts}


HTML_CSS = """
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f1f5f9;color:#0f172a}
.wrap{max-width:980px;margin:0 auto;padding:24px}
h1{margin:0 0 4px;color:#3730a3} .sub{color:#64748b;margin-bottom:20px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}
.card{background:#fff;border-radius:10px;padding:14px 18px;min-width:120px;box-shadow:0 1px 3px #0001}
.card b{display:block;font-size:26px}
section{background:#fff;border-radius:10px;padding:16px;margin-bottom:16px;box-shadow:0 1px 3px #0001}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:8px;border-bottom:1px solid #e2e8f0;vertical-align:top}
th{background:#eef2ff} .m{font-family:Consolas,monospace;font-size:12px;color:#475569}
.b{padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff}
.high{background:#dc2626}.medium{background:#d97706}.low{background:#2563eb}.info{background:#64748b}
.foot{color:#64748b;font-size:12px;margin-top:12px}
"""


def build_html(report: dict) -> str:
    esc = html.escape
    s = report["summary"]
    cards = "".join(
        f"<div class='card'><b>{v}</b>{esc(k)}</div>"
        for k, v in [("hosts scanned", s["hosts_scanned"]), ("open ports", s["open_ports"]),
                     ("high risk", s["by_risk"]["high"]), ("medium risk", s["by_risk"]["medium"])]
    )
    sections = ""
    for h in report["hosts"]:
        ports = sorted(h["open_ports"], key=lambda p: (RISK_ORDER[p["risk"]], p["port"]))
        rows = "".join(
            f"<tr><td>{p['port']}</td><td>{esc(p['service'])}</td><td>{esc(p['version'])}</td>"
            f"<td><span class='b {p['risk']}'>{p['risk']}</span></td><td>{esc(p['note'])}</td>"
            f"<td class='m'>{esc(p['banner'])}</td></tr>"
            for p in ports
        ) or "<tr><td colspan='6'>No open ports found</td></tr>"
        sections += (f"<section><h3>{esc(h['host'])} <span class='m'>({esc(h['ip'])})</span></h3>"
                     "<table><tr><th>Port</th><th>Service</th><th>Version</th><th>Risk</th>"
                     f"<th>Why it matters</th><th>Banner</th></tr>{rows}</table></section>")
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Port Scan Report</title>"
        f"<style>{HTML_CSS}</style></head><body><div class='wrap'>"
        "<h1>Port Scan Report</h1>"
        f"<div class='sub'>Started {esc(report['started'])} &middot; duration {report['duration_s']}s "
        f"&middot; {report['ports_scanned']} ports per host</div>"
        f"<div class='cards'>{cards}</div>{sections}"
        "<div class='foot'>Risk ratings describe exposure on a real network. On localhost they are "
        "informational. Generated by port_scanner_v2.py &mdash; scan only systems you are authorised to test."
        "</div></div></body></html>"
    )


def build_text(report: dict) -> str:
    lines = [f"PORT SCAN REPORT   started {report['started']}   duration {report['duration_s']}s", ""]
    for h in report["hosts"]:
        lines.append(f"Host: {h['host']} ({h['ip']})")
        lines.append(f"{'PORT':<8}{'SERVICE':<14}{'VERSION':<28}{'RISK':<8}NOTE")
        for p in h["open_ports"]:
            lines.append(f"{p['port']:<8}{p['service']:<14}{p['version'][:26]:<28}{p['risk']:<8}{p['note']}")
        if not h["open_ports"]:
            lines.append("No open ports found.")
        lines.append("")
    s = report["summary"]
    lines.append(f"Summary: {s['open_ports']} open port(s) on {s['hosts_scanned']} host(s); by risk {s['by_risk']}")
    return "\n".join(lines)


def write_file(path: str, content: str, label: str):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"{label} report saved to {path}")


# -------------------------------------------------------------------- main
def main(argv=None):
    ap = argparse.ArgumentParser(description="Advanced async TCP port scanner (defensive use only)")
    ap.add_argument("target", help="IP, hostname or CIDR range (e.g. 192.168.1.0/24)")
    ap.add_argument("-p", "--ports", help="e.g. 80 | 22,80,443 | 1-1024 (default: common ports)")
    ap.add_argument("-c", "--concurrency", type=int, default=500, help="simultaneous connections (default 500)")
    ap.add_argument("--timeout", type=float, default=1.0, help="connect timeout in seconds (default 1.0)")
    ap.add_argument("--probe", action="store_true", help="identify services and versions by probing")
    ap.add_argument("--no-discovery", action="store_true", help="skip host discovery on ranges")
    ap.add_argument("--authorized", action="store_true",
                    help="confirm you have permission to scan a public target")
    ap.add_argument("--json", metavar="FILE")
    ap.add_argument("--txt", metavar="FILE")
    ap.add_argument("--html", metavar="FILE")
    args = ap.parse_args(argv)

    try:
        ports = parse_ports(args.ports) if args.ports else TOP_PORTS
        targets = expand_targets(args.target)
    except ValueError as e:
        ap.error(str(e))

    for label, ip in targets:
        if not is_authorised(label, ip, args.authorized):
            sys.exit(f"Refusing to scan public address {ip}. Only scan systems you are authorised "
                     "to test, then add --authorized to confirm.")

    print(f"\nPort Scanner v{__version__} | {len(targets)} target(s) | {len(ports)} ports | "
          f"concurrency {args.concurrency} | timeout {args.timeout}s")
    print("Reminder: scan only systems you are authorised to test.\n")

    started = datetime.now()
    t0 = time.perf_counter()
    try:
        hosts = asyncio.run(run_scan(targets, ports, args.timeout, args.concurrency,
                                     args.probe, not args.no_discovery))
    except KeyboardInterrupt:
        sys.exit("\nScan cancelled.")
    duration = round(time.perf_counter() - t0, 2)

    report = {
        "tool": "port_scanner_v2", "version": __version__,
        "started": started.strftime("%Y-%m-%d %H:%M:%S"),
        "duration_s": duration, "ports_scanned": len(ports),
        "hosts": hosts, "summary": summarise(hosts),
    }
    s = report["summary"]
    print(f"\nDone in {duration}s: {s['open_ports']} open port(s) on {s['hosts_scanned']} host(s). "
          f"Risk: {s['by_risk']}")

    if args.json:
        write_file(args.json, json.dumps(report, indent=2), "JSON")
    if args.txt:
        write_file(args.txt, build_text(report), "Text")
    if args.html:
        write_file(args.html, build_html(report), "HTML")


if __name__ == "__main__":
    main()
