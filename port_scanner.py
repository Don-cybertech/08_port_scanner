#!/usr/bin/env python3
"""
Network Port Scanner
====================
A fast, multi-threaded network port scanner supporting TCP connect scans,
UDP scans, service/version detection, OS fingerprinting, single hosts,
IP ranges, and CIDR notation. Outputs colour-coded terminal results and
a dark-themed HTML report.

Author: Egwu Donatus Achema
Usage:
    python port_scanner.py --target 192.168.1.1
    python port_scanner.py --target 192.168.1.0/24 --ports 1-1024
    python port_scanner.py --target 192.168.1.1-254 --ports common --report report.html
    python port_scanner.py --target scanme.nmap.org --ports all --udp --report report.html
"""

import argparse
import ipaddress
import json
import os
import platform
import re
import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Optional

# ── ANSI Colours ───────────────────────────────────────────────────────────────
class C:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BLUE   = "\033[94m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

# ── Common ports and their services ───────────────────────────────────────────
COMMON_PORTS = [
    21, 22, 23, 25, 53, 67, 68, 69, 80, 88, 110, 111, 119, 123,
    135, 137, 138, 139, 143, 161, 162, 179, 194, 389, 443, 445,
    465, 500, 514, 515, 587, 631, 636, 993, 995, 1080, 1194, 1433,
    1521, 1723, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 3306,
    3389, 4444, 5432, 5900, 5901, 6379, 6881, 8080, 8443, 8888,
    9200, 9300, 27017,
]

SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos",
    110: "POP3", 111: "RPC", 119: "NNTP", 123: "NTP", 135: "RPC",
    137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 162: "SNMP-Trap", 179: "BGP", 194: "IRC",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    500: "IKE", 514: "Syslog", 515: "LPD", 587: "SMTP",
    631: "IPP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL", 1521: "Oracle",
    1723: "PPTP", 2049: "NFS", 3306: "MySQL", 3389: "RDP",
    4444: "Metasploit", 5432: "PostgreSQL", 5900: "VNC",
    5901: "VNC-1", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt", 9200: "Elasticsearch",
    9300: "Elasticsearch", 27017: "MongoDB",
}

# Risk levels for services
HIGH_RISK_SERVICES = {21, 23, 135, 137, 138, 139, 445, 1433, 3389, 4444, 5900}
MEDIUM_RISK_SERVICES = {22, 25, 53, 80, 110, 143, 3306, 5432, 6379, 27017}

# OS fingerprint hints based on TTL
TTL_OS_MAP = {
    (0,   64):  "Linux / Unix",
    (65,  128): "Windows",
    (129, 255): "Cisco / Network Device",
}

# Banner grab patterns for version detection
VERSION_PATTERNS = {
    "SSH":    re.compile(rb"SSH-(\S+)"),
    "FTP":    re.compile(rb"220[- ](.{1,60})"),
    "SMTP":   re.compile(rb"220[- ](.{1,60})"),
    "HTTP":   re.compile(rb"Server:\s*(.{1,60})", re.IGNORECASE),
    "MySQL":  re.compile(rb"[\x00-\xff]{4}(.{1,30})\x00"),
}


# ══════════════════════════════════════════════════════════════════════════════
def banner():
    print(f"""{C.CYAN}{C.BOLD}
╔══════════════════════════════════════════════╗
║          Network Port Scanner v1.0           ║
║          Author: Egwu Donatus Achema         ║
╚══════════════════════════════════════════════╝
{C.RESET}""")


# ══════════════════════════════════════════════════════════════════════════════
class PortResult:
    def __init__(self, host: str, port: int, protocol: str,
                 state: str, service: str = "", version: str = "", risk: str = "INFO"):
        self.host     = host
        self.port     = port
        self.protocol = protocol
        self.state    = state
        self.service  = service
        self.version  = version
        self.risk     = risk
        self.ts       = datetime.now().isoformat(timespec="seconds")

    def to_dict(self):
        return vars(self)


# ══════════════════════════════════════════════════════════════════════════════
class TargetParser:
    """Parses single IPs, hostnames, CIDR blocks, and IP ranges."""

    @staticmethod
    def parse(target: str) -> list[str]:
        targets = []

        # CIDR notation
        if "/" in target:
            try:
                net = ipaddress.ip_network(target, strict=False)
                targets = [str(ip) for ip in net.hosts()]
                print(f"{C.CYAN}[*] CIDR {target} → {len(targets)} hosts{C.RESET}")
                return targets
            except ValueError:
                pass

        # IP range e.g. 192.168.1.1-254
        if re.match(r"^\d+\.\d+\.\d+\.\d+-\d+$", target):
            base, end = target.rsplit("-", 1)
            base_parts = base.split(".")
            start_last = int(base_parts[3])
            end_last   = int(end)
            prefix     = ".".join(base_parts[:3])
            targets    = [f"{prefix}.{i}" for i in range(start_last, end_last + 1)]
            print(f"{C.CYAN}[*] Range {target} → {len(targets)} hosts{C.RESET}")
            return targets

        # Hostname or single IP
        try:
            resolved = socket.gethostbyname(target)
            if resolved != target:
                print(f"{C.CYAN}[*] {target} → {resolved}{C.RESET}")
            return [resolved]
        except socket.gaierror:
            print(f"{C.RED}[!] Could not resolve: {target}{C.RESET}")
            return []


# ══════════════════════════════════════════════════════════════════════════════
class PortRangeParser:
    """Parses port range strings like '1-1024', 'common', 'all'."""

    @staticmethod
    def parse(ports_str: str) -> list[int]:
        if ports_str == "common":
            return COMMON_PORTS
        if ports_str == "all":
            return list(range(1, 65536))
        ports = []
        for part in ports_str.split(","):
            part = part.strip()
            if "-" in part:
                start, end = part.split("-", 1)
                ports.extend(range(int(start), int(end) + 1))
            else:
                ports.append(int(part))
        return sorted(set(ports))


# ══════════════════════════════════════════════════════════════════════════════
class BannerGrabber:
    """Grabs service banners for version detection."""

    @staticmethod
    def grab(host: str, port: int, timeout: float = 2.0) -> str:
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                # Send HTTP request for web ports
                if port in (80, 8080, 8888):
                    s.send(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
                elif port in (443, 8443):
                    return ""
                else:
                    s.send(b"\r\n")

                banner = s.recv(1024)

                # Try to extract version
                for service, pattern in VERSION_PATTERNS.items():
                    m = pattern.search(banner)
                    if m:
                        return m.group(1).decode(errors="replace").strip()

                # Return raw banner snippet
                printable = banner[:80].decode(errors="replace").strip()
                return printable[:60] if printable else ""
        except Exception:
            return ""


# ══════════════════════════════════════════════════════════════════════════════
class OSFingerprinter:
    """Estimates OS based on ICMP TTL values."""

    @staticmethod
    def ping_ttl(host: str) -> Optional[int]:
        """Returns TTL from ping response."""
        system = platform.system().lower()
        try:
            if system == "windows":
                cmd = f"ping -n 1 -w 1000 {host}"
                output = os.popen(cmd).read()
                m = re.search(r"TTL=(\d+)", output, re.IGNORECASE)
            else:
                cmd = f"ping -c 1 -W 1 {host}"
                output = os.popen(cmd).read()
                m = re.search(r"ttl=(\d+)", output, re.IGNORECASE)
            return int(m.group(1)) if m else None
        except Exception:
            return None

    @staticmethod
    def guess_os(ttl: Optional[int]) -> str:
        if ttl is None:
            return "Unknown"
        for (low, high), os_name in TTL_OS_MAP.items():
            if low <= ttl <= high:
                return os_name
        return "Unknown"


# ══════════════════════════════════════════════════════════════════════════════
class TCPScanner:
    """Performs TCP connect scans."""

    def __init__(self, timeout: float = 1.0, grab_banners: bool = True):
        self.timeout      = timeout
        self.grab_banners = grab_banners
        self._lock        = threading.Lock()

    def scan_port(self, host: str, port: int) -> Optional[PortResult]:
        try:
            with socket.create_connection((host, port), timeout=self.timeout):
                service = SERVICE_MAP.get(port, "Unknown")
                version = ""
                if self.grab_banners:
                    version = BannerGrabber.grab(host, port, self.timeout)

                risk = "INFO"
                if port in HIGH_RISK_SERVICES:
                    risk = "HIGH"
                elif port in MEDIUM_RISK_SERVICES:
                    risk = "MEDIUM"

                return PortResult(host, port, "TCP", "OPEN", service, version, risk)
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None

    def scan_host(self, host: str, ports: list[int],
                  threads: int = 100) -> list[PortResult]:
        results = []
        with ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {ex.submit(self.scan_port, host, p): p for p in ports}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    with self._lock:
                        results.append(result)
        return sorted(results, key=lambda r: r.port)


# ══════════════════════════════════════════════════════════════════════════════
class UDPScanner:
    """Performs UDP scans (best-effort — UDP is stateless)."""

    def __init__(self, timeout: float = 2.0):
        self.timeout = timeout

    def scan_port(self, host: str, port: int) -> Optional[PortResult]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(self.timeout)
                s.sendto(b"\x00" * 8, (host, port))
                try:
                    s.recvfrom(1024)
                    service = SERVICE_MAP.get(port, "Unknown")
                    return PortResult(host, port, "UDP", "OPEN|FILTERED",
                                      service, "", "MEDIUM")
                except socket.timeout:
                    return PortResult(host, port, "UDP", "OPEN|FILTERED",
                                      SERVICE_MAP.get(port, "Unknown"), "", "INFO")
        except PermissionError:
            return None
        except Exception:
            return None

    def scan_host(self, host: str, ports: list[int],
                  threads: int = 50) -> list[PortResult]:
        results = []
        lock = threading.Lock()
        with ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {ex.submit(self.scan_port, host, p): p for p in ports}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    with lock:
                        results.append(result)
        return sorted(results, key=lambda r: r.port)


# ══════════════════════════════════════════════════════════════════════════════
class ScanOrchestrator:
    """Orchestrates scans across multiple hosts."""

    def __init__(self, args):
        self.args    = args
        self.results: list[PortResult] = []
        self.os_info: dict = {}

    def _print_result(self, r: PortResult):
        colours = {"HIGH": C.RED, "MEDIUM": C.YELLOW, "INFO": C.GREEN}
        colour  = colours.get(r.risk, C.RESET)
        version = f"  {r.version}" if r.version else ""
        print(f"  {colour}{r.port:<7}{r.protocol:<6}{r.state:<18}"
              f"{r.service:<15}{version}{C.RESET}")

    def run(self):
        targets = TargetParser.parse(self.args.target)
        if not targets:
            print(f"{C.RED}[!] No valid targets found.{C.RESET}")
            return

        ports = PortRangeParser.parse(self.args.ports)
        tcp_scanner = TCPScanner(
            timeout=self.args.timeout,
            grab_banners=not self.args.no_banners
        )
        udp_scanner = UDPScanner(timeout=self.args.timeout)
        os_fp = OSFingerprinter()

        total_hosts = len(targets)

        for i, host in enumerate(targets, 1):
            print(f"\n{C.BOLD}{C.CYAN}[{i}/{total_hosts}] Scanning: {host}{C.RESET}")
            print(f"  {'PORT':<7}{'PROTO':<6}{'STATE':<18}{'SERVICE':<15}VERSION")
            print(f"  {'─'*65}")

            # OS Fingerprint
            if self.args.os:
                ttl = os_fp.ping_ttl(host)
                os_guess = os_fp.guess_os(ttl)
                self.os_info[host] = {"ttl": ttl, "os_guess": os_guess}
                print(f"  {C.BLUE}[OS] TTL={ttl} → {os_guess}{C.RESET}")

            # TCP Scan
            tcp_results = tcp_scanner.scan_host(host, ports, self.args.threads)
            for r in tcp_results:
                self._print_result(r)
            self.results.extend(tcp_results)

            # UDP Scan
            if self.args.udp:
                udp_ports = COMMON_PORTS[:20]  # UDP scan top 20 common ports
                udp_results = udp_scanner.scan_host(host, udp_ports, 30)
                for r in udp_results:
                    self._print_result(r)
                self.results.extend(udp_results)

            open_count = len([r for r in tcp_results if r.state == "OPEN"])
            print(f"\n  {C.GREEN}[+] {open_count} open port(s) found on {host}{C.RESET}")

        # Summary
        total_open = len([r for r in self.results if r.state == "OPEN"])
        high_risk  = len([r for r in self.results if r.risk == "HIGH"])
        print(f"\n{C.BOLD}{C.GREEN}[✔] Scan complete — "
              f"{total_open} open ports | "
              f"{high_risk} high-risk | "
              f"{len(targets)} host(s) scanned{C.RESET}")


# ══════════════════════════════════════════════════════════════════════════════
class ReportGenerator:
    """Generates a dark-themed HTML scan report."""

    RISK_COLOURS = {
        "HIGH":   "#e74c3c",
        "MEDIUM": "#e67e22",
        "INFO":   "#2ecc71",
    }

    def generate(self, results: list[PortResult], target: str,
                 os_info: dict, path: str, duration: float):

        # Group by host
        hosts: dict = {}
        for r in results:
            hosts.setdefault(r.host, []).append(r)

        host_sections = ""
        for host, ports in hosts.items():
            os_data = os_info.get(host, {})
            os_str  = f"{os_data.get('os_guess', 'Unknown')} (TTL={os_data.get('ttl', 'N/A')})"
            open_ports = [p for p in ports if p.state == "OPEN"]

            rows = ""
            for p in sorted(open_ports, key=lambda x: x.port):
                colour = self.RISK_COLOURS.get(p.risk, "#fff")
                rows += (
                    f"<tr>"
                    f"<td>{p.port}</td>"
                    f"<td>{p.protocol}</td>"
                    f"<td style='color:#2ecc71'>OPEN</td>"
                    f"<td>{p.service}</td>"
                    f"<td style='color:{colour};font-weight:bold'>{p.risk}</td>"
                    f"<td style='font-family:monospace;font-size:.8em'>{p.version[:60]}</td>"
                    f"</tr>\n"
                )

            host_sections += f"""
            <div class='host-card'>
              <div class='host-header'>
                <span class='host-ip'>{host}</span>
                <span class='host-meta'>OS: {os_str} &nbsp;|&nbsp;
                {len(open_ports)} open port(s)</span>
              </div>
              {"<p class='no-ports'>No open ports found.</p>" if not open_ports else f"""
              <table>
                <thead><tr>
                  <th>Port</th><th>Proto</th><th>State</th>
                  <th>Service</th><th>Risk</th><th>Version/Banner</th>
                </tr></thead>
                <tbody>{rows}</tbody>
              </table>"""}
            </div>"""

        # Counts
        total_open = len([r for r in results if r.state == "OPEN"])
        high_risk  = len([r for r in results if r.risk == "HIGH"])
        medium_risk = len([r for r in results if r.risk == "MEDIUM"])

        html = f"""<!DOCTYPE html>
<html lang='en'>
<head>
  <meta charset='utf-8'>
  <title>Port Scan Report</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:monospace;background:#0d1117;color:#c9d1d9;padding:2rem}}
    h1{{color:#58a6ff;margin-bottom:.5rem}}
    .meta{{color:#8b949e;font-size:.85em;margin-bottom:1.5rem}}
    .summary{{display:flex;gap:1rem;flex-wrap:wrap;margin-bottom:2rem}}
    .badge{{border:1px solid;border-radius:8px;padding:.5rem 1.2rem;
            display:flex;flex-direction:column;align-items:center;min-width:100px}}
    .badge span{{font-size:.75em}}
    .badge strong{{font-size:1.6em}}
    .host-card{{background:#161b22;border:1px solid #30363d;
                border-radius:8px;margin-bottom:1.5rem;overflow:hidden}}
    .host-header{{background:#21262d;padding:.8rem 1rem;
                  display:flex;justify-content:space-between;align-items:center}}
    .host-ip{{color:#58a6ff;font-size:1.1em;font-weight:bold}}
    .host-meta{{color:#8b949e;font-size:.85em}}
    table{{width:100%;border-collapse:collapse;font-size:.82em}}
    th{{background:#0d1117;color:#58a6ff;padding:.6rem .8rem;text-align:left}}
    td{{padding:.4rem .8rem;border-bottom:1px solid #21262d;vertical-align:top}}
    tr:hover{{background:#21262d}}
    .no-ports{{padding:1rem;color:#8b949e}}
  </style>
</head>
<body>
  <h1>Network Port Scan Report</h1>
  <div class='meta'>
    Target: {target} &nbsp;|&nbsp;
    Scan Time: {datetime.now().strftime("%Y-%m-%d %H:%M")} &nbsp;|&nbsp;
    Duration: {duration:.1f}s &nbsp;|&nbsp;
    Hosts: {len(hosts)} &nbsp;|&nbsp;
    Open Ports: {total_open}
  </div>

  <div class='summary'>
    <div class='badge' style='border-color:#e74c3c'>
      <span style='color:#e74c3c'>HIGH RISK</span>
      <strong>{high_risk}</strong>
    </div>
    <div class='badge' style='border-color:#e67e22'>
      <span style='color:#e67e22'>MEDIUM RISK</span>
      <strong>{medium_risk}</strong>
    </div>
    <div class='badge' style='border-color:#2ecc71'>
      <span style='color:#2ecc71'>OPEN PORTS</span>
      <strong>{total_open}</strong>
    </div>
    <div class='badge' style='border-color:#58a6ff'>
      <span style='color:#58a6ff'>HOSTS</span>
      <strong>{len(hosts)}</strong>
    </div>
  </div>

  {host_sections}
</body>
</html>"""

        Path(path).write_text(html, encoding="utf-8")
        print(f"{C.GREEN}[+] Report saved → {path}{C.RESET}")


# ══════════════════════════════════════════════════════════════════════════════
def parse_args():
    p = argparse.ArgumentParser(
        description="Network Port Scanner — TCP, UDP, Service Detection, OS Fingerprinting"
    )
    p.add_argument("--target",     required=True,
                   help="Target: IP, hostname, CIDR (192.168.1.0/24), or range (192.168.1.1-254)")
    p.add_argument("--ports",      default="common",
                   help="Ports: 'common', 'all', '1-1024', or '22,80,443' (default: common)")
    p.add_argument("--threads",    type=int, default=100,
                   help="Number of threads (default: 100)")
    p.add_argument("--timeout",    type=float, default=1.0,
                   help="Socket timeout in seconds (default: 1.0)")
    p.add_argument("--udp",        action="store_true",
                   help="Enable UDP scanning")
    p.add_argument("--os",         action="store_true",
                   help="Enable OS fingerprinting via TTL")
    p.add_argument("--no-banners", action="store_true",
                   help="Disable banner grabbing (faster scan)")
    p.add_argument("--report",     metavar="HTML",
                   help="Save HTML report to this file")
    return p.parse_args()


# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    args = parse_args()
    banner()

    start = time.time()
    orchestrator = ScanOrchestrator(args)
    orchestrator.run()
    duration = time.time() - start

    if args.report:
        ReportGenerator().generate(
            orchestrator.results,
            args.target,
            orchestrator.os_info,
            args.report,
            duration
        )
    else:
        print(f"{C.YELLOW}[!] Tip: Add --report report.html to save a full HTML report.{C.RESET}")
