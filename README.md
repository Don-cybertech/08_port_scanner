# 🔌 Network Port Scanner — Python-Based Multi-threaded Network Reconnaissance Tool

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)
![stdlib](https://img.shields.io/badge/Dependencies-stdlib%20only-brightgreen?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Category](https://img.shields.io/badge/Category-Cybersecurity-red?style=flat-square)

> A fast, multi-threaded Python network port scanner supporting TCP connect scans, UDP scans, service/version detection via banner grabbing, and OS fingerprinting via TTL analysis. Supports single hosts, hostnames, IP ranges, and CIDR blocks — with colour-coded terminal output and a dark-themed HTML report.

---

## Screenshot

![Network Port Scanner Report](report_screenshot.png)

---

## 📌 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [How It Works](#how-it-works)
- [Installation](#installation)
- [Usage](#usage)
- [Sample Output](#sample-output)
- [HTML Report](#html-report)
- [Project Structure](#project-structure)
- [Legal Disclaimer](#legal-disclaimer)
- [Skills Demonstrated](#skills-demonstrated)
- [Future Improvements](#future-improvements)
- [Author](#author)

---

## Overview

Network Port Scanner is a Python-based reconnaissance tool inspired by Nmap. It discovers open ports on target hosts, identifies running services, grabs version banners, and estimates the operating system — all using only the Python standard library.

It supports four target types:
- **Single IP** — `192.168.1.1`
- **Hostname** — `scanme.nmap.org`
- **IP Range** — `192.168.1.1-254`
- **CIDR Block** — `192.168.1.0/24`

---

## Features

| Feature | Detail |
|---|---|
| ⚡ TCP Connect Scan | Multi-threaded TCP scanning with up to 100 concurrent threads |
| 📡 UDP Scan | Best-effort UDP scanning of top common ports |
| 🏷️ Banner Grabbing | Extracts service versions from SSH, FTP, HTTP, SMTP, MySQL responses |
| 🖥️ OS Fingerprinting | Estimates OS (Linux/Windows/Cisco) from ICMP TTL values |
| 🎯 Flexible Targets | Single IP, hostname, CIDR block, or IP range |
| 🔴 Risk Flagging | Ports rated HIGH / MEDIUM / INFO based on security risk |
| 📊 HTML Report | Dark-themed report with per-host cards and severity badges |
| 🎨 Colour Terminal | Real-time colour-coded terminal output |
| ⏱️ Configurable | Adjustable threads, timeout, and port ranges |
| 📦 Zero Dependencies | Built entirely on the Python standard library |

---

## How It Works

```
┌─────────────────┐
│  Target Input    │  IP / Hostname / CIDR / Range
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  TargetParser    │  Resolves hostnames, expands CIDR/ranges
└────────┬────────┘
         │ list of IPs
         ▼
┌────────────────────────────────────┐
│         ScanOrchestrator           │
│  ┌─────────────┐ ┌──────────────┐  │
│  │  TCPScanner  │ │  UDPScanner  │  │
│  │ (threaded)   │ │  (threaded)  │  │
│  └──────┬──────┘ └──────┬───────┘  │
│         │               │          │
│  ┌──────▼──────┐        │          │
│  │BannerGrabber│        │          │
│  │(version det)│        │          │
│  └──────┬──────┘        │          │
│         │               │          │
│  ┌──────▼───────────────▼───────┐  │
│  │      OSFingerprinter          │  │
│  │   (TTL → OS guess)            │  │
│  └──────────────────────────────┘  │
└────────────────┬───────────────────┘
                 │ PortResult objects
                 ▼
        ┌─────────────────┐
        │ ReportGenerator  │  Dark-themed HTML report
        └─────────────────┘
```

### Components

| Class | Responsibility |
|---|---|
| `TargetParser` | Resolves hostnames, expands CIDR blocks and IP ranges |
| `PortRangeParser` | Parses port ranges (`common`, `all`, `1-1024`, `22,80,443`) |
| `TCPScanner` | Multi-threaded TCP connect scanner |
| `UDPScanner` | Multi-threaded UDP scanner |
| `BannerGrabber` | Connects to open ports and extracts service version banners |
| `OSFingerprinter` | Pings the target and guesses OS from TTL value |
| `ScanOrchestrator` | Coordinates all modules across multiple hosts |
| `ReportGenerator` | Generates the HTML report with per-host cards |

---

## Installation

No third-party packages required. Runs on the **Python standard library only**.

```bash
# 1. Clone the repository
git clone https://github.com/Don-cybertech/08_port_scanner.git
cd 08_port_scanner

# 2. Confirm Python version (3.8+ required)
python3 --version

# 3. Run directly — no pip install needed
python3 port_scanner.py --help
```

---

## Usage

### Scan a single host with common ports
```bash
python3 port_scanner.py --target scanme.nmap.org --ports common
```

### Scan with OS fingerprinting and HTML report
```bash
python3 port_scanner.py --target scanme.nmap.org --ports common --os --report report.html
```

### Scan a specific port range
```bash
python3 port_scanner.py --target 192.168.1.1 --ports 1-1024 --report report.html
```

### Scan an entire subnet
```bash
python3 port_scanner.py --target 192.168.1.0/24 --ports common --report report.html
```

### Scan an IP range with UDP enabled
```bash
python3 port_scanner.py --target 192.168.1.1-10 --ports common --udp --os --report report.html
```

### Fast scan (no banners, more threads)
```bash
python3 port_scanner.py --target 192.168.1.1 --ports all --threads 200 --no-banners
```

### CLI Reference

| Argument | Description | Default |
|---|---|---|
| `--target` | Target IP, hostname, CIDR, or range (required) | — |
| `--ports` | `common`, `all`, `1-1024`, or `22,80,443` | `common` |
| `--threads` | Number of concurrent threads | `100` |
| `--timeout` | Socket timeout in seconds | `1.0` |
| `--udp` | Enable UDP scanning | off |
| `--os` | Enable OS fingerprinting via TTL | off |
| `--no-banners` | Disable banner grabbing for faster scans | off |
| `--report HTML` | Save HTML report to this file | None |

---

## Sample Output

```
╔══════════════════════════════════════════════╗
║          Network Port Scanner v1.0           ║
║          Author: Egwu Donatus Achema         ║
╚══════════════════════════════════════════════╝

[*] scanme.nmap.org → 45.33.32.156

[1/1] Scanning: 45.33.32.156
  PORT    PROTO  STATE   SERVICE        VERSION
  ─────────────────────────────────────────────
  [OS] TTL=42 → Linux / Unix
  22      TCP    OPEN    SSH            2.0-OpenSSH_6.6.1p1
  80      TCP    OPEN    HTTP           Apache/2.4.7 (Ubuntu)
  587     TCP    OPEN    SMTP

  [+] 3 open port(s) found on 45.33.32.156

[✔] Scan complete — 3 open ports | 0 high-risk | 1 host(s) scanned
[+] Report saved → report.html
```

### Risk Levels

| Risk | Colour | Examples |
|---|---|---|
| HIGH | Red | RDP (3389), SMB (445), Telnet (23), Metasploit (4444) |
| MEDIUM | Yellow | SSH (22), HTTP (80), MySQL (3306), Redis (6379) |
| INFO | Green | SMTP (587), NTP (123), other open ports |

---

## HTML Report

The HTML report includes:
- Severity badge summary (HIGH / MEDIUM / OPEN PORTS / HOSTS)
- Per-host cards showing OS fingerprint and open port count
- Colour-coded findings table with port, protocol, state, service, risk, and version
- Scan metadata: target, time, duration, and host count

---

## Project Structure

```
08_port_scanner/
├── port_scanner.py        # Entire scanner (single file)
├── report.html            # HTML report (generated on demand)
├── report_screenshot.png  # Screenshot of the HTML report
└── README.md
```

---

## Legal Disclaimer

> WARNING: This tool is for authorised network testing and educational
> purposes only. Only scan networks and hosts you own or have explicit
> written permission to test. Unauthorised port scanning may be illegal
> in your jurisdiction.
>
> The target used during development (scanme.nmap.org) is provided
> legally by the Nmap project specifically for scanner testing.

---

## Skills Demonstrated

- **Network Programming** — Raw TCP/UDP socket programming with timeout handling
- **Multi-threading** — `ThreadPoolExecutor` for concurrent port scanning
- **Service Detection** — Banner grabbing and regex-based version extraction
- **OS Fingerprinting** — TTL-based operating system estimation
- **Target Parsing** — CIDR expansion, IP range parsing, and hostname resolution
- **OOP Design** — Eight clean classes with clear separation of responsibilities
- **Report Generation** — Per-host HTML cards with severity-coded findings
- **Standard Library Mastery** — `socket`, `threading`, `concurrent.futures`, `ipaddress`, `argparse`

---

## Future Improvements

- [ ] SYN stealth scan (requires raw sockets / root)
- [ ] NSE-style script scanning
- [ ] CVE lookup for detected service versions
- [ ] Export report to PDF
- [ ] Multithreaded host discovery (ping sweep)
- [ ] JSON and CSV output formats
- [ ] Nmap XML output compatibility

---

## Author

**Egwu Donatus Achema** 

—Cybersecurity Analyst | Python Developer

**GitHub**: [@Don-cybertech](https://github.com/Don-cybertech)

**LinkedIn**: (https://www.linkedin.com/in/egwu-donatus-achema-8a9251378/)

**Gmail**: (donatusachema@gmail.com)

Part of: Cybersecurity Portfolio

> *"Know your network before your attacker does."*

---

## License

This project is licensed under the **MIT License** — free to use, modify, and share with attribution.
