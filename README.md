# Network Threat Detection for SOC

From packet-level fundamentals to detection engineering, ending with **PCAP SOAR**: a tool that turns a packet capture into ranked, explained findings and firewall actions.

![Domain](https://img.shields.io/badge/Domain-Blue%20Team%20%7C%20SOC-1f6feb) ![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-d73a4a) ![Tools](https://img.shields.io/badge/Tools-Wireshark%20%7C%20Zeek%20%7C%20Suricata%20%7C%20Ollama-6f42c1)

## Contents

1. [Project in Short](#1-project-in-short)
2. [Repository Structure](#2-repository-structure)
3. [Week 4: PCAP SOAR](#3-week-4-pcap-soar)
4. [Weeks 1 to 3](#4-weeks-1-to-3)
5. [Project Status](#5-project-status)
6. [Ethics and Author](#6-ethics-and-author)

---

## 1. Project in Short

An attacker's reconnaissance, command-and-control (C2) and data exfiltration always leave traces in network traffic. This project follows a SOC analyst investigating a suspected compromise using **network evidence only**:

> **Capture → Analyze → Detect → Map to ATT&CK → Automate with PCAP SOAR → Report**

Everything runs in an isolated, host-only lab (Kali attacker, Ubuntu/Windows victim, sensor VM with Wireshark, Zeek and Suricata).

## 2. Repository Structure

```
network-threat-detection-soc/
├── README.md
├── evidence-log.md              # Chain of custody: PCAP, SHA-256, source, date
│
├── week1-foundations/           # Baseline traffic
├── week2-analysis/              # Protocol analysis, Zeek/Suricata logs, findings, IOCs
├── week3-detection/             # Nmap scans, malicious PCAP analysis, detection scripts
│
├── week4-ai-triage/
│   └── pcap soar_v3.0.0/        # PCAP SOAR: the final project (see section 3)
│
└── final-report/
    ├── documentation.pdf
    └── presentation.pdf
```

## 3. Week 4: PCAP SOAR

**PCAP SOAR** takes a packet capture and returns what happened, how bad it is and what to block. Upload a capture in the web console and it:

1. **Runs the engines**: Zeek logs and Suricata alerts.
2. **Finds behaviours**: scans, beaconing, exfiltration, brute force, DNS tunneling, DGA domains, web attacks and executable downloads.
3. **Checks reputation**: VirusTotal plus offline abuse.ch feeds (Feodo Tracker, URLhaus).
4. **Scores and decides**: each address gets a score from 0 to 100 and one action.
5. **Tells the story**: one time-ordered attack chain per infected host, with file hashes and containment steps.
6. **Responds safely**: firewall scripts that are dry-run by default and need a person's confirmation.

A small local AI model (Ollama) adds readable summaries, but it never decides anything, and every sentence it writes is checked against the evidence.

### How a score becomes an action

| Score | Action | Meaning |
| - | - | - |
| 70 or more (public address) | **BLOCK** | Block in the firewall after confirmation |
| Internal host, or a host with 3 or more attack phases | **INVESTIGATE** | Never auto-blocked |
| 40 to 69 | **MONITOR** | Keep on the watchlist |
| Below 40 | **LOG** | Record only |

### What is in the folder

```
pcap soar_v3.0.0/
├── app.py                  # Web console (Streamlit, 8 pages)
├── soar_engine.py          # Detection, scoring, correlation, response
├── pcap-anomaly.rules      # 107 custom Suricata rules
├── selftest.py             # Regression tests with synthetic captures
├── install.sh              # Installer for Kali Linux
└── readme.md               # Full documentation
```

### Run it

```bash
./install.sh                       # one-time setup
sudo apt install zeek suricata     # at least one engine
ollama pull qwen2.5:3b             # optional: local AI summaries
soar-gui                           # opens http://127.0.0.1:8501
```

Optional keys, exported before `soar-gui`: `VT_API_KEY` (VirusTotal) and `ABUSECH_AUTH_KEY` (URLhaus). Test the engine without any tools installed with `python3 selftest.py`.

### Why it is safe

- Runs as a normal user. Only `iptables` is allowed through `sudo`.
- All blocks go into one dedicated chain, `SOAR_BLOCK`, and can be rolled back in one step.
- Internal hosts and protected addresses (DNS resolvers, gateway) are never blocked.
- The AI is advisory only, and it runs locally so no capture data leaves the machine.

Full details are in `final-report/documentation.pdf`.

## 4. Weeks 1 to 3

| Week | Focus | Result |
| - | - | - |
| 1 | Network foundations | Baseline of normal traffic |
| 2 | Protocol analysis | Findings, alert review, IOC list |
| 3 | Recon, C2 and exfiltration | Nmap scan detection, malicious PCAP analysis, Python detectors, custom Suricata rules |

Techniques covered (MITRE ATT&CK): T1595 Active Scanning, T1046 Service Discovery, T1071.001 / T1071.004 C2 over web and DNS, T1568.002 DGA, T1041 and T1048 Exfiltration, T1505.003 Web Shell.

## 5. Project Status

| Week | Focus | Done |
| - | - | :-: |
| 1 | Network foundations and traffic capture | ✅ |
| 2 | Protocol analysis and anomaly identification | ✅ |
| 3 | Recon, C2 and exfiltration detection | ✅ |
| 4 | AI-assisted triage and PCAP SOAR | ✅ |

## 6. Ethics and Author

- All attack activity ran in an isolated lab I own and control.
- Captures are hashed (SHA-256) in `evidence-log.md`, credited to their sources and cleaned of personal data. No live malware is distributed.
- For defensive and educational use only.

**Author:** Teamxdepi
