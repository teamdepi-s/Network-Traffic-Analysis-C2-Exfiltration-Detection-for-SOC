# PCAP SOAR Command Center

A standalone Security Orchestration, Automation, and Response (SOAR) web platform built for Kali Linux. It wraps the `soar_engine.py` behavioral and signature detection backend in a real-time Streamlit SOC interface with live subprocess streaming, strict pre-flight API key gating, hybrid Suricata ruleset management, active `iptables` (`SOAR_BLOCK`) containment controls, and T2/T3-style kill-chain correlation across every alert touching a host.

### Kill-chain correlation (what makes this more than a flat alert list)

Every finding now states explicit traffic direction (`internal->external`, `external->internal`, etc.) instead of a bare "X connected to Y." Any file transferred that matches an executable MIME type is captured with its exact **SHA256/SHA1/MD5 hash, filename, size, and direction** straight from Zeek's `files.log`. Most importantly, `soar_engine.py` cross-references *every* incident that touches a given internal host — whether that host acted or was merely targeted — into one chronological **kill-chain timeline** (e.g. `C2 Infrastructure Resolution -> Payload Delivery -> Command & Control -> Exfiltration`), the same correlation a T2/T3 analyst would otherwise build by hand across separate alerts. This appears as its own section in `report.md`/`report.json` (`kill_chains`) and as a dedicated, host-selectable panel in the dashboard.

---

## System Architecture

```text
pcap-soar/
├── app.py                  # Streamlit multi-page SOC console
├── soar_engine.py          # Core NSM/IDS analytics, VT, Ollama, and iptables engine
├── pcap-anomaly.rules      # Default baseline Suricata anomaly ruleset
├── install.sh              # Automated Kali Linux setup and global launcher installer
├── .streamlit/config.toml  # Upload limits, headless server, theme (written by install.sh)
├── rules/                  # Managed Suricata .rules repository
├── uploads/                # Staged user-uploaded .pcap / .pcapng files
└── soar_output/            # Timestamped forensic analysis runs and rollback scripts
```

## Security model

The app and the `soar_engine.py` subprocess it launches run as your **normal
(non-root) user** — never as root. The only privileged action the tool ever
performs is managing a dedicated `SOAR_BLOCK` chain in `iptables`/`ip6tables`.
`install.sh` grants your user passwordless `sudo` for **just those two
binaries**, via a dedicated `/etc/sudoers.d/soar-gui-iptables` drop-in, so the
web server, file uploads, and third-party API calls never run with root
privileges. The System page's firewall-access check reports whether
this is correctly configured.

## Install

```bash
./install.sh
```

Run it as your normal user (it will `sudo` internally only for the sudoers
drop-in and the `/usr/local/bin/soar-gui` launcher). Then install at least one
detection engine:

```bash
sudo apt install zeek suricata
```

Launch the dashboard from any directory:

```bash
soar-gui
```

## Using the console

The console has eight pages in a top navigation bar. The sidebar shows the
active analysis (switch between runs) and live engine status.

| Page | Purpose |
|------|---------|
| **Overview** | Plain-language verdict, key numbers, severity and detection charts, top threats and attack chains |
| **New analysis** | Upload a capture, configure detection / threat intel / AI / response, check readiness, run the 5-stage pipeline live |
| **Threats** | Searchable, filterable table; select a row for evidence, file hashes, network context and an analyst brief; block or unblock with confirmation |
| **Attack chains** | Per-host kill-chain timeline with direction, MITRE IDs and SHA256 of every transferred file |
| **Response** | Live `SOAR_BLOCK` rules, manual block, apply the run's recommended blocks, armed emergency rollback |
| **Telemetry** | Raw Suricata alerts and Zeek logs with filtering and CSV export |
| **Reports** | Run history and downloads (Markdown, JSON, IOC CSV, blocklists, scripts, ZIP) |
| **System** | Engine health, rule validation (`suricata -T`) and rule upload |

Every firewall change opens a confirmation dialog. Firewall behaviour is
dry-run by default.

## Detection quality notes

- **Active Directory aware:** when a private DNS server (the domain controller) answers an `_msdcs` locator query, that domain is treated as the internal AD domain and excluded from DNS-tunnel and NXDOMAIN checks. A private resolver and a NOERROR answer are required, so an attacker's domain cannot whitelist itself.
- **Noise control:** Suricata's own decoder/stream events (SID 22xxxxx) and a handful of generic `ANOM` signatures are capped in weight unless they repeat enough to show a real pattern.
- **Shared CDNs:** Cloudflare address ranges are never auto-blocked (one IP serves thousands of sites); they stay on the watchlist.
- **Host-centric escalation:** an internal host that passes through three or more distinct attack phases is escalated to INVESTIGATE regardless of any single alert's score.
- **AI writes narratives only:** the local model (default `qwen2.5:3b`) gets a compact, sanitized evidence summary and writes a short story, a benign-explanation check and (for chains) a root-cause hypothesis. Output is checked against the prompt data; text containing invented IPs, domains or numbers is discarded. It never decides scores, actions, MITRE IDs or rules; that is deterministic and a small model is unreliable at it.
- **Named-threat signatures:** Emerging Threats rules that name a specific family (MALWARE, TROJAN, CNC, EXPLOIT, and REMOTE_ACCESS check-ins such as NetSupport) score 80+ on their own, so a known RAT is still BLOCK / INVESTIGATE when VirusTotal is off. An internal host that talked to a block-worthy entity is escalated to INVESTIGATE.
- **VirusTotal:** enable it for the best scores; without it, only signature, behaviour and kill-chain evidence is used.
- **Offline threat feeds:** System > Update threat feeds downloads the abuse.ch Feodo Tracker (botnet C2 IPs) and URLhaus (malware hosts) lists. Any contacted address or queried name on those lists becomes a finding even if no Suricata rule fired. Feodo uses the extended list (older C2 addresses included), so a Feodo hit alone scores 65 and goes to the watchlist; add a second signal (beaconing, an IDS alert, VirusTotal) and it reaches BLOCK. URLhaus needs a free abuse.ch Auth-Key in ABUSECH_AUTH_KEY. No API key needed; the update needs internet access.
- **Rule updates:** System > Update Suricata rules runs `suricata-update` so new malware has signatures. It needs root; if the button reports that, run `sudo suricata-update` once in a terminal.
- **Family hint:** when a signature names the threat (for example NetSupport), the finding shows it as a suspected family, taken from the signature name and not independently verified.
- **Background AI:** the page opens as soon as scoring is done (about 30 seconds); AI narratives keep writing in the background and the page updates by itself. Only entities scoring 50 or more, plus up to 2 attack chains, are sent to the model. Pick any installed Ollama model on New analysis > AI.
- **Compare analyses:** Reports > Compare two analyses shows which entities changed score or action between two runs and which run settings differ (VirusTotal on/off, engine version, feeds, model). A score drop is usually explained there.
- **Analyst brief:** every threat gets a rule-based brief (what happened, impact, next steps, what to rule out) with or without AI, so the report is useful even when AI is skipped.
- **Attack chains:** each chain gets a deterministic story and containment checklist, plus an AI narrative for the top 2 chains.
- **Better model:** `OLLAMA_MODEL=qwen2.5:7b-instruct` gives noticeably better prose if you have 8 GB+ RAM free.
- **Capture-derived shared hosting:** any IP that served four or more unrelated TLS/HTTP names in the capture is treated as shared hosting and is not auto-blocked on weak evidence. Add your own ranges with `--shared-infra FILE` (one CIDR per line); tune with `--set shared_names_threshold=N`.
- **Self-test:** `python3 selftest.py` builds synthetic captures (clean traffic, scans, brute force, a full infection chain, TSV and IPv6 logs, missing logs) and checks the engine's behaviour. It needs no Zeek, Suricata or network.
- **Speed:** AI triage is the slowest stage on a CPU-only VM. Use the "Entities sent to AI" slider (default 5), or skip AI narratives.

## Notes & limitations

- Firewall changes are **dry-run by default**; nothing touches `iptables`
  until you choose "Active Enforcement" or use a manual override.
- DNS-based domain blocking matches plain DNS (UDP/TCP 53) only; it does not
  stop DoH/DoT.
- AI (Ollama) output is prose only; deterministic scoring decides the policy
  action. Review all BLOCK verdicts before enabling enforcement in
  production.
- This is an offline forensic tool: it only sees what is in the capture you
  give it.
