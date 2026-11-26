# PCAP SOAR Triage & Response Report

## 1. Analysis Metadata

| Item | Value |
| :--- | :--- |
| PCAP | 2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap |
| SHA-256 | 30ab1b26b358314ad7e37f084765dd14aabcea85ef65dc716c41cb635ad90498 |
| Size | 28.63 MB |
| Analysed (UTC) | 2026-11-24 12:18:59 |
| Engine version | 2.6.1 |
| Zeek | /usr/local/bin/zeek version 9.0.1 |
| Suricata | This is Suricata version 8.0.8 RELEASE |
| Custom rules | pcap-anomaly.rules |
| VirusTotal | enabled |
| AI model | qwen2.5:3b |
| Duration | 24.6s |
| Threat feeds | 1991 indicators, 0 day(s) old |
| AI status | complete |

## 2. Capture Overview

- **Flows analysed:** 335  |  **Time span:** 2026-11-16 21:57:41 UTC to 2026-11-17 03:16:22 UTC
- **DNS queries:** 209  |  **HTTP requests:** 348  |  **TLS sessions:** 161  |  **Files:** 334
- **Suricata alerts:** 733  |  **Detections on protected assets suppressed:** 0
- **Zeek logs:** capture_loss.log, conn.log, dns.log, files.log, http.log, known_hosts.log, known_services.log, loaded_scripts.log, notice.log, ocsp.log, packet_filter.log, software.log, ssl.log, stats.log, weird.log, x509.log

**Top talkers (bytes):** `10.11.16.128` 26.60 MB, `167.82.48.223` 10.57 MB, `94.26.0.162` 5.78 MB, `104.21.35.159` 5.61 MB, `66.223.49.89` 797.81 KB

**Top services/ports:** `ssl` (161), `dns` (135), `http` (19), `tcp/53` (16), `tcp/443` (4)

## 3. Executive Summary

**5 entities reported** - 2 CRITICAL, 0 HIGH, 2 MEDIUM, 1 LOW  |  Actions: 2 BLOCK, 1 INVESTIGATE, 1 MONITOR, 1 LOG

| # | Entity | Scope | Score | Severity | Detections | MITRE | VT | Action |
| :-- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `93.152.209.36` | external | 100 | **CRITICAL** | THREAT_INTEL_MATCH, KNOWN_MALWARE_SIGNATURE, SURICATA_IDS_ALERT, RAW_IP_HTTP | `N/A` | 4/92 | **BLOCK** |
| 2 | `94.26.0.162` | external | 100 | **CRITICAL** | FEED_MATCH, THREAT_INTEL_MATCH, SURICATA_IDS_ALERT, SCRIPTING_CLIENT | `T1071` | 2/92 | **BLOCK** |
| 3 | `10.11.16.128` | internal | 64 | **MEDIUM** | SURICATA_IDS_ALERT, ZEEK_NOTICE | `T1071.004` | - | **INVESTIGATE** |
| 4 | `184.29.91.124` | external | 60 | **MEDIUM** | C2_BEACONING | `T1071` | 0/92 | **MONITOR** |
| 5 | `23.219.87.38` | external | 30 | **LOW** | SURICATA_IDS_ALERT | `N/A` | 0/92 | **LOG** |

## 4. Top Suricata Signatures

| SID | Severity | Signature | Hits |
| :-- | :-- | :-- | :-- |
| 2013926 | 2 | ET INFO HTTP traffic on port 443 (POST) | 320 |
| 2035892 | 3 | ET REMOTE_ACCESS NetSupport Remote Admin Checkin | 320 |
| 9100136 | 3 | ANOM WEB Request to raw IP host (no domain name) | 64 |
| 9100005 | 3 | ANOM SCAN TCP ACK scan/sweep | 19 |
| 2035895 | 3 | ET REMOTE_ACCESS NetSupport Remote Admin Response | 2 |
| 9100105 | 3 | ANOM DNS Query to high-risk TLD | 1 |
| 2400017 | 2 | ET DROP Spamhaus DROP Listed Traffic Inbound group 18 | 1 |
| 2033355 | 3 | ET INFO Windows Powershell User-Agent Usage | 1 |
| 2071744 | 3 | ET INFO Observed WindowsPowerShell/5.1 User Agent Usage | 1 |
| 2031071 | 3 | ET INFO Microsoft Connection Test | 1 |

## 5. Correlated Host Activity Timelines (Kill-Chain Analysis)

_Every incident touching a given internal host - whether that host is the acting entity or the target/peer of an external actor - is cross-referenced here into one chronological narrative. This answers what happened, in what order, and why, rather than leaving separate look-alike alerts for the reader to reconcile by hand._

### Host `10.11.16.128` - peak risk 100/100 (13 correlated event(s))

**Assessed kill-chain phase progression:** Payload Delivery -> Command & Control -> Anomalous Activity -> IDS-Flagged Activity -> Confirmed Malicious (Threat Intel)

**Narrative:** Between 2026-11-16 21:57:42 UTC and 2026-11-16 22:31:13 UTC, host 10.11.16.128 was involved in 13 correlated event(s) across 5 phase(s): Payload Delivery -> Command & Control -> Anomalous Activity -> IDS-Flagged Activity -> Confirmed Malicious (Threat Intel). At 2026-11-16 21:57:42 UTC (Anomalous Activity): The host was linked to zeek notice involving 10.11.16.2, 13.69.116.111, 134.33.4.23. At 2026-11-16 21:57:42 UTC (IDS-Flagged Activity): The host was linked to suricata ids alert involving 10.11.16.2, 13.69.116.111, 134.33.4.23. At 2026-11-16 21:59:33 UTC (Payload Delivery): 94.26.0.162 was linked to http to a raw ip host (no domain) involving 94.26.0.162. At 2026-11-16 21:59:33 UTC (IDS-Flagged Activity): 94.26.0.162 was linked to suricata ids alert involving 94.26.0.162. At 2026-11-16 21:59:33 UTC (Payload Delivery): 94.26.0.162 was linked to scripted http client involving 94.26.0.162. At 2026-11-16 21:59:33 UTC (Confirmed Malicious (Threat Intel)): 94.26.0.162 was linked to listed in a public threat feed involving 94.26.0.162. At 2026-11-16 21:59:33 UTC (Confirmed Malicious (Threat Intel)): 94.26.0.162 was linked to flagged by threat intelligence involving 94.26.0.162. At 2026-11-16 21:59:43 UTC (Payload Delivery): 93.152.209.36 was linked to http to a raw ip host (no domain) involving 93.152.209.36.

**AI narrative (qwen2.5:3b, checked against the evidence):** On November 16, 2026, at 21:57:42 UTC, the host 10.11.16.128 initiated anomalous activity by attempting to establish a secure connection to an external IP address (10.11.16.2) with a certificate validation failure. This was followed by multiple Suricata IDS alerts and a flagged malicious activity by threat intelligence. The host then engaged in a series of HTTP requests to two different IP addresses (94.26.0.162 and 93.152.209.36) on November 16, 21:59:33 UTC and 21:59:43 UTC, respectively. These requests were flagged as malicious and were identified as a known malware command and control (C2) signature. The most likely initial cause is that the host was compromised by a malicious payload delivered through these IP addresses.
**Likely root cause (hypothesis):** The host was compromised by a malicious payload delivered through these IP addresses.

**Containment:**
- Isolate 10.11.16.128 from the network and preserve its memory and disk for forensics.
- Block or sinkhole these external indicators: 13.69.116.111, 134.33.4.23, 184.29.91.124, 93.152.209.36, 94.26.0.162.
- Review other internal hosts that talked to the same external indicators.

- `2026-11-16 21:57:42 UTC` **[Anomalous Activity]** Host initiated activity matching `ZEEK_NOTICE` (Zeek notice, MITRE `N/A`) involving `10.11.16.2, 13.69.116.111, 134.33.4.23` - Zeek notice SSL::Invalid_Server_Cert: SSL certificate validation failed with (unable to get local issuer certificate)
- `2026-11-16 21:57:42 UTC` **[IDS-Flagged Activity]** Host initiated activity matching `SURICATA_IDS_ALERT` (Suricata IDS alert, MITRE `T1071.004`) involving `10.11.16.2, 13.69.116.111, 134.33.4.23` - Zeek notice SSL::Invalid_Server_Cert: SSL certificate validation failed with (unable to get local issuer certificate)
- `2026-11-16 21:59:33 UTC` **[Payload Delivery]** Host was the target of activity matching `RAW_IP_HTTP` (HTTP to a raw IP host (no domain), MITRE `T1071.001`) involving `94.26.0.162` - 1 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
- `2026-11-16 21:59:33 UTC` **[IDS-Flagged Activity]** Host was the target of activity matching `SURICATA_IDS_ALERT` (Suricata IDS alert, MITRE `N/A`) involving `94.26.0.162` - 1 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
- `2026-11-16 21:59:33 UTC` **[Payload Delivery]** Host was the target of activity matching `SCRIPTING_CLIENT` (Scripted HTTP client, MITRE `T1059.001`) involving `94.26.0.162` - 1 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
- `2026-11-16 21:59:33 UTC` **[Confirmed Malicious (Threat Intel)]** Host was the target of activity matching `FEED_MATCH` (Listed in a public threat feed, MITRE `T1071`) involving `94.26.0.162` - 1 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
- `2026-11-16 21:59:33 UTC` **[Confirmed Malicious (Threat Intel)]** Host was the target of activity matching `THREAT_INTEL_MATCH` (Flagged by threat intelligence, MITRE `N/A`) involving `94.26.0.162` - 1 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
- `2026-11-16 21:59:43 UTC` **[Payload Delivery]** Host was the target of activity matching `RAW_IP_HTTP` (HTTP to a raw IP host (no domain), MITRE `T1071.001`) involving `93.152.209.36` - 320 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
- `2026-11-16 21:59:43 UTC` **[IDS-Flagged Activity]** Host was the target of activity matching `SURICATA_IDS_ALERT` (Suricata IDS alert, MITRE `N/A`) involving `93.152.209.36` - 320 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
- `2026-11-16 21:59:43 UTC` **[Command & Control]** Host was the target of activity matching `KNOWN_MALWARE_SIGNATURE` (Known malware / C2 / exploit signature, MITRE `T1071`) involving `93.152.209.36` - 320 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
- `2026-11-16 21:59:43 UTC` **[Confirmed Malicious (Threat Intel)]** Host was the target of activity matching `THREAT_INTEL_MATCH` (Flagged by threat intelligence, MITRE `N/A`) involving `93.152.209.36` - 320 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
- `2026-11-16 22:01:12 UTC` **[IDS-Flagged Activity]** Host was the target of activity matching `SURICATA_IDS_ALERT` (Suricata IDS alert, MITRE `N/A`) involving `23.219.87.38` - [SID 2031071] ET INFO Microsoft Connection Test x1 (TCP 10.11.16.128:63334 -> 23.219.87.38:80)
- `2026-11-16 22:31:13 UTC` **[Command & Control]** Host was the target of activity matching `C2_BEACONING` (Periodic C2-style beaconing, MITRE `T1071`) involving `184.29.91.124` - [internal->external] 10.11.16.128 -> 184.29.91.124:80/tcp: 5 connections every ~4098.5s (stdev 120.22s, CV 0.03)


## 6. Detailed Findings

### `93.152.209.36` - CRITICAL (score 100/100)

- **Type / scope:** IP / external   **Action:** `BLOCK`
- **Detections:** `THREAT_INTEL_MATCH`, `KNOWN_MALWARE_SIGNATURE`, `SURICATA_IDS_ALERT`, `RAW_IP_HTTP`
- **MITRE ATT&CK:** `N/A`   **Window:** 2026-11-16 21:59:43 UTC - 2026-11-16 21:59:43 UTC
- **Peers:** `10.11.16.128`   **Ports:** 443, 61420
- **VirusTotal:** 4 malicious / 92 engines - https://www.virustotal.com/gui/ip-address/93.152.209.36
- **Evidence:**
  - 320 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
  - [SID 2013926] ET INFO HTTP traffic on port 443 (POST) x320 (TCP 10.11.16.128:61420 -> 93.152.209.36:443)
  - [SID 2035892] ET REMOTE_ACCESS NetSupport Remote Admin Checkin x320 (TCP 10.11.16.128:61420 -> 93.152.209.36:443)
  - Suspected malware / tool family: NetSupport (taken from the signature name, not independently verified)
  - [SID 2035895] ET REMOTE_ACCESS NetSupport Remote Admin Response x2 (TCP 93.152.209.36:443 -> 10.11.16.128:61420)
  - VirusTotal: 4/92 engines flag this entity as malicious
- **What happened:** External host 93.152.209.36 exhibited Flagged by threat intelligence; Known malware / C2 / exploit signature; Suricata IDS alert (risk 100/100) involving 1 peer host(s). Kill-chain phase(s) observed: Payload Delivery, Command & Control, IDS-Flagged Activity, Confirmed Malicious (Threat Intel). Active window 2026-11-16 21:59:43 UTC to 2026-11-16 21:59:43 UTC. Key evidence: 320 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
- **Impact:** The signature name points to NetSupport; confirm the family from the host's files and processes. Threat-intelligence engines classify this indicator as malicious. A signature written for a specific malware, C2 or exploit family matched this traffic, so the host is very likely infected or being attacked. VirusTotal: 4 of 92 engines flag it as malicious.
- **AI narrative (qwen2.5:3b, checked against the evidence, confidence high):** An internal host (10.11.16.128) contacted an external entity (93.152.209.36) using HTTP to establish a connection on port 443. The connection was flagged by threat intelligence and detected by IDS, suggesting malicious activity. The connection is suspected to be part of a malware campaign using the NetSupport tool.
- **Recommended next steps:**
  1. Treat every host that talked to it as suspect and review their activity.
  2. Block the indicator and record it as an IOC.
  3. Isolate the host and preserve memory and disk.
  4. Block the destination and hunt for it on other hosts.
  5. Identify the dropped binary or persistence (scheduled task, run key, startup folder).
  6. Read the alert signature to understand what it matches.
- **Rule out before acting:** Shared hosting can carry a few false flags; check how many engines agree and how recent they are. Dual-use remote-admin tools (NetSupport, AnyDesk) are legitimate when IT deployed them; confirm with the asset owner.
- **Response:** IP 93.152.209.36 DROP in/out (dry-run)

### `94.26.0.162` - CRITICAL (score 100/100)

- **Type / scope:** IP / external   **Action:** `BLOCK`
- **Detections:** `FEED_MATCH`, `THREAT_INTEL_MATCH`, `SURICATA_IDS_ALERT`, `SCRIPTING_CLIENT`, `RAW_IP_HTTP`
- **MITRE ATT&CK:** `T1071`   **Window:** 2026-11-16 21:59:33 UTC - 2026-11-16 21:59:38 UTC
- **Peers:** `10.11.16.128`   **Ports:** 80, 56838, 60421
- **VirusTotal:** 2 malicious / 92 engines - https://www.virustotal.com/gui/ip-address/94.26.0.162
- **Evidence:**
  - 1 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
  - [SID 2400017] ET DROP Spamhaus DROP Listed Traffic Inbound group 18 x1 (TCP 94.26.0.162:80 -> 10.11.16.128:60421)
  - [SID 2033355] ET INFO Windows Powershell User-Agent Usage x1 (TCP 10.11.16.128:60421 -> 94.26.0.162:80)
  - [SID 2071744] ET INFO Observed WindowsPowerShell/5.1 User Agent Usage x1 (TCP 10.11.16.128:60421 -> 94.26.0.162:80)
  - [SID 9100005] ANOM SCAN TCP ACK scan/sweep x1 (TCP 94.26.0.162:80 -> 10.11.16.128:56838)
  - Listed by abuse.ch URLhaus (malware distribution host)
  - VirusTotal: 2/92 engines flag this entity as malicious
- **What happened:** External host 94.26.0.162 exhibited Listed in a public threat feed; Flagged by threat intelligence; Suricata IDS alert (risk 100/100) involving 1 peer host(s). Kill-chain phase(s) observed: Payload Delivery, IDS-Flagged Activity, Confirmed Malicious (Threat Intel). Active window 2026-11-16 21:59:33 UTC to 2026-11-16 21:59:38 UTC. Key evidence: 1 HTTP request(s) from 10.11.16.128 addressed to a bare IP host
- **Impact:** This address or domain is listed by a public abuse.ch feed as botnet command-and-control or malware hosting, and this network contacted it. Threat-intelligence engines classify this indicator as malicious. VirusTotal: 2 of 92 engines flag it as malicious.
- **AI narrative (qwen2.5:3b, checked against the evidence, confidence high):** An internal host (10.11.16.128) contacted an external entity (94.26.0.162) using HTTP. This traffic was flagged by threat intelligence and detected by IDS, suggesting malicious intent. The connection is unusual as the external entity did not initiate the connection, which is suspicious. It also appears to be part of a scan or attack.
- **Recommended next steps:**
  1. Identify which process on the host made the connection.
  2. Block the indicator and hunt for it across other hosts and logs.
  3. Check whether the host received a file or instructions from it.
  4. Treat every host that talked to it as suspect and review their activity.
  5. Block the indicator and record it as an IOC.
  6. Read the alert signature to understand what it matches.
- **Rule out before acting:** Feeds can list compromised legitimate sites or recycled IPs; check the listing date and whether the contact predates it. Shared hosting can carry a few false flags; check how many engines agree and how recent they are.
- **Response:** IP 94.26.0.162 DROP in/out (dry-run)

### `10.11.16.128` - MEDIUM (score 64/100)

- **Type / scope:** IP / internal   **Action:** `INVESTIGATE`
- **Detections:** `SURICATA_IDS_ALERT`, `ZEEK_NOTICE`
- **MITRE ATT&CK:** `T1071.004`   **Window:** 2026-11-16 21:57:42 UTC - 2026-11-17 03:10:12 UTC
- **Peers:** `10.11.16.2`, `13.69.116.111`, `134.33.4.23`, `150.171.110.177`, `150.171.110.180`, `167.82.48.223`, `20.184.175.4`, `20.42.73.29`   **Ports:** 53, 80, 443
- **Evidence:**
  - Zeek notice SSL::Invalid_Server_Cert: SSL certificate validation failed with (unable to get local issuer certificate)
  - [SID 9100105] ANOM DNS Query to high-risk TLD x1 (UDP 10.11.16.128:49387 -> 10.11.16.2:53)
  - [SID 9100005] ANOM SCAN TCP ACK scan/sweep x6 (TCP 10.11.16.128:53278 -> 66.223.49.89:443)
  - [SID 9100136] ANOM WEB Request to raw IP host (no domain name) x64 (TCP 10.11.16.128:61420 -> 93.152.209.36:443)
  - [SID 9100100] ANOM DNS Very long query name (possible tunneling/exfil) x1 (UDP 10.11.16.128:51098 -> 10.11.16.2:53)
  - [SID 9100192] ANOM DOS HTTP request flood to single host x1 (TCP 10.11.16.128:56838 -> 94.26.0.162:80)
  - [SID 9100010] ANOM SCAN Possible traceroute (TTL=1 burst) x1 (IGMP 10.11.16.128:0 -> 224.0.0.22:0)
  - Multi-stage activity on this host: Payload Delivery -> Command & Control -> Confirmed Malicious (Threat Intel)
- **What happened:** Internal host 10.11.16.128 exhibited Suricata IDS alert; Zeek notice (risk 64/100) involving 37 peer host(s). Kill-chain phase(s) observed: Anomalous Activity, IDS-Flagged Activity. Active window 2026-11-16 21:57:42 UTC to 2026-11-17 03:10:12 UTC. Key evidence: Zeek notice SSL::Invalid_Server_Cert: SSL certificate validation failed with (unable to get local issuer certificate)
- **Impact:** Signature-based detection fired on this traffic. This is an internal host, so it should be treated as potentially compromised until shown otherwise.
- **AI narrative (qwen2.5:3b, checked against the evidence, confidence medium):** On November 16, 2026, at 21:57 UTC, an internal host (10.11.16.128) initiated multiple suspicious activities, including a DNS query to a high-risk TLD, a TCP SYN scan, and a DOS attack. The host also attempted to connect to a raw IP address, which could be indicative of a security breach. These activities raise concerns about potential malicious intent, though the evidence is not conclusive.
- **Recommended next steps:**
  1. Isolate the host from the network and preserve its memory and disk.
  2. Read the alert signature to understand what it matches.
  3. Look at the surrounding traffic for corroborating activity.
- **Rule out before acting:** Generic and protocol-anomaly signatures fire on normal traffic; confirm with other evidence.
- **Response:** Internal host: isolate and investigate (not auto-blocked)

### `184.29.91.124` - MEDIUM (score 60/100)

- **Type / scope:** IP / external   **Action:** `MONITOR`
- **Detections:** `C2_BEACONING`
- **MITRE ATT&CK:** `T1071`   **Window:** 2026-11-16 22:31:13 UTC - 2026-11-16 22:31:13 UTC
- **Peers:** `10.11.16.128`   **Ports:** 80
- **VirusTotal:** 0 malicious / 92 engines - https://www.virustotal.com/gui/ip-address/184.29.91.124
- **Evidence:**
  - [internal->external] 10.11.16.128 -> 184.29.91.124:80/tcp: 5 connections every ~4098.5s (stdev 120.22s, CV 0.03)
- **What happened:** External host 184.29.91.124 exhibited Periodic C2-style beaconing (risk 60/100) involving 1 peer host(s). Kill-chain phase(s) observed: Command & Control. Active window 2026-11-16 22:31:13 UTC to 2026-11-16 22:31:13 UTC. Key evidence: [internal->external] 10.11.16.128 -> 184.29.91.124:80/tcp: 5 connections every ~4098.5s (stdev 120.22s, CV 0.03)
- **Impact:** Regular, machine-timed callbacks are how malware checks in for instructions; the host may be remotely controlled.
- **AI narrative (qwen2.5:3b, checked against the evidence, confidence medium):** An internal host, 10.11.16.128, contacted an external entity, 184.29.91.124, sending 5 connections every ~4098.5 seconds. This behavior is suspicious and could be a C2 communication, warranting further investigation. The low number of peers and the absence of file transfers suggest a benign activity, but the periodic beaconing is concerning.
- **Recommended next steps:**
  1. Identify the process on the host that owns these connections.
  2. Block or sinkhole the destination at the perimeter.
  3. Hunt for the same destination across other hosts.
- **Rule out before acting:** Legitimate software also polls on a timer (updaters, telemetry, chat clients); check the destination's owner and the process.
- **Response:** Added to watchlist / IOC rules

### `23.219.87.38` - LOW (score 30/100)

- **Type / scope:** IP / external   **Action:** `LOG`
- **Detections:** `SURICATA_IDS_ALERT`
- **MITRE ATT&CK:** `N/A`   **Window:** 2026-11-16 22:01:12 UTC - 2026-11-16 22:01:12 UTC
- **Peers:** `10.11.16.128`   **Ports:** 80
- **VirusTotal:** 0 malicious / 92 engines - https://www.virustotal.com/gui/ip-address/23.219.87.38
- **Evidence:**
  - [SID 2031071] ET INFO Microsoft Connection Test x1 (TCP 10.11.16.128:63334 -> 23.219.87.38:80)
- **What happened:** External host 23.219.87.38 exhibited Suricata IDS alert (risk 30/100) involving 1 peer host(s). Kill-chain phase(s) observed: IDS-Flagged Activity. Active window 2026-11-16 22:01:12 UTC to 2026-11-16 22:01:12 UTC. Key evidence: [SID 2031071] ET INFO Microsoft Connection Test x1 (TCP 10.11.16.128:63334 -> 23.219.87.38:80)
- **Impact:** Signature-based detection fired on this traffic.
- **Recommended next steps:**
  1. Read the alert signature to understand what it matches.
  2. Look at the surrounding traffic for corroborating activity.
- **Rule out before acting:** Generic and protocol-anomaly signatures fire on normal traffic; confirm with other evidence.
- **Response:** None

## 7. Response Actions

- **Mode:** DRY-RUN (no firewall changes were made; use --enforce)
- **Scripts:** `firewall_rules.sh`, `rollback_firewall.sh`   **IOC rules:** `soar_ioc.rules` (3 rules, validated: yes)

## 8. Methodology & Limitations

- Scoring: highest detection weight + 35% of the remainder, capped at 100. Block policy: public, non-protected entity with score >= 70 or >= 3 VirusTotal engines. Internal hosts are never auto-blocked (flagged INVESTIGATE).
- Beaconing: >= 5 connections, coefficient of variation <= 0.25. Exfil: >= 1.00 MB outbound with upload/download ratio >= 2.0. Scans: >= 15 ports or 10 hosts.
- Offline analysis sees only what is in the capture. Encrypted payloads, missing handshakes, and truncated captures reduce coverage.
- DNS-name blocking matches plain DNS (UDP/TCP 53) only; it does not stop DoH/DoT.
- AI output is advisory; deterministic policy decides actions. Review all BLOCK decisions before enforcing in production.
