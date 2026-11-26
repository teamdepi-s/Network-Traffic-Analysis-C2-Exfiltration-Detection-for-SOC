# PCAP SOAR Triage & Response Report

## 1. Analysis Metadata

| Item | Value |
| :--- | :--- |
| PCAP | 2026-09-11-traffic-analysis-exercise.pcap |
| SHA-256 | 21bb800849459709a7ceb5513573b2b20f090ffccd00eb89b9886feedd47a2df |
| Size | 56.73 MB |
| Analysed (UTC) | 2026-11-24 19:00:07 |
| Engine version | 2.6.1 |
| Zeek | /usr/local/bin/zeek version 9.0.1 |
| Suricata | This is Suricata version 8.0.8 RELEASE |
| Custom rules | pcap-anomaly.rules |
| VirusTotal | enabled |
| AI model | qwen2.5:3b |
| Duration | 32.2s |
| Threat feeds | 1991 indicators, 0 day(s) old |
| AI status | complete |

## 2. Capture Overview

- **Flows analysed:** 368  |  **Time span:** 2026-09-11 20:05:55 UTC to 2026-09-11 20:27:04 UTC
- **DNS queries:** 135  |  **HTTP requests:** 102  |  **TLS sessions:** 97  |  **Files:** 69
- **Suricata alerts:** 55  |  **Detections on protected assets suppressed:** 0
- **Zeek logs:** capture_loss.log, conn.log, dce_rpc.log, dns.log, files.log, http.log, kerberos.log, known_hosts.log, known_services.log, ldap.log, ldap_search.log, loaded_scripts.log, notice.log, ocsp.log, packet_filter.log, quic.log, smb_files.log, smb_mapping.log, software.log, ssl.log, stats.log, weird.log, x509.log

**Top talkers (bytes):** `10.9.11.135` 51.57 MB, `104.16.212.131` 34.09 MB, `172.67.180.55` 6.80 MB, `86.106.87.134` 4.41 MB, `104.196.13.170` 2.01 MB

**Top services/ports:** `http` (100), `dns` (92), `ssl` (90), `dce_rpc` (14), `udp/138` (13), `krb,gssapi,ldap_tcp` (11), `krb_tcp` (11), `ldap_tcp,krb,gssapi` (9)

## 3. Executive Summary

**8 entities reported** - 2 CRITICAL, 1 HIGH, 5 MEDIUM, 0 LOW  |  Actions: 1 BLOCK, 1 INVESTIGATE, 6 MONITOR, 0 LOG

| # | Entity | Scope | Score | Severity | Detections | MITRE | VT | Action |
| :-- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `logincrypt8338.com` | external | 100 | **CRITICAL** | THREAT_INTEL_MATCH, DGA_HIGH_ENTROPY | `N/A` | 19/92 | **BLOCK** |
| 2 | `10.9.11.135` | internal | 88 | **CRITICAL** | SURICATA_IDS_ALERT, ZEEK_NOTICE, PROTOCOL_ANOMALY | `T1071.004` | - | **INVESTIGATE** |
| 3 | `86.106.87.134` | external | 69 | **HIGH** | DATA_EXFILTRATION, SURICATA_IDS_ALERT | `T1041` | 0/92 | **MONITOR** |
| 4 | `104.21.43.143` | external | 60 | **MEDIUM** | C2_BEACONING | `T1071` | 0/92 | **MONITOR** |
| 5 | `172.67.214.168` | external | 60 | **MEDIUM** | C2_BEACONING | `T1071` | 0/92 | **MONITOR** |
| 6 | `globalcert8618.net` | external | 59 | **MEDIUM** | DGA_HIGH_ENTROPY, NXDOMAIN_ANOMALY | `T1568.002` | 0/92 | **MONITOR** |
| 7 | `hostjob3862.net` | external | 40 | **MEDIUM** | NXDOMAIN_ANOMALY | `T1568.002` | 0/92 | **MONITOR** |
| 8 | `opsbox8097.com` | external | 40 | **MEDIUM** | NXDOMAIN_ANOMALY | `T1568.002` | 0/92 | **MONITOR** |

## 4. Top Suricata Signatures

| SID | Severity | Signature | Hits |
| :-- | :-- | :-- | :-- |
| 9100005 | 3 | ANOM SCAN TCP ACK scan/sweep | 12 |
| 9100086 | 2 | ANOM SERVICE SMBv1 negotiation (legacy / EternalBlue-era) | 10 |
| 2221036 | 3 | SURICATA HTTP Response excessive header repetition | 10 |
| 9100108 | 3 | ANOM DNS Excessive subdomain depth | 7 |
| 9100170 | 3 | ANOM LATERAL MS-RPC endpoint mapper connection | 4 |
| 9100100 | 2 | ANOM DNS Very long query name (possible tunneling/exfil) | 4 |
| 2072003 | 1 | ET EXPLOIT_KIT LandUpdate808 Domain in DNS Lookup (aatthews .cfd) | 2 |
| 2065867 | 3 | ET INFO Observed DNS Query to .cfd TLD | 2 |
| 2210054 | 3 | SURICATA STREAM excessive retransmissions | 2 |
| 9100001 | 2 | ANOM SCAN Possible TCP SYN scan/flood | 1 |

## 5. Correlated Host Activity Timelines (Kill-Chain Analysis)

_Every incident touching a given internal host - whether that host is the acting entity or the target/peer of an external actor - is cross-referenced here into one chronological narrative. This answers what happened, in what order, and why, rather than leaving separate look-alike alerts for the reader to reconcile by hand._

### Host `10.9.11.135` - peak risk 100/100 (13 correlated event(s))

**Assessed kill-chain phase progression:** C2 Infrastructure Resolution -> Command & Control -> Exfiltration -> Anomalous Activity -> IDS-Flagged Activity -> Confirmed Malicious (Threat Intel)

**Narrative:** Between 2026-09-11 20:05:56 UTC and 2026-09-11 20:12:12 UTC, host 10.9.11.135 was involved in 13 correlated event(s) across 6 phase(s): C2 Infrastructure Resolution -> Command & Control -> Exfiltration -> Anomalous Activity -> IDS-Flagged Activity -> Confirmed Malicious (Threat Intel). At 2026-09-11 20:05:56 UTC (Anomalous Activity): The host was linked to zeek notice involving 10.9.11.2, 104.16.212.131, 104.196.13.170. At 2026-09-11 20:05:56 UTC (IDS-Flagged Activity): The host was linked to suricata ids alert involving 10.9.11.2, 104.16.212.131, 104.196.13.170. At 2026-09-11 20:05:56 UTC (Anomalous Activity): The host was linked to protocol / packet anomalies involving 10.9.11.2, 104.16.212.131, 104.196.13.170. At 2026-09-11 20:06:36 UTC (C2 Infrastructure Resolution): logincrypt8338.com was linked to algorithmically generated (high entropy) domain involving logincrypt8338.com. At 2026-09-11 20:06:36 UTC (Confirmed Malicious (Threat Intel)): logincrypt8338.com was linked to flagged by threat intelligence involving logincrypt8338.com. At 2026-09-11 20:06:36 UTC (Command & Control): 172.67.214.168 was linked to periodic c2-style beaconing involving 172.67.214.168. At 2026-09-11 20:07:08 UTC (C2 Infrastructure Resolution): globalcert8618.net was linked to algorithmically generated (high entropy) domain involving globalcert8618.net. At 2026-09-11 20:07:08 UTC (C2 Infrastructure Resolution): globalcert8618.net was linked to abnormal nxdomain volume involving globalcert8618.net.

**AI narrative (qwen2.5:3b, checked against the evidence):** On September 11, 2026, at 20:05:56 UTC, the host 10.9.11.135 exhibited anomalous SSL certificate validation failures, which were flagged by IDS and further investigated. The following events revealed the presence of two suspicious domains, logincrypt8338.com and globalcert8618.net, generated with high entropy. The host initiated C2-style beaconing to the IP 172.67.214.168, sending 13 connections every ~50.7 seconds. Additionally, the host exhibited abnormal NXDOMAIN volume with opsbox8097.com and hostjob3862.net. The most likely initial cause is the presence of malware or a compromised system.
**Likely root cause (hypothesis):** The presence of malware or a compromised system caused the observed behavior.

**Containment:**
- Isolate 10.9.11.135 from the network and preserve its memory and disk for forensics.
- Block or sinkhole these external indicators: 104.16.212.131, 104.196.13.170, 104.21.43.143, 172.67.214.168, 86.106.87.134.
- Review other internal hosts that talked to the same external indicators.

- `2026-09-11 20:05:56 UTC` **[Anomalous Activity]** Host initiated activity matching `ZEEK_NOTICE` (Zeek notice, MITRE `N/A`) involving `10.9.11.2, 104.16.212.131, 104.196.13.170` - Zeek notice SSL::Invalid_Server_Cert: SSL certificate validation failed with (unable to get local issuer certificate)
- `2026-09-11 20:05:56 UTC` **[IDS-Flagged Activity]** Host initiated activity matching `SURICATA_IDS_ALERT` (Suricata IDS alert, MITRE `T1071.004`) involving `10.9.11.2, 104.16.212.131, 104.196.13.170` - Zeek notice SSL::Invalid_Server_Cert: SSL certificate validation failed with (unable to get local issuer certificate)
- `2026-09-11 20:05:56 UTC` **[Anomalous Activity]** Host initiated activity matching `PROTOCOL_ANOMALY` (Protocol / packet anomalies, MITRE `N/A`) involving `10.9.11.2, 104.16.212.131, 104.196.13.170` - Zeek notice SSL::Invalid_Server_Cert: SSL certificate validation failed with (unable to get local issuer certificate)
- `2026-09-11 20:06:36 UTC` **[C2 Infrastructure Resolution]** Host was the target of activity matching `DGA_HIGH_ENTROPY` (Algorithmically generated (high entropy) domain, MITRE `T1568.002`) involving `logincrypt8338.com` - Random-looking domain 'logincrypt8338.com' (entropy 3.52, 3 queries, 1 client(s))
- `2026-09-11 20:06:36 UTC` **[Confirmed Malicious (Threat Intel)]** Host was the target of activity matching `THREAT_INTEL_MATCH` (Flagged by threat intelligence, MITRE `N/A`) involving `logincrypt8338.com` - Random-looking domain 'logincrypt8338.com' (entropy 3.52, 3 queries, 1 client(s))
- `2026-09-11 20:06:36 UTC` **[Command & Control]** Host was the target of activity matching `C2_BEACONING` (Periodic C2-style beaconing, MITRE `T1071`) involving `172.67.214.168` - [internal->external] 10.9.11.135 -> 172.67.214.168:443/tcp: 13 connections every ~50.7s (stdev 9.02s, CV 0.18)
- `2026-09-11 20:07:08 UTC` **[C2 Infrastructure Resolution]** Host was the target of activity matching `DGA_HIGH_ENTROPY` (Algorithmically generated (high entropy) domain, MITRE `T1568.002`) involving `globalcert8618.net` - Random-looking domain 'globalcert8618.net' (entropy 3.52, 16 queries, 1 client(s))
- `2026-09-11 20:07:08 UTC` **[C2 Infrastructure Resolution]** Host was the target of activity matching `NXDOMAIN_ANOMALY` (Abnormal NXDOMAIN volume, MITRE `T1568.002`) involving `globalcert8618.net` - Random-looking domain 'globalcert8618.net' (entropy 3.52, 16 queries, 1 client(s))
- `2026-09-11 20:07:40 UTC` **[C2 Infrastructure Resolution]** Host was the target of activity matching `NXDOMAIN_ANOMALY` (Abnormal NXDOMAIN volume, MITRE `T1568.002`) involving `opsbox8097.com` - 15 NXDOMAIN responses for opsbox8097.com
- `2026-09-11 20:07:40 UTC` **[C2 Infrastructure Resolution]** Host was the target of activity matching `NXDOMAIN_ANOMALY` (Abnormal NXDOMAIN volume, MITRE `T1568.002`) involving `hostjob3862.net` - 15 NXDOMAIN responses for hostjob3862.net
- `2026-09-11 20:09:56 UTC` **[Exfiltration]** Host was the target of activity matching `DATA_EXFILTRATION` (High-volume outbound data transfer, MITRE `T1041`) involving `86.106.87.134` - [internal->external] 4.40 MB sent by 10.9.11.135 to 86.106.87.134:80/tcp (received only 6.08 KB)
- `2026-09-11 20:09:56 UTC` **[IDS-Flagged Activity]** Host was the target of activity matching `SURICATA_IDS_ALERT` (Suricata IDS alert, MITRE `T1046`) involving `86.106.87.134` - [internal->external] 4.40 MB sent by 10.9.11.135 to 86.106.87.134:80/tcp (received only 6.08 KB)
- `2026-09-11 20:12:12 UTC` **[Command & Control]** Host was the target of activity matching `C2_BEACONING` (Periodic C2-style beaconing, MITRE `T1071`) involving `104.21.43.143` - [internal->external] 10.9.11.135 -> 104.21.43.143:443/tcp: 7 connections every ~48.0s (stdev 0.03s, CV 0.00)


## 6. Detailed Findings

### `logincrypt8338.com` - CRITICAL (score 100/100)

- **Type / scope:** DOMAIN / external   **Action:** `BLOCK`
- **Detections:** `THREAT_INTEL_MATCH`, `DGA_HIGH_ENTROPY`
- **MITRE ATT&CK:** `N/A`   **Window:** 2026-09-11 20:06:36 UTC - 2026-09-11 20:06:36 UTC
- **Peers:** `10.9.11.135`   **Ports:** n/a
- **VirusTotal:** 19 malicious / 92 engines - https://www.virustotal.com/gui/domain/logincrypt8338.com
- **Evidence:**
  - Random-looking domain 'logincrypt8338.com' (entropy 3.52, 3 queries, 1 client(s))
  - VirusTotal: 19/92 engines flag this entity as malicious
- **What happened:** Domain logincrypt8338.com exhibited Flagged by threat intelligence; Algorithmically generated (high entropy) domain (risk 100/100) involving 1 peer host(s). Kill-chain phase(s) observed: C2 Infrastructure Resolution, Confirmed Malicious (Threat Intel). Active window 2026-09-11 20:06:36 UTC to 2026-09-11 20:06:36 UTC. Key evidence: Random-looking domain 'logincrypt8338.com' (entropy 3.52, 3 queries, 1 client(s))
- **Impact:** Threat-intelligence engines classify this indicator as malicious. Random-looking domain names are typical of malware that generates many candidate domains to find its server. VirusTotal: 19 of 92 engines flag it as malicious.
- **AI narrative (qwen2.5:3b, checked against the evidence, confidence high):** An internal host contacted the malicious domain 'logincrypt8338.com', which was flagged by threat intelligence as a high-entropy, malicious domain. This domain was flagged by 19 out of 92 antivirus engines on VirusTotal, indicating a high likelihood of being malicious. The domain's random-looking nature and the high number of antivirus engines flagging it as malicious suggest it could be part of a malicious campaign.
- **Recommended next steps:**
  1. Treat every host that talked to it as suspect and review their activity.
  2. Block the indicator and record it as an IOC.
  3. Find which host made these lookups and which process asked.
  4. Block the domains at DNS and watch for any that resolve.
- **Rule out before acting:** Shared hosting can carry a few false flags; check how many engines agree and how recent they are. Some CDNs, anti-virus and tracking services use random-looking names.
- **Response:** DNS queries for logincrypt8338.com DROP on port 53 (dry-run; plain DNS only)

### `10.9.11.135` - CRITICAL (score 88/100)

- **Type / scope:** IP / internal   **Action:** `INVESTIGATE`
- **Detections:** `SURICATA_IDS_ALERT`, `ZEEK_NOTICE`, `PROTOCOL_ANOMALY`
- **MITRE ATT&CK:** `T1071.004`   **Window:** 2026-09-11 20:05:56 UTC - 2026-09-11 20:22:07 UTC
- **Peers:** `10.9.11.2`, `104.16.212.131`, `104.196.13.170`, `104.208.16.94`, `104.21.91.138`, `172.67.180.55`, `20.42.179.192`, `62.3.53.87`   **Ports:** 53, 80, 88, 135, 443
- **Evidence:**
  - Zeek notice SSL::Invalid_Server_Cert: SSL certificate validation failed with (unable to get local issuer certificate)
  - [SID 2072003] ET EXPLOIT_KIT LandUpdate808 Domain in DNS Lookup (aatthews .cfd) x2 (UDP 10.9.11.135:52525 -> 10.9.11.2:53)
  - [SID 2065867] ET INFO Observed DNS Query to .cfd TLD x2 (UDP 10.9.11.135:52525 -> 10.9.11.2:53)
  - [SID 9100005] ANOM SCAN TCP ACK scan/sweep x6 (TCP 10.9.11.135:49473 -> 104.196.13.170:443)
  - [SID 9100170] ANOM LATERAL MS-RPC endpoint mapper connection x4 (TCP 10.9.11.135:50973 -> 10.9.11.2:135)
  - [SID 9100100] ANOM DNS Very long query name (possible tunneling/exfil) x4 (UDP 10.9.11.135:64561 -> 10.9.11.2:53)
  - [SID 9100108] ANOM DNS Excessive subdomain depth x7 (UDP 10.9.11.135:64561 -> 10.9.11.2:53)
  - [SID 9100001] ANOM SCAN Possible TCP SYN scan/flood x1 (TCP 10.9.11.135:51150 -> 10.9.11.2:88)
  - [SID 9100192] ANOM DOS HTTP request flood to single host x1 (TCP 10.9.11.135:51025 -> 86.106.87.134:80)
  - 10 Suricata decoder/app-layer anomalies (top: RESPONSE_HEADER_REPETITION x10)
- **What happened:** Internal host 10.9.11.135 exhibited Suricata IDS alert; Zeek notice; Protocol / packet anomalies (risk 88/100) involving 9 peer host(s). Kill-chain phase(s) observed: Anomalous Activity, IDS-Flagged Activity. Active window 2026-09-11 20:05:56 UTC to 2026-09-11 20:22:07 UTC. Key evidence: Zeek notice SSL::Invalid_Server_Cert: SSL certificate validation failed with (unable to get local issuer certificate)
- **Impact:** Signature-based detection fired on this traffic. This is an internal host, so it should be treated as potentially compromised until shown otherwise.
- **AI narrative (qwen2.5:3b, checked against the evidence, confidence high):** On September 11, 2026, at 20:05 UTC, an internal host (10.9.11.135) attempted to establish a DNS query to a domain ending in .cfd, which is flagged as suspicious. The host also engaged in multiple anomalous activities, including lateral movement via MS-RPC and a DNS query with a very long name, which could indicate an attempt to exfiltrate data. The host also received an SSL certificate validation failure, suggesting a potential attempt to bypass security measures. This behavior is concerning as it could indicate a malicious attempt to exploit vulnerabilities or exfiltrate sensitive information.
- **Recommended next steps:**
  1. Isolate the host from the network and preserve its memory and disk.
  2. Read the alert signature to understand what it matches.
  3. Look at the surrounding traffic for corroborating activity.
- **Rule out before acting:** Generic and protocol-anomaly signatures fire on normal traffic; confirm with other evidence.
- **Response:** Internal host: isolate and investigate (not auto-blocked)

### `86.106.87.134` - HIGH (score 69/100)

- **Type / scope:** IP / external   **Action:** `MONITOR`
- **Detections:** `DATA_EXFILTRATION`, `SURICATA_IDS_ALERT`
- **MITRE ATT&CK:** `T1041`   **Window:** 2026-09-11 20:09:56 UTC - 2026-09-11 20:09:56 UTC
- **Peers:** `10.9.11.135`   **Ports:** 80, 51025
- **VirusTotal:** 0 malicious / 92 engines - https://www.virustotal.com/gui/ip-address/86.106.87.134
- **Evidence:**
  - [internal->external] 4.40 MB sent by 10.9.11.135 to 86.106.87.134:80/tcp (received only 6.08 KB)
  - [SID 9100005] ANOM SCAN TCP ACK scan/sweep x1 (TCP 86.106.87.134:80 -> 10.9.11.135:51025)
- **What happened:** External host 86.106.87.134 exhibited High-volume outbound data transfer; Suricata IDS alert (risk 69/100) involving 1 peer host(s). Kill-chain phase(s) observed: Exfiltration, IDS-Flagged Activity. Active window 2026-09-11 20:09:56 UTC to 2026-09-11 20:09:56 UTC. Key evidence: [internal->external] 4.40 MB sent by 10.9.11.135 to 86.106.87.134:80/tcp (received only 6.08 KB)
- **Impact:** Far more data left the network than came back, which fits data theft or staging for theft. Signature-based detection fired on this traffic.
- **AI narrative (qwen2.5:3b, checked against the evidence, confidence medium):** On September 11, 2026, at 20:09 UTC, an internal host (10.9.11.135) initiated a data transfer to an external entity (86.106.87.134) via port 80. This transfer sent 4.40 MB of data, while only receiving 6.08 KB. This data transfer was flagged by the IDS (Intrusion Detection System) as suspicious, indicating a potential exfiltration attempt. The most likely harmless explanation to check is a legitimate web browsing session or a service that inadvertently exposed its port to the external network.
- **Recommended next steps:**
  1. Identify what was sent (files, database, mailbox) and its sensitivity.
  2. Block the destination and preserve this capture as evidence.
  3. Check the host for staging archives or unusual tools.
  4. Read the alert signature to understand what it matches.
  5. Look at the surrounding traffic for corroborating activity.
- **Rule out before acting:** Cloud backups, large uploads to a known service and software updates also produce one-sided volume. Generic and protocol-anomaly signatures fire on normal traffic; confirm with other evidence.
- **Response:** Added to watchlist / IOC rules

### `104.21.43.143` - MEDIUM (score 60/100)

- **Type / scope:** IP / external   **Action:** `MONITOR`
- **Detections:** `C2_BEACONING`
- **MITRE ATT&CK:** `T1071`   **Window:** 2026-09-11 20:12:12 UTC - 2026-09-11 20:12:12 UTC
- **Peers:** `10.9.11.135`   **Ports:** 443
- **VirusTotal:** 0 malicious / 92 engines - https://www.virustotal.com/gui/ip-address/104.21.43.143
- **Evidence:**
  - [internal->external] 10.9.11.135 -> 104.21.43.143:443/tcp: 7 connections every ~48.0s (stdev 0.03s, CV 0.00)
  - Shared hosting/CDN address (many unrelated sites behind one IP): not auto-blocked.
- **What happened:** External host 104.21.43.143 exhibited Periodic C2-style beaconing (risk 60/100) involving 1 peer host(s). Kill-chain phase(s) observed: Command & Control. Active window 2026-09-11 20:12:12 UTC to 2026-09-11 20:12:12 UTC. Key evidence: [internal->external] 10.9.11.135 -> 104.21.43.143:443/tcp: 7 connections every ~48.0s (stdev 0.03s, CV 0.00)
- **Impact:** Regular, machine-timed callbacks are how malware checks in for instructions; the host may be remotely controlled.
- **AI narrative (qwen2.5:3b, checked against the evidence, confidence medium):** On September 11, 2026, at 20:12 UTC, an internal host (10.9.11.135) initiated 7 connections to an external entity (104.21.43.143) over port 443. This behavior, which appears to be periodic and resembles Command & Control (C2) communication, is flagged as medium risk due to its detection in 60 out of 92 antivirus engines. The IP address is a shared hosting/CDN address, which is not typically blocked, suggesting it might be part of a legitimate service. The internal host's activity could be a result of a compromised system or a benign service, but further investigation is needed to confirm.
- **Recommended next steps:**
  1. Identify the process on the host that owns these connections.
  2. Block or sinkhole the destination at the perimeter.
  3. Hunt for the same destination across other hosts.
  4. This address is shared hosting or a CDN: prefer blocking by domain or URL, not by IP.
- **Rule out before acting:** Legitimate software also polls on a timer (updaters, telemetry, chat clients); check the destination's owner and the process.
- **Response:** Added to watchlist / IOC rules

### `172.67.214.168` - MEDIUM (score 60/100)

- **Type / scope:** IP / external   **Action:** `MONITOR`
- **Detections:** `C2_BEACONING`
- **MITRE ATT&CK:** `T1071`   **Window:** 2026-09-11 20:06:36 UTC - 2026-09-11 20:06:36 UTC
- **Peers:** `10.9.11.135`   **Ports:** 443
- **VirusTotal:** 0 malicious / 92 engines - https://www.virustotal.com/gui/ip-address/172.67.214.168
- **Evidence:**
  - [internal->external] 10.9.11.135 -> 172.67.214.168:443/tcp: 13 connections every ~50.7s (stdev 9.02s, CV 0.18)
  - Shared hosting/CDN address (many unrelated sites behind one IP): not auto-blocked.
- **What happened:** External host 172.67.214.168 exhibited Periodic C2-style beaconing (risk 60/100) involving 1 peer host(s). Kill-chain phase(s) observed: Command & Control. Active window 2026-09-11 20:06:36 UTC to 2026-09-11 20:06:36 UTC. Key evidence: [internal->external] 10.9.11.135 -> 172.67.214.168:443/tcp: 13 connections every ~50.7s (stdev 9.02s, CV 0.18)
- **Impact:** Regular, machine-timed callbacks are how malware checks in for instructions; the host may be remotely controlled.
- **AI narrative (qwen2.5:3b, checked against the evidence, confidence medium):** An internal host, 10.9.11.135, periodically contacted an external entity, 172.67.214.168, sending 13 connections every 50.7 seconds with a standard deviation of 9.02 seconds. The external IP is a shared hosting/CDN address, not automatically blocked, and has no known malicious activity. This behavior is of medium risk and could be due to a legitimate service or a benign application.
- **Recommended next steps:**
  1. Identify the process on the host that owns these connections.
  2. Block or sinkhole the destination at the perimeter.
  3. Hunt for the same destination across other hosts.
  4. This address is shared hosting or a CDN: prefer blocking by domain or URL, not by IP.
- **Rule out before acting:** Legitimate software also polls on a timer (updaters, telemetry, chat clients); check the destination's owner and the process.
- **Response:** Added to watchlist / IOC rules

### `globalcert8618.net` - MEDIUM (score 59/100)

- **Type / scope:** DOMAIN / external   **Action:** `MONITOR`
- **Detections:** `DGA_HIGH_ENTROPY`, `NXDOMAIN_ANOMALY`
- **MITRE ATT&CK:** `T1568.002`   **Window:** 2026-09-11 20:07:08 UTC - 2026-09-11 20:07:08 UTC
- **Peers:** `10.9.11.135`   **Ports:** n/a
- **VirusTotal:** 0 malicious / 92 engines - https://www.virustotal.com/gui/domain/globalcert8618.net
- **Evidence:**
  - Random-looking domain 'globalcert8618.net' (entropy 3.52, 16 queries, 1 client(s))
  - 16 NXDOMAIN responses for globalcert8618.net
- **What happened:** Domain globalcert8618.net exhibited Algorithmically generated (high entropy) domain; Abnormal NXDOMAIN volume (risk 59/100) involving 1 peer host(s). Kill-chain phase(s) observed: C2 Infrastructure Resolution. Active window 2026-09-11 20:07:08 UTC to 2026-09-11 20:07:08 UTC. Key evidence: Random-looking domain 'globalcert8618.net' (entropy 3.52, 16 queries, 1 client(s))
- **Impact:** Random-looking domain names are typical of malware that generates many candidate domains to find its server. Many lookups for names that do not exist can mean malware hunting for a live control domain.
- **AI narrative (qwen2.5:3b, checked against the evidence, confidence medium):** An internal host attempted to contact the domain 'globalcert8618.net', which returned 16 NXDOMAIN responses. The domain has high entropy and was algorithmically generated, indicating potential malicious intent. This activity is of medium risk and should be investigated further to rule out any potential security threats.
- **Recommended next steps:**
  1. Find which host made these lookups and which process asked.
  2. Block the domains at DNS and watch for any that resolve.
  3. Identify the host making the lookups and review its recent activity.
  4. Block the repeated domains at DNS.
- **Rule out before acting:** Some CDNs, anti-virus and tracking services use random-looking names. Misconfigured software and stale search-domain settings cause the same pattern.
- **Response:** Added to watchlist / IOC rules

### `hostjob3862.net` - MEDIUM (score 40/100)

- **Type / scope:** DOMAIN / external   **Action:** `MONITOR`
- **Detections:** `NXDOMAIN_ANOMALY`
- **MITRE ATT&CK:** `T1568.002`   **Window:** 2026-09-11 20:07:40 UTC - 2026-09-11 20:07:40 UTC
- **Peers:** `10.9.11.135`   **Ports:** n/a
- **VirusTotal:** 0 malicious / 92 engines - https://www.virustotal.com/gui/domain/hostjob3862.net
- **Evidence:**
  - 15 NXDOMAIN responses for hostjob3862.net
- **What happened:** Domain hostjob3862.net exhibited Abnormal NXDOMAIN volume (risk 40/100) involving 1 peer host(s). Kill-chain phase(s) observed: C2 Infrastructure Resolution. Active window 2026-09-11 20:07:40 UTC to 2026-09-11 20:07:40 UTC. Key evidence: 15 NXDOMAIN responses for hostjob3862.net
- **Impact:** Many lookups for names that do not exist can mean malware hunting for a live control domain.
- **Recommended next steps:**
  1. Identify the host making the lookups and review its recent activity.
  2. Block the repeated domains at DNS.
- **Rule out before acting:** Misconfigured software and stale search-domain settings cause the same pattern.
- **Response:** Added to watchlist / IOC rules

### `opsbox8097.com` - MEDIUM (score 40/100)

- **Type / scope:** DOMAIN / external   **Action:** `MONITOR`
- **Detections:** `NXDOMAIN_ANOMALY`
- **MITRE ATT&CK:** `T1568.002`   **Window:** 2026-09-11 20:07:40 UTC - 2026-09-11 20:07:40 UTC
- **Peers:** `10.9.11.135`   **Ports:** n/a
- **VirusTotal:** 0 malicious / 92 engines - https://www.virustotal.com/gui/domain/opsbox8097.com
- **Evidence:**
  - 15 NXDOMAIN responses for opsbox8097.com
- **What happened:** Domain opsbox8097.com exhibited Abnormal NXDOMAIN volume (risk 40/100) involving 1 peer host(s). Kill-chain phase(s) observed: C2 Infrastructure Resolution. Active window 2026-09-11 20:07:40 UTC to 2026-09-11 20:07:40 UTC. Key evidence: 15 NXDOMAIN responses for opsbox8097.com
- **Impact:** Many lookups for names that do not exist can mean malware hunting for a live control domain.
- **Recommended next steps:**
  1. Identify the host making the lookups and review its recent activity.
  2. Block the repeated domains at DNS.
- **Rule out before acting:** Misconfigured software and stale search-domain settings cause the same pattern.
- **Response:** Added to watchlist / IOC rules

## 7. Response Actions

- **Mode:** DRY-RUN (no firewall changes were made; use --enforce)
- **Scripts:** `firewall_rules.sh`, `rollback_firewall.sh`   **IOC rules:** `soar_ioc.rules` (15 rules, validated: yes)

## 8. Methodology & Limitations

- Scoring: highest detection weight + 35% of the remainder, capped at 100. Block policy: public, non-protected entity with score >= 70 or >= 3 VirusTotal engines. Internal hosts are never auto-blocked (flagged INVESTIGATE).
- Beaconing: >= 5 connections, coefficient of variation <= 0.25. Exfil: >= 1.00 MB outbound with upload/download ratio >= 2.0. Scans: >= 15 ports or 10 hosts.
- Offline analysis sees only what is in the capture. Encrypted payloads, missing handshakes, and truncated captures reduce coverage.
- DNS-name blocking matches plain DNS (UDP/TCP 53) only; it does not stop DoH/DoT.
- AI output is advisory; deterministic policy decides actions. Review all BLOCK decisions before enforcing in production.
