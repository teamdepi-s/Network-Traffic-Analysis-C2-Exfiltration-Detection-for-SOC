#!/usr/bin/env python3
"""Regression scenarios for soar_engine.py.

Builds small synthetic Zeek/Suricata outputs for common situations (clean traffic, scans, brute force,
full infection chain, odd or missing logs) and checks the engine's behaviour. It needs no Zeek, Suricata
or network, so it runs anywhere:   python3 selftest.py
"""
import http.server
import json
import subprocess
import threading
import sys
import tempfile
from pathlib import Path

ENGINE = Path(__file__).with_name("soar_engine.py")
PUB, PUB2 = "45.33.32.156", "185.220.101.5"
T0 = 1_790_000_000.0


def conn(ts, src, dst, dport, state="SF", ob=500, rb=900, dur=1.0, proto="tcp", svc="-", sport=40000):
    return {"ts": ts, "uid": f"C{int(ts * 10) % 10**9}", "id.orig_h": src, "id.orig_p": sport, "id.resp_h": dst,
            "id.resp_p": dport, "proto": proto, "service": svc, "duration": dur, "orig_bytes": ob,
            "resp_bytes": rb, "conn_state": state}


def write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def alert(ts, sid, msg, sev, src, dst, dport=80):
    return {"timestamp": "2026-09-11T20:%02d:%02d.000000+0000" % (int(ts) // 60 % 60, int(ts) % 60), "event_type": "alert",
            "src_ip": src, "src_port": 40000, "dest_ip": dst, "dest_port": dport, "proto": "TCP",
            "alert": {"signature_id": sid, "signature": msg, "severity": sev}}


def run(name, zeek=None, eve=None, fast=None, tsv=None, extra=None, llm=False):
    d = Path(tempfile.mkdtemp(prefix=f"st_{name}_"))
    (d / "zeek").mkdir()
    (d / "suricata").mkdir()
    for log, rows in (zeek or {}).items():
        write_jsonl(d / "zeek" / f"{log}.log", rows)
    for log, text in (tsv or {}).items():
        (d / "zeek" / f"{log}.log").write_text(text, encoding="utf-8")
    if eve:
        write_jsonl(d / "suricata" / "eve.json", eve)
    if fast:
        (d / "suricata" / "fast.log").write_text(fast, encoding="utf-8")
    pcap = d / "x.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20)
    cmd = [sys.executable, str(ENGINE), "--analyze-only", str(d), str(pcap), "-o", str(d), "--no-vt"]
    cmd += (extra or []) if llm else ["--no-llm"] + (extra or [])
    p = subprocess.run(cmd, capture_output=True, text=True)
    rep = d / "report.json"
    data = json.loads(rep.read_text()) if rep.is_file() else None
    return p.returncode, p.stdout + p.stderr, data



class MockOllama(http.server.BaseHTTPRequestHandler):
    """Tiny stand-in for Ollama. MODE 'good' answers from the data; 'liar' invents an IP address."""
    MODE = "good"

    def log_message(self, *a):
        pass

    def _send(self, obj):
        raw = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self._send({"models": [{"name": "mock:1b"}]})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        prompt = json.loads(self.rfile.read(n)).get("prompt", "")
        ip = "9.9.9.9" if self.MODE == "liar" else "10.0.0.7"
        if '"story"' in prompt:
            out = {"story": f"Host {ip} first resolved a suspicious domain, then downloaded an executable and began periodic callbacks "
                            "before uploading a large volume of data to an external server.",
                   "likely_root_cause": "A user likely opened or ran the downloaded executable."}
        else:
            out = {"narrative": f"The host {ip} contacted this entity repeatedly and the evidence shows automated, timer-driven traffic, "
                                "which fits command and control activity.",
                   "confidence": "medium", "benign_possibilities": "A legitimate updater polling on a schedule."}
        self._send({"response": json.dumps(out)})


def start_mock(mode):
    MockOllama.MODE = mode
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockOllama)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/api/generate"


FAILS = []


def check(cond, label):
    print(("  PASS  " if cond else "  FAIL  ") + label)
    if not cond:
        FAILS.append(label)


def inc_for(data, entity):
    return next((i for i in data["incidents"] if i["entity"] == entity), None)


def main():
    # 1. Clean traffic must stay quiet and block nothing.
    print("clean browsing + normal AD chatter")
    rows, dns = [], []
    for i in range(60):
        rows.append(conn(T0 + i * 7.3 + (i % 5) * 1.9, "10.0.0.5", f"93.184.{i % 9}.{10 + i % 7}", 443, svc="ssl"))
    for i in range(40):
        dns.append({"ts": T0 + i * 3, "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.2", "query": f"www.example{i % 6}.com",
                    "qtype_name": "A", "rcode_name": "NOERROR"})
    for i in range(8):
        dns.append({"ts": T0 + 200 + i, "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.2", "qtype_name": "SRV", "rcode_name": "NOERROR",
                    "query": "_ldap._tcp.default-first-site-name._sites.dc._msdcs.corp.example.net"})
    rc, out, data = run("clean", zeek={"conn": rows, "dns": dns})
    check(rc == 0 and data is not None, "engine exits cleanly")
    check(data and not any(i["action"] == "BLOCK" for i in data["incidents"]), "no BLOCK recommended")
    check(data and not any(i["entity"].endswith("corp.example.net") for i in data["incidents"]), "internal AD domain not flagged")

    # 2. External port scan against an internal host.
    print("external port scan")
    rows = [conn(T0 + i * 0.05, PUB, "10.0.0.5", 1000 + i, state="REJ", ob=0, rb=0, dur=0.0, sport=50000 + i) for i in range(60)]
    rc, out, data = run("scan", zeek={"conn": rows})
    i = inc_for(data, PUB) if data else None
    check(i is not None and any(d.startswith("PORT_SCAN") for d in i["detections"]), "scanner flagged as PORT_SCAN")
    check(data and "10.0.0.5" in data.get("kill_chains", {}), "scanned internal host appears in kill_chains")

    # 3. SSH brute force.
    print("ssh brute force")
    rows = [conn(T0 + i * 0.5, PUB, "10.0.0.5", 22, state="RSTO", ob=300, rb=200, dur=0.4, svc="ssh", sport=41000 + i) for i in range(40)]
    rc, out, data = run("ssh", zeek={"conn": rows})
    i = inc_for(data, PUB) if data else None
    check(i is not None and any(d in i["detections"] for d in ("BRUTE_FORCE", "SSH_BRUTE_FORCE", "DOS_FLOOD")), "brute force detected")

    # 4. Full infection chain over plain HTTP with a hashed executable.
    print("infection chain with hashed executable")
    conns = [conn(T0 + 30 + k * 60.0, "10.0.0.7", PUB2, 443, svc="ssl", sport=42000 + k) for k in range(9)]
    conns.append(conn(T0 + 10, "10.0.0.7", PUB2, 80, svc="http", ob=400, rb=204800))
    conns.append(conn(T0 + 700, "10.0.0.7", PUB, 80, svc="http", ob=6_000_000, rb=4000, dur=90))
    http = [{"ts": T0 + 10, "id.orig_h": "10.0.0.7", "id.resp_h": PUB2, "id.resp_p": 80, "method": "GET", "host": "dl.bad-example.org",
             "uri": "/update.exe", "status_code": 200, "user_agent": "Mozilla/5.0"}]
    files = [{"ts": T0 + 11, "fuid": "F1", "tx_hosts": [PUB2], "rx_hosts": ["10.0.0.7"], "mime_type": "application/x-dosexec",
              "filename": "update.exe", "total_bytes": 204800, "source": "HTTP", "sha256": "a" * 64, "md5": "b" * 32, "sha1": "c" * 40}]
    dns = [{"ts": T0 + 5, "id.orig_h": "10.0.0.7", "id.resp_h": "10.0.0.2", "query": "dl.bad-example.org", "qtype_name": "A",
            "rcode_name": "NOERROR", "answers": [PUB2]}]
    rc, out, data = run("chain", zeek={"conn": conns, "http": http, "files": files, "dns": dns})
    tl = (data or {}).get("kill_chains", {}).get("10.0.0.7")
    check(tl is not None, "infected host has a timeline")
    check(tl and len([p for p in tl["phase_chain"].split(" -> ")]) >= 3, "timeline spans 3+ phases")
    check(tl and any(f.get("sha256") == "a" * 64 for f in tl["artifacts"]), "file hash carried into the timeline")
    host = inc_for(data, "10.0.0.7") if data else None
    check(host is None or host["action"] != "BLOCK", "internal host is never auto-blocked")

    # 5. Degenerate inputs must never crash.
    print("degenerate inputs")
    rc, out, data = run("onlyconn", zeek={"conn": [conn(T0, "10.0.0.5", "10.0.0.6", 445)]})
    check(rc == 0 and data is not None, "only conn.log present")
    rc, out, data = run("empty")
    check(rc == 0 and data is not None and data["incidents"] == [], "no logs at all gives an empty report")
    rc, out, data = run("junk", zeek={"conn": [{"ts": "x", "id.orig_h": "not-an-ip", "id.resp_h": None}]})
    check(rc == 0, "malformed rows are skipped")

    # 6. Classic TSV Zeek format.
    print("tab-separated zeek log")
    hdr = "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\n"
    body = "".join(f"{T0 + i * 0.05}\tC{i}\t{PUB}\t{50000 + i}\t10.0.0.5\t{1000 + i}\ttcp\t-\t0.0\t0\t0\tREJ\n" for i in range(60))
    rc, out, data = run("tsv", tsv={"conn": hdr + body})
    check(data and inc_for(data, PUB) is not None, "TSV conn.log parsed and scan found")

    # 7. IPv6 and suricata fast.log only.
    print("ipv6 and fast.log")
    rows = [conn(T0 + i * 0.05, "2001:db8:1::5", "fd00::10", 2000 + i, state="REJ", ob=0, rb=0, dur=0.0, sport=50000 + i) for i in range(5)]
    rc, out, data = run("v6", zeek={"conn": rows})
    check(rc == 0, "IPv6 addresses do not crash the engine")
    fast = "09/11/2026-20:00:10.000000  [**] [1:2024897:3] ET MALWARE Win32/Foo CnC Checkin [**] [Classification: A Network Trojan was detected] [Priority: 1] {TCP} 10.0.0.9:51000 -> 45.33.32.156:80\n"
    rc, out, data = run("fast", fast=fast)
    check(data and inc_for(data, PUB) is not None, "fast.log alert becomes an incident")

    # 8. Shared hosting must not be auto-blocked on weak evidence.
    print("shared hosting heuristic")
    shared = "93.184.216.34"
    conns = [conn(T0 + k * 48.0, "10.0.0.8", shared, 443, svc="ssl", sport=43000 + k) for k in range(9)]
    ssl = [{"ts": T0 + k, "id.orig_h": "10.0.0.8", "id.resp_h": shared, "id.resp_p": 443, "server_name": f"site{k}.example.org",
            "version": "TLSv13"} for k in range(6)]
    eve = [alert(5, 2024897, "ET MALWARE Win32/Foo CnC Checkin", 1, "10.0.0.8", shared, 443)]
    rc, out, data = run("shared", zeek={"conn": conns, "ssl": ssl}, eve=eve)
    i = inc_for(data, shared) if data else None
    check(i is not None and i["action"] != "BLOCK", "IP serving 6 unrelated names is not auto-blocked")
    conns2 = conns
    rc, out, data = run("single", zeek={"conn": conns2}, eve=eve)
    i = inc_for(data, shared) if data else None
    check(i is not None, "same evidence without shared-hosting signal is still reported")

    # 8b. Known-malware signatures must be decisive without VirusTotal (regression: NetSupport RAT capture).
    print("known malware signature without threat intel")
    c2, dl = "93.152.209.36", "94.26.0.162"
    eve = [alert(5, 2035892, "ET REMOTE_ACCESS NetSupport Remote Admin Checkin", 3, "10.0.0.8", c2, 443),
           alert(6, 2013926, "ET INFO HTTP traffic on port 443 (POST)", 2, "10.0.0.8", c2, 443),
           alert(2, 2033355, "ET INFO Windows Powershell User-Agent Usage", 3, "10.0.0.8", dl, 80),
           alert(3, 9100100, "ANOM DNS Very long query name (possible tunneling/exfil)", 2, "10.0.0.8", "10.0.0.2", 53)]
    rc, out, data = run("netsupport", zeek={"conn": [conn(T0 + k, "10.0.0.8", c2, 443, svc="ssl", sport=43000 + k) for k in range(5)]}, eve=eve)
    i = inc_for(data, c2) if data else None
    check(i is not None and i["action"] == "BLOCK" and i["score"] >= 70, "NetSupport check-in is BLOCK without VirusTotal")
    h = inc_for(data, "10.0.0.8") if data else None
    check(h is not None and h["action"] == "INVESTIGATE", "internal host talking to a block-worthy entity is INVESTIGATE")
    tl = data["kill_chains"].get("10.0.0.8") if data else None
    blk = next((c for c in tl["containment"] if c.startswith("Block")), "") if tl else ""
    check(c2 in blk and "10.0.0." not in blk, "containment lists the C2 and no internal addresses")

    check(i is not None and i.get("family") == "NetSupport", "malware family taken from the signature name")

    # 8c. Offline threat feeds (abuse.ch) flag a contacted address that no rule fired on.
    print("threat feeds")
    fd = Path(tempfile.mkdtemp(prefix="st_feeds_"))
    (fd / "feodo_ipblocklist.txt").write_text("# Feodo\n185.220.101.7\n", encoding="utf-8")
    (fd / "urlhaus_hostfile.txt").write_text("# URLhaus\n127.0.0.1\tbad-payload.example.net\n", encoding="utf-8")
    zc = [conn(T0 + k * 5, "10.0.0.9", "185.220.101.7", 443, svc="ssl", sport=44000 + k) for k in range(3)]
    zd = [{"ts": T0 + 1, "id.orig_h": "10.0.0.9", "id.resp_h": "10.0.0.2", "id.resp_p": 53, "proto": "udp",
           "query": "cdn.bad-payload.example.net", "qtype_name": "A", "rcode_name": "NOERROR", "answers": ["198.51.100.9"]}]
    rc, out, data = run("feeds", zeek={"conn": zc, "dns": zd}, extra=["--feeds", str(fd)])
    i = inc_for(data, "185.220.101.7") if data else None
    check(i is not None and i["action"] == "BLOCK" and "FEED_MATCH" in i["detections"], "IP listed by Feodo is BLOCK without any IDS alert")
    d2 = inc_for(data, "bad-payload.example.net") if data else None
    check(d2 is not None and "FEED_MATCH" in d2["detections"], "queried URLhaus domain (parent match) is reported")
    rc, out, data = run("nofeeds", zeek={"conn": zc}, extra=["--feeds", str(fd / "missing")])
    check(rc == 0 and data is not None and inc_for(data, "185.220.101.7") is None, "missing feed directory is harmless")

    # 9. AI narratives: used when grounded in the evidence, discarded when they invent an indicator.
    print("ai narratives")
    from_chain = dict(zeek={"conn": [conn(T0 + 30 + k * 60.0, "10.0.0.7", PUB2, 443, svc="ssl", sport=42000 + k) for k in range(9)]
                            + [conn(T0 + 10, "10.0.0.7", PUB2, 80, svc="http", ob=400, rb=204800),
                               conn(T0 + 700, "10.0.0.7", PUB, 80, svc="http", ob=6_000_000, rb=4000, dur=90)],
                            "files": [{"ts": T0 + 11, "fuid": "F1", "tx_hosts": [PUB2], "rx_hosts": ["10.0.0.7"],
                                       "mime_type": "application/x-dosexec", "filename": "update.exe", "total_bytes": 204800,
                                       "source": "HTTP", "sha256": "a" * 64}]})
    srv, url = start_mock("good")
    rc, out, data = run("ai_good", extra=["--ollama-url", url, "--ollama-model", "mock:1b"], llm=True, **from_chain)
    srv.shutdown()
    top = data["incidents"][0] if data and data["incidents"] else None
    check(top is not None and all("brief" in i for i in data["incidents"]), "every incident has a rule-based analyst brief")
    check(any(i.get("ai") and i["ai"]["verified"] for i in data["incidents"]), "grounded AI narrative is kept")
    tl = data["kill_chains"].get("10.0.0.7") if data else None
    check(tl is not None and tl.get("story") and tl.get("containment"), "chain has a deterministic story and containment")
    check(tl is not None and tl.get("ai") and tl["ai"]["verified"], "grounded AI chain story is kept")
    srv, url = start_mock("liar")
    rc, out, data = run("ai_liar", extra=["--ollama-url", url, "--ollama-model", "mock:1b"], llm=True, **from_chain)
    srv.shutdown()
    check(data and not any(i.get("ai") for i in data["incidents"]), "narrative with an invented IP is discarded")
    check(data and data["kill_chains"].get("10.0.0.7", {}).get("ai") is None, "chain story with an invented IP is discarded")
    check(data and all(i["brief"]["next_steps"] for i in data["incidents"]), "brief still present when AI output is rejected")
    rc, out, data = run("noai", **from_chain)
    check(data and all(i.get("ai") is None for i in data["incidents"]) and all("brief" in i for i in data["incidents"]),
          "--no-llm still produces briefs")

    srv, url = start_mock("good")
    rc, out, data = run("ai_later", extra=["--ollama-url", url, "--ollama-model", "mock:1b", "--ai-later"], llm=True, **from_chain)
    srv.shutdown()
    check(rc == 0 and data is not None and data["meta"].get("AI status") == "complete", "--ai-later finishes and marks the AI status complete")
    check(data is not None and any(i.get("ai") for i in data["incidents"]), "--ai-later report is updated with narratives")

    print()
    print("ALL PASSED" if not FAILS else f"{len(FAILS)} FAILED")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
