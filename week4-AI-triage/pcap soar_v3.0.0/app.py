#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PCAP SOAR Web Console - Multi-page SOC console for Kali Linux.

Orchestrates Zeek, Suricata, VirusTotal Enrichment, Local Ollama AI Triage,
and iptables (SOAR_BLOCK chain) active response with live subprocess log
streaming, manual firewall overrides (with confirmation), telemetry
inspection, charts, and run history / export.
"""
from __future__ import annotations

import codecs
import gzip
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pandas as pd
import requests
import streamlit as st

try:
    from zoneinfo import ZoneInfo
except ImportError:  # Python < 3.9 fallback (shouldn't happen on modern Kali)
    ZoneInfo = None  # type: ignore[assignment]

# ==============================================================================
# DYNAMIC PATH ANCHORING
# ==============================================================================
BASE_DIR = Path(os.path.dirname(os.path.abspath(__file__)))
ENGINE_PATH = BASE_DIR / "soar_engine.py"
RULES_DIR = BASE_DIR / "rules"
UPLOADS_DIR = BASE_DIR / "uploads"
OUTPUT_DIR = BASE_DIR / "soar_output"
DEFAULT_RULE_SRC = BASE_DIR / "pcap-anomaly.rules"

SURICATA_CONFIGS = [
    "/etc/suricata/suricata.yaml",
    "/usr/local/etc/suricata/suricata.yaml",
    "/opt/suricata/etc/suricata/suricata.yaml",
]
OLLAMA_MODEL = "qwen2.5:3b"
OLLAMA_BASE_URL = "http://localhost:11434"
SOAR_CHAIN = "SOAR_BLOCK"
APP_VERSION = "3.0.0"

STAGE_LABELS = [
    ("[1/5]", "Zeek & Suricata", "radar"),
    ("[2/5]", "Behavioral Correlation", "git-merge"),
    ("[3/5]", "VirusTotal Enrichment", "shield"),
    ("[4/5]", "Ollama AI Triage", "cpu"),
    ("[5/5]", "Firewall Mitigation", "lock"),
]

PCAP_MAGIC_OK = {bytes.fromhex(x) for x in ("a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a")}


def ensure_directories() -> None:
    """Initialize required runtime directories and seed default rules."""
    for directory in (RULES_DIR, UPLOADS_DIR, OUTPUT_DIR):
        directory.mkdir(parents=True, exist_ok=True)
    target_default = RULES_DIR / "pcap-anomaly.rules"
    if not target_default.is_file() and DEFAULT_RULE_SRC.is_file():
        shutil.copy2(DEFAULT_RULE_SRC, target_default)


def local_now_str() -> str:
    """Best-effort local-time string for the header; falls back to UTC."""
    now_utc = datetime.now(timezone.utc)
    tzname = os.environ.get("TZ")
    if ZoneInfo is not None and tzname:
        try:
            return now_utc.astimezone(ZoneInfo(tzname)).strftime("%Y-%m-%d %H:%M %Z")
        except Exception:
            pass
    return now_utc.strftime("%Y-%m-%d %H:%M UTC")


def notify(message: str, *, kind: str = "success") -> None:
    """Transient toast when available, falling back to a persistent banner."""
    icon = {"success": ":material/check_circle:", "error": ":material/error:",
            "warning": ":material/warning:", "info": ":material/info:"}.get(kind, ":material/info:")
    toast_fn = getattr(st, "toast", None)
    if callable(toast_fn):
        try:
            toast_fn(message, icon=icon)
            return
        except Exception:
            pass
    getattr(st, kind if kind in ("success", "error", "warning", "info") else "info")(message)


# ==============================================================================
# SYSTEM HEALTH & PRIVILEGE DIAGNOSTICS
# ==============================================================================
def find_binary(names: List[str], extra_dirs: List[str]) -> Optional[str]:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    for directory in extra_dirs:
        for name in names:
            candidate = Path(directory) / name
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return None


def check_system_health(model_name: str = OLLAMA_MODEL) -> Dict[str, Dict[str, Any]]:
    """Verify Suricata, Zeek, Ollama service/model, and root privilege status."""
    suri_bin = find_binary(["suricata"], ["/usr/local/bin", "/opt/suricata/bin"])
    zeek_bin = find_binary(["zeek", "bro"], ["/opt/zeek/bin", "/usr/local/zeek/bin", "/usr/local/bin"])

    ollama_active = False
    model_ready = False
    available_models: List[str] = []
    try:
        resp = requests.get(
            f"{OLLAMA_BASE_URL}/api/tags",
            timeout=2.5,
            proxies={"http": None, "https": None},
        )
        if resp.status_code == 200:
            ollama_active = True
            payload = resp.json()
            available_models = [m.get("name", "") for m in payload.get("models", []) if m.get("name")]
            base_target = model_name.split(":")[0]
            model_ready = any(
                m == model_name or m.split(":")[0] == base_target for m in available_models
            )
    except (requests.RequestException, ValueError):
        ollama_active = False

    is_root = getattr(os, "geteuid", lambda: 1)() == 0
    can_sudo_iptables = is_root
    if not is_root and shutil.which("sudo") and shutil.which("iptables"):
        try:
            can_sudo_iptables = subprocess.run(
                ["sudo", "-n", "iptables", "-L", "-n"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
            ).returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            can_sudo_iptables = False

    return {
        "suricata": {"active": bool(suri_bin), "detail": suri_bin or "not found"},
        "zeek": {"active": bool(zeek_bin), "detail": zeek_bin or "not found"},
        "ollama": {
            "active": ollama_active and model_ready,
            "service_up": ollama_active,
            "model_ready": model_ready,
            "detail": (
                f"{model_name} ready"
                if (ollama_active and model_ready)
                else (f"service up, missing {model_name}" if ollama_active else "daemon unreachable")
            ),
        },
        "privilege": {
            "active": is_root or can_sudo_iptables,
            "detail": (
                "root (UID 0)" if is_root
                else ("non-root, passwordless sudo for iptables OK" if can_sudo_iptables
                      else "non-root, no passwordless sudo - firewall actions will fail")
            ),
        },
    }


def validate_suricata_rule(rule_path: Path) -> Tuple[bool, str]:
    """Validate a Suricata rule file using `suricata -T -S <rule_path>`."""
    suri_bin = find_binary(["suricata"], ["/usr/local/bin", "/opt/suricata/bin"])
    if not suri_bin:
        return False, "Suricata binary not found on system."
    config = next((c for c in SURICATA_CONFIGS if Path(c).is_file()), None)
    with tempfile.TemporaryDirectory() as tmpdir:
        cmd = [suri_bin]
        if config:
            cmd += ["-c", config]
        cmd += ["-T", "-S", str(rule_path), "-l", tmpdir]
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=60,
            )
            tail = "\n".join(proc.stdout.strip().splitlines()[-10:])
            return proc.returncode == 0, tail or "Syntax check completed."
        except (subprocess.TimeoutExpired, OSError) as exc:
            return False, str(exc)


def check_pcap_magic(path: Path) -> Optional[str]:
    """Mirror soar_engine's header sanity check so the UI can warn before a run."""
    try:
        magic = path.read_bytes()[:4] if path.stat().st_size >= 4 else b""
    except OSError:
        return None
    if magic[:2] == b"\x1f\x8b":
        return "This file looks gzip-compressed, not a raw PCAP. Decompress it first or Zeek/Suricata will likely fail."
    if magic not in PCAP_MAGIC_OK:
        return "This file does not have a standard PCAP/PCAPNG header. The engines may reject it."
    return None


# ==============================================================================
# IPTABLES (SOAR_BLOCK CHAIN) CONTROL & INSPECTION
# ==============================================================================
def _run_iptables(argv: List[str]) -> Tuple[int, str]:
    is_root = getattr(os, "geteuid", lambda: 1)() == 0
    prefix = [] if is_root else ["sudo", "-n"]
    try:
        proc = subprocess.run(
            prefix + argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=10,
        )
        return proc.returncode, proc.stdout or ""
    except (subprocess.TimeoutExpired, OSError) as exc:
        return 127, str(exc)


def _dns_wire_hex(domain: str) -> Optional[str]:
    parts = domain.strip(".").lower().split(".")
    if not parts or any((not p) or len(p) > 63 for p in parts):
        return None
    try:
        raw = b"".join(bytes([len(p)]) + p.encode("ascii") for p in parts) + b"\x00"
    except UnicodeEncodeError:
        return None
    return "|" + " ".join(f"{b:02x}" for b in raw) + "|"


def get_active_soar_blocks() -> Tuple[Set[str], Set[str]]:
    """Inspect kernel iptables/ip6tables SOAR_BLOCK chain for active IP/Domain blocks."""
    blocked_ips: Set[str] = set()
    blocked_hex: Set[str] = set()
    ip_pattern = re.compile(r"-A\s+SOAR_BLOCK\s+-[sd]\s+([0-9a-fA-F:.]+)(?:/(?:32|128))?\s+-j\s+DROP")
    hex_pattern = re.compile(r'--hex-string\s+"(\|[^"]+\|)"')

    for tool in ("iptables", "ip6tables"):
        if not shutil.which(tool):
            continue
        rc, out = _run_iptables([tool, "-S", SOAR_CHAIN])
        if rc != 0:
            continue
        for line in out.splitlines():
            m_ip = ip_pattern.search(line)
            if m_ip:
                blocked_ips.add(m_ip.group(1))
            m_hex = hex_pattern.search(line)
            if m_hex:
                blocked_hex.add(m_hex.group(1).lower())
    return blocked_ips, blocked_hex


def is_entity_blocked_in_kernel(entity: str, etype: str, blocked_ips: Set[str], blocked_hex: Set[str]) -> bool:
    if etype == "IP":
        return entity in blocked_ips
    hexs = _dns_wire_hex(entity)
    return bool(hexs and hexs.lower() in blocked_hex)


def _ensure_soar_chain(tool: str) -> Tuple[bool, str]:
    rc, _ = _run_iptables([tool, "-L", SOAR_CHAIN, "-n"])
    if rc != 0:
        rc_new, out_new = _run_iptables([tool, "-N", SOAR_CHAIN])
        if rc_new != 0:
            return False, f"Failed to create {SOAR_CHAIN} via {tool}: {out_new.strip()}"
    for hook in ("INPUT", "OUTPUT", "FORWARD"):
        rc_chk, _ = _run_iptables([tool, "-C", hook, "-j", SOAR_CHAIN])
        if rc_chk != 0:
            rc_ins, out_ins = _run_iptables([tool, "-I", hook, "1", "-j", SOAR_CHAIN])
            if rc_ins != 0:
                return False, f"Failed to hook {hook} via {tool}: {out_ins.strip()}"
    return True, "OK"


def manual_firewall_override(entity: str, etype: str, block: bool) -> Tuple[bool, str]:
    """Manually add or remove an IP or Domain rule in the iptables SOAR_BLOCK chain."""
    if etype == "IP":
        try:
            addr = ipaddress.ip_address(entity)
        except ValueError:
            return False, f"Invalid IP address: {entity}"
        if addr.is_loopback or addr.is_unspecified:
            return False, f"Refused to block protected loopback/unspecified address: {entity}"
        tool = "ip6tables" if addr.version == 6 else "iptables"
        if not shutil.which(tool):
            return False, f"{tool} binary not available."
        if block:
            ok, msg = _ensure_soar_chain(tool)
            if not ok:
                return False, msg
            for flag in ("-s", "-d"):
                rule = [flag, entity, "-j", "DROP"]
                rc_c, _ = _run_iptables([tool, "-C", SOAR_CHAIN] + rule)
                if rc_c != 0:
                    rc_a, out_a = _run_iptables([tool, "-A", SOAR_CHAIN] + rule)
                    if rc_a != 0:
                        return False, f"Failed adding {flag} rule for {entity}: {out_a.strip()}"
            return True, f"Blocked IP {entity} (inbound & outbound DROP in {SOAR_CHAIN})."
        else:
            for flag in ("-s", "-d"):
                rule = [flag, entity, "-j", "DROP"]
                while _run_iptables([tool, "-C", SOAR_CHAIN] + rule)[0] == 0:
                    _run_iptables([tool, "-D", SOAR_CHAIN] + rule)
            return True, f"Unblocked IP {entity} from {SOAR_CHAIN}."

    # Domain override via DNS wire-format hex string match
    hexs = _dns_wire_hex(entity)
    if not hexs:
        return False, f"Cannot encode domain for DNS string match: {entity}"
    for tool in ("iptables", "ip6tables"):
        if not shutil.which(tool):
            continue
        if block:
            ok, msg = _ensure_soar_chain(tool)
            if not ok:
                return False, msg
        for proto in ("udp", "tcp"):
            rule = ["-p", proto, "--dport", "53", "-m", "string", "--algo", "bm", "--hex-string", hexs, "-j", "DROP"]
            if block:
                if _run_iptables([tool, "-C", SOAR_CHAIN] + rule)[0] != 0:
                    _run_iptables([tool, "-A", SOAR_CHAIN] + rule)
            else:
                while _run_iptables([tool, "-C", SOAR_CHAIN] + rule)[0] == 0:
                    _run_iptables([tool, "-D", SOAR_CHAIN] + rule)
    return True, (
        f"Blocked DNS queries for {entity} in {SOAR_CHAIN}."
        if block
        else f"Unblocked DNS queries for {entity} from {SOAR_CHAIN}."
    )


def execute_emergency_rollback(active_run_dir: Optional[Path]) -> Tuple[bool, str]:
    """Execute rollback_firewall.sh if present and flush/delete SOAR_BLOCK chains."""
    logs: List[str] = []
    if active_run_dir:
        rb_script = active_run_dir / "rollback_firewall.sh"
        if rb_script.is_file():
            is_root = getattr(os, "geteuid", lambda: 1)() == 0
            cmd = (["bash", str(rb_script)] if is_root else ["sudo", "-n", "bash", str(rb_script)])
            try:
                proc = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    errors="replace",
                    timeout=15,
                )
                logs.append(f"Executed {rb_script.name} (rc={proc.returncode}): {proc.stdout.strip()}")
            except (subprocess.TimeoutExpired, OSError) as exc:
                logs.append(f"Script execution warning: {exc}")

    # Deterministic kernel chain cleanup regardless of active run directory
    any_error = False
    for tool in ("iptables", "ip6tables"):
        if not shutil.which(tool):
            continue
        for hook in ("INPUT", "OUTPUT", "FORWARD"):
            while _run_iptables([tool, "-C", hook, "-j", SOAR_CHAIN])[0] == 0:
                rc_d, out_d = _run_iptables([tool, "-D", hook, "-j", SOAR_CHAIN])
                if rc_d != 0:
                    any_error = True
                    logs.append(f"{tool} -D {hook}: {out_d.strip()}")
                    break
        _run_iptables([tool, "-F", SOAR_CHAIN])
        _run_iptables([tool, "-X", SOAR_CHAIN])
        logs.append(f"{tool}: {SOAR_CHAIN} chain flushed and removed.")

    return (not any_error), " | ".join(logs)


# ==============================================================================
# TELEMETRY & ARTIFACT LOADERS
# ==============================================================================
FEED_DIR = Path.home() / ".cache" / "pcap_soar" / "feeds"
FEED_SOURCES = {
    "feodo_ipblocklist.txt": ("Feodo Tracker (botnet C2 addresses, extended)", "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.txt"),
    "urlhaus_hostfile.txt": ("URLhaus (malware distribution hosts)", "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/online.csv"),
}


def feed_status() -> List[Dict[str, Any]]:
    out = []
    for fname, (label, _) in FEED_SOURCES.items():
        p = FEED_DIR / fname
        if p.is_file():
            n = sum(1 for ln in p.read_text(encoding="utf-8", errors="replace").splitlines()
                    if ln.strip() and not ln.lstrip().startswith("#"))
            age = (datetime.now().timestamp() - p.stat().st_mtime) / 86400.0
            out.append({"label": label, "count": n, "age": age, "ok": True})
        else:
            out.append({"label": label, "count": 0, "age": None, "ok": False})
    return out


def _urlhaus_hosts(text: str) -> List[str]:
    """Reduce the URLhaus CSV export (one URL per row) to a sorted list of unique hosts."""
    import csv
    from urllib.parse import urlparse
    hosts: Set[str] = set()
    for row in csv.reader(ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")):
        for cell in row:
            if cell.lower().startswith(("http://", "https://")):
                try:
                    h = (urlparse(cell).hostname or "").lower().strip(".")
                except ValueError:
                    h = ""
                if h:
                    hosts.add(h)
                break
    return sorted(hosts)


def update_threat_feeds() -> Tuple[bool, str]:
    """Download the abuse.ch lists. Each file is validated and replaced atomically; failures keep the old copy."""
    FEED_DIR.mkdir(parents=True, exist_ok=True)
    notes, ok_any = [], False
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    for fname, (label, url) in FEED_SOURCES.items():
        try:
            is_urlhaus = "{key}" in url
            if is_urlhaus:
                if not key:  # abuse.ch requires a free Auth-Key for URLhaus downloads
                    notes.append(f"{label}: skipped (needs a free abuse.ch Auth-Key; set ABUSECH_AUTH_KEY)")
                    continue
                url = url.replace("{key}", key)
            r = requests.get(url, timeout=60, headers={"User-Agent": "pcap-soar/3"})
            r.raise_for_status()
            text = r.text
            if len(text) < 20 or text.lstrip().lower().startswith(("<!doctype", "<html")):
                raise ValueError("response was not a list")
            if is_urlhaus:
                hosts = _urlhaus_hosts(text)
                if not hosts:
                    raise ValueError("no hosts found in the export")
                text = "\n".join(hosts) + "\n"
            tmp = FEED_DIR / (fname + ".tmp")
            tmp.write_text(text, encoding="utf-8")
            os.replace(tmp, FEED_DIR / fname)
            n = sum(1 for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#"))
            notes.append(f"{label}: {n:,} entries")
            ok_any = True
        except (requests.RequestException, ValueError, OSError) as exc:
            msg = str(exc).replace(key, "KEY") if key else str(exc)  # never show the key
            notes.append(f"{label}: failed ({msg})")
    return ok_any, "; ".join(notes)


def update_suricata_rules() -> Tuple[bool, str]:
    exe = shutil.which("suricata-update") or find_binary(["suricata-update"], ["/usr/bin", "/usr/local/bin"])
    if not exe:
        return False, "suricata-update is not installed. Install it with: sudo apt install suricata-update"
    cmd = [exe] if os.geteuid() == 0 else ["sudo", "-n", exe]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"suricata-update could not run: {exc}"
    tail = "\n".join((p.stdout + p.stderr).strip().splitlines()[-12:])
    if p.returncode != 0:
        if "password" in tail.lower() or "sudo" in tail.lower():
            return False, "Updating rules needs root. Run once in a terminal: sudo suricata-update"
        return False, tail or f"suricata-update exited with status {p.returncode}"
    return True, tail


def list_ollama_models() -> List[str]:
    try:
        r = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=2.5, proxies={"http": None, "https": None})
        if r.status_code == 200:
            return sorted(m.get("name", "") for m in r.json().get("models", []) if m.get("name"))
    except (requests.RequestException, ValueError):
        pass
    return []


def list_rule_files() -> List[str]:
    if not RULES_DIR.is_dir():
        return []
    return sorted(p.name for p in RULES_DIR.glob("*.rules") if p.is_file())


def list_scan_history() -> List[Path]:
    if not OUTPUT_DIR.is_dir():
        return []
    runs = [
        d for d in OUTPUT_DIR.iterdir()
        if d.is_dir() and ((d / "report.json").is_file() or (d / "report.md").is_file())
    ]
    return sorted(runs, key=lambda p: p.stat().st_mtime, reverse=True)


def sanitize_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", Path(name).name)
    return cleaned or "capture.pcap"


def load_zeek_dataframe(log_path: Optional[Path], max_rows: int = 1000) -> pd.DataFrame:
    """Parse a Zeek TSV or JSON log file into a clean pandas DataFrame."""
    if log_path is None or not log_path.is_file():
        return pd.DataFrame()
    opener = gzip.open if log_path.suffix == ".gz" else open
    sep, unset, empty = "\t", "-", "(empty)"
    fields: List[str] = []
    json_mode: Optional[bool] = None
    rows: List[Dict[str, Any]] = []

    with opener(log_path, "rt", encoding="utf-8", errors="replace") as fh:  # type: ignore[call-overload]
        for raw in fh:
            line = raw.rstrip("\r\n")
            if not line:
                continue
            if json_mode is None:
                json_mode = line.startswith("{")
            if json_mode:
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        rows.append(obj)
                except ValueError:
                    continue
            else:
                if line.startswith("#"):
                    if line.startswith("#separator"):
                        try:
                            sep = codecs.decode(line.split(" ", 1)[1].strip(), "unicode_escape")
                        except (IndexError, UnicodeDecodeError):
                            sep = "\t"
                    else:
                        parts = line.split(sep)
                        if parts[0] == "#fields":
                            fields = parts[1:]
                        elif parts[0] == "#unset_field" and len(parts) > 1:
                            unset = parts[1]
                        elif parts[0] == "#empty_field" and len(parts) > 1:
                            empty = parts[1]
                    continue
                if not fields:
                    continue
                values = line.split(sep)
                if len(values) != len(fields):
                    continue
                rows.append({
                    k: ("" if v in (unset, empty) else v)
                    for k, v in zip(fields, values)
                })
            if len(rows) >= max_rows:
                break

    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows)
    if "ts" in df.columns:
        def _fmt_ts(val: Any) -> str:
            try:
                return datetime.fromtimestamp(float(val), timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            except (TypeError, ValueError):
                return str(val)
        df["ts"] = df["ts"].apply(_fmt_ts)
    return df


def load_suricata_eve_dataframe(eve_path: Path, max_rows: int = 1000) -> pd.DataFrame:
    """Parse Suricata eve.json alert and anomaly events into a DataFrame."""
    if not eve_path.is_file():
        return pd.DataFrame()
    records: List[Dict[str, Any]] = []
    with open(eve_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if '"alert"' not in line and '"anomaly"' not in line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            etype = ev.get("event_type")
            if etype == "alert":
                al = ev.get("alert", {})
                records.append({
                    "timestamp": ev.get("timestamp", ""),
                    "event_type": "alert",
                    "sid": al.get("signature_id", ""),
                    "severity": al.get("severity", ""),
                    "signature": al.get("signature", ""),
                    "category": al.get("category", ""),
                    "proto": ev.get("proto", ""),
                    "src_ip": ev.get("src_ip", ""),
                    "src_port": ev.get("src_port", ""),
                    "dest_ip": ev.get("dest_ip", ""),
                    "dest_port": ev.get("dest_port", ""),
                })
            elif etype == "anomaly":
                an = ev.get("anomaly", {})
                records.append({
                    "timestamp": ev.get("timestamp", ""),
                    "event_type": "anomaly",
                    "sid": "-",
                    "severity": 3,
                    "signature": an.get("event") or an.get("type") or "protocol_anomaly",
                    "category": "Protocol Anomaly",
                    "proto": ev.get("proto", ""),
                    "src_ip": ev.get("src_ip", ""),
                    "src_port": ev.get("src_port", ""),
                    "dest_ip": ev.get("dest_ip", ""),
                    "dest_port": ev.get("dest_port", ""),
                })
            if len(records) >= max_rows:
                break
    df = pd.DataFrame(records)
    # Mixed int/"" values make Arrow serialization fail; use nullable integers so blanks stay empty.
    for col in ("sid", "severity", "src_port", "dest_port"):
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce").astype("Int64")
    return df


def zip_run_directory(run_dir: Path) -> Path:
    """Build (or reuse a fresh) zip archive of a completed run for forensic export."""
    zip_path = run_dir.parent / f"{run_dir.name}.zip"
    if zip_path.is_file() and zip_path.stat().st_mtime >= run_dir.stat().st_mtime:
        return zip_path
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in run_dir.rglob("*"):
            if item.is_file():
                zf.write(item, arcname=str(item.relative_to(run_dir.parent)))
    return zip_path



# ==============================================================================
# EXTRA BACKEND HELPERS FOR THE CONSOLE
# ==============================================================================
import html as _html  # noqa: E402
import altair as alt  # noqa: E402

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_-]{1,63}\.)+[a-z]{2,63}$", re.I)


def esc(value: Any) -> str:
    """HTML-escape anything that originated in network traffic before it reaches unsafe HTML."""
    return _html.escape("" if value is None else str(value), quote=True)


def decode_wire_hex(hex_string: str) -> str:
    """Turn an iptables DNS wire-format hex match (|03 77 77 77 ...|) back into a domain."""
    try:
        raw = bytes.fromhex(hex_string.strip("|").replace(" ", ""))
    except ValueError:
        return hex_string
    parts: List[str] = []
    i = 0
    while i < len(raw) and raw[i]:
        length = raw[i]
        parts.append(raw[i + 1:i + 1 + length].decode("ascii", "replace"))
        i += length + 1
    return ".".join(parts) or hex_string


def classify_indicator(text: str) -> Optional[str]:
    """Return 'IP', 'DOMAIN' or None for a user-typed indicator."""
    candidate = text.strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(candidate)
        return "IP"
    except ValueError:
        pass
    return "DOMAIN" if DOMAIN_RE.match(candidate) else None


def pretty_run(name: str) -> str:
    m = re.match(r"^(.*)_(\d{8})_(\d{6})$", name)
    if not m:
        return name
    stem, d, t = m.groups()
    return f"{stem}  ·  {d[:4]}-{d[4:6]}-{d[6:]} {t[:2]}:{t[2:4]}"


def plural(n: int, one: str, many: Optional[str] = None) -> str:
    return one if n == 1 else (many or one + "s")


@st.cache_data(show_spinner=False)
def _load_report_cached(path: str, mtime: float) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_report(run_dir: Path) -> Optional[Dict[str, Any]]:
    rp = run_dir / "report.json"
    if not rp.is_file():
        return None
    try:
        return _load_report_cached(str(rp), rp.stat().st_mtime)
    except (OSError, ValueError):
        return None


@st.cache_data(ttl=15, show_spinner=False)
def cached_health() -> Dict[str, Dict[str, Any]]:
    return check_system_health(OLLAMA_MODEL)


# ==============================================================================
# DESIGN SYSTEM
# ==============================================================================
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SEV_COLOR = {"CRITICAL": "#dc2626", "HIGH": "#ea580c", "MEDIUM": "#d97706", "LOW": "#2563eb"}
SEV_LABEL = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
ACTION_ORDER = ["BLOCK", "INVESTIGATE", "MONITOR", "LOG"]
ACTION_STYLE = {
    "BLOCK": ("#b91c1c", "#fef2f2"), "BLOCKED": ("#b91c1c", "#fef2f2"),
    "INVESTIGATE": ("#4338ca", "#eef2ff"), "MONITOR": ("#b45309", "#fffbeb"), "LOG": ("#475569", "#f1f5f9"),
}
PHASE_COLOR = {
    "Reconnaissance": "#64748b", "C2 Infrastructure Resolution": "#7c3aed",
    "Initial Access / Credential Access": "#d97706", "Initial Access (Exploitation)": "#d97706",
    "Credential Exposure": "#ca8a04", "Payload Delivery": "#ea580c", "Command & Control": "#dc2626",
    "Command & Control / Covert Channel": "#dc2626", "Exfiltration": "#be123c",
    "Impact (Denial of Service)": "#9f1239", "Confirmed Malicious (Threat Intel)": "#7f1d1d",
}
STAGES = [("[1/5]", "Capture & engines"), ("[2/5]", "Correlation"), ("[3/5]", "Threat intel"),
          ("[4/5]", "Response"), ("[5/5]", "AI narratives")]

CSS = """
<style>
@import url("https://fonts.googleapis.com/css2?family=Manrope:wght@500;600;700;800&family=Inter:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500;600&display=swap");
:root{
  --ink:#0f172a; --ink2:#334155; --muted:#64748b; --faint:#94a3b8; --line:#e2e8f0; --canvas:#f6f7fb; --card:#ffffff;
  --accent:#4f46e5; --accent-hover:#4338ca; --accent-soft:#eef2ff;
  --ok:#059669; --ok-soft:#ecfdf5; --crit:#dc2626; --crit-soft:#fef2f2;
  --head:'Manrope','Inter',system-ui,sans-serif; --body:'Inter',system-ui,-apple-system,'Segoe UI',sans-serif;
  --mono:'IBM Plex Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
html,body,.stApp{background:var(--canvas)!important;color:var(--ink);font-family:var(--body);font-size:15px}
.stApp p,.stApp li,.stApp label{color:var(--ink2)}
.stApp h1,.stApp h2,.stApp h3,.stApp h4{font-family:var(--head);color:var(--ink);letter-spacing:-.015em}
.stApp a{color:var(--accent)}
#MainMenu,footer,[data-testid="stDeployButton"]{visibility:hidden}
header[data-testid="stHeader"]{background:rgba(255,255,255,.88);backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
.block-container{max-width:1280px;padding-top:4.6rem;padding-bottom:3rem}
code{font-family:var(--mono)!important;background:#eef0f6!important;color:var(--ink)!important;border-radius:5px;padding:1px 6px;font-size:.84em}
pre,pre code{font-family:var(--mono)!important}
pre{background:#f8fafc!important;border:1px solid var(--line);border-radius:10px}
pre code{background:transparent!important;padding:0}

/* sidebar */
section[data-testid="stSidebar"]{background:#fff;border-right:1px solid var(--line)}
section[data-testid="stSidebar"] .block-container{padding-top:1.2rem}
.brand{margin:2px 0 18px}
.brand .logo{width:100%;max-width:210px;height:auto;display:block}
.brand-mark{width:38px;height:38px;border-radius:11px;background:linear-gradient(135deg,#4f46e5,#7c3aed 60%,#db2777);
  display:grid;place-items:center;color:#fff;font-size:18px;box-shadow:0 6px 16px rgba(79,70,229,.35)}
.brand-name{font-family:var(--head);font-weight:800;font-size:1.08rem;color:var(--ink);line-height:1.1}
.brand-sub{font-size:.7rem;color:var(--muted);letter-spacing:.06em;text-transform:uppercase;font-weight:600}
.side-label{font-size:.68rem;text-transform:uppercase;letter-spacing:.08em;color:var(--faint);font-weight:700;margin:16px 0 6px}
.dotrow{display:flex;justify-content:space-between;align-items:center;font-size:.82rem;padding:5px 0;color:var(--ink2)}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:8px;background:var(--faint)}
.dot.ok{background:var(--ok)} .dot.bad{background:var(--crit)}

/* cards (st.container(border=True, key="card-*")) */
div[class*="st-key-card-"]{background:var(--card)!important;border:1px solid var(--line)!important;border-radius:16px!important;
  box-shadow:0 1px 2px rgba(15,23,42,.04),0 8px 24px -12px rgba(15,23,42,.08);padding:6px 8px!important}

/* page header */
.ph{margin:2px 0 18px}
.ph-eyebrow{font-size:.7rem;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--accent)}
.ph h1{font-size:1.9rem;font-weight:800;margin:2px 0 4px;padding:0}
.ph p{color:var(--muted);margin:0;font-size:.95rem}

.empty{text-align:center;padding:34px 20px 8px;color:var(--muted)}
.empty-mark{width:112px;height:112px;margin:0 auto 14px;border-radius:50%;display:grid;place-items:center;
  background:radial-gradient(circle at 50% 40%,#eef2ff 0,#f5f3ff 62%,#fff 100%);box-shadow:0 0 0 1px #e0e7ff,0 14px 32px -14px rgba(79,70,229,.45)}
.empty h3{margin:0 0 6px;font-size:1.35rem;font-weight:800;color:var(--ink)}
.empty p{margin:0 auto;max-width:460px;font-size:.93rem;color:var(--muted);line-height:1.55}
.empty-steps{display:flex;justify-content:center;align-items:center;gap:14px;margin:22px 0 22px;flex-wrap:wrap}
.empty-steps span{display:inline-flex;align-items:center;gap:8px;font-size:.8rem;font-weight:600;color:var(--ink2)}
.empty-steps b{width:22px;height:22px;border-radius:50%;display:grid;place-items:center;font-size:.72rem;background:var(--accent-soft);color:var(--accent)}
.empty-steps i{width:28px;height:1px;background:var(--line)}
[data-testid="stPageLink"] a{justify-content:center;border:1px solid var(--accent);background:var(--accent);border-radius:10px;padding:.5rem 1rem}
[data-testid="stPageLink"] a,[data-testid="stPageLink"] a *{color:#fff!important;font-weight:600}
[data-testid="stPageLink"] a:hover{background:var(--accent-hover);border-color:var(--accent-hover)}
/* health tiles */
.hc{display:flex;gap:14px;align-items:center;background:#fff;border:1px solid var(--line);border-radius:14px;padding:16px 18px;height:100%}
.hc-icon{flex:0 0 46px;height:46px;border-radius:50%;display:grid;place-items:center}
.hc.ok .hc-icon{background:var(--ok-soft);color:var(--ok);box-shadow:0 0 0 5px #ecfdf566}
.hc.bad .hc-icon{background:var(--crit-soft);color:var(--crit);box-shadow:0 0 0 5px #fef2f266}
.hc-body{min-width:0}
.hc-title{font-size:.72rem;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);font-weight:700}
.hc-state{font-family:var(--head);font-size:1.12rem;font-weight:800;color:var(--ink);margin:1px 0 2px}
.hc.ok .hc-state{color:#047857}.hc.bad .hc-state{color:#b91c1c}
.hc-title{font-size:.78rem!important;color:var(--ink)!important}
.hc-detail{font-family:var(--mono);font-size:.72rem;color:var(--muted);word-break:break-all;margin-top:3px}
/* assessment */
.assess{background:#fff;border:1px solid var(--line);border-top:4px solid var(--tone);border-radius:16px;padding:20px 24px 16px;margin-bottom:18px;box-shadow:0 1px 2px rgba(15,23,42,.04),0 8px 24px -12px rgba(15,23,42,.08)}
.assess-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px}
.assess-label{font-size:.72rem;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
.assess-status{font-size:.74rem;font-weight:700;border:1px solid;border-radius:999px;padding:3px 12px}
.assess-grid{display:grid;grid-template-columns:120px minmax(0,1.6fr) minmax(0,1fr);gap:24px;align-items:start}
.assess-risk{text-align:center}
.assess-risk .ring{width:92px;height:92px;margin:0 auto}
.assess-risk .ring::before{inset:9px}
.assess-risk .ring span{font-size:1.5rem}
.assess-risk-lbl{font-size:.7rem;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);font-weight:700;margin-top:8px}
.assess-main h2{font-size:1.3rem;font-weight:800;margin:0 0 8px;padding:0;color:var(--ink)}
.assess-main ul{margin:0;padding-left:18px}
.assess-main li{font-size:.88rem;color:var(--ink2);line-height:1.55;margin-bottom:5px}
.assess-main li b{color:var(--ink);font-family:var(--mono);font-weight:600;font-size:.84em}
.assess-kv{margin:0;border-left:1px solid var(--line);padding-left:20px}
.assess-kv div{display:flex;justify-content:space-between;gap:12px;padding:5px 0;border-bottom:1px dashed var(--line)}
.assess-kv div:last-child{border-bottom:none}
.assess-kv dt{font-size:.74rem;color:var(--muted);font-weight:600;white-space:nowrap}
.assess-kv dd{margin:0;font-size:.78rem;color:var(--ink);text-align:right;word-break:break-all;font-family:var(--mono)}
.assess-foot{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px;padding-top:12px;border-top:1px solid var(--line)}
.sevpill{display:inline-flex;align-items:center;gap:7px;font-size:.76rem;font-weight:600;color:var(--ink2);background:#f8fafc;border:1px solid var(--line);border-radius:999px;padding:3px 12px}
.sevpill i{width:8px;height:8px;border-radius:50%;background:var(--c)}
.sevpill b{color:var(--ink)}
@media(max-width:1000px){.assess-grid{grid-template-columns:1fr}.assess-kv{border-left:none;padding-left:0}}
/* hero */
.hero{border-radius:20px;padding:28px 32px;color:#fff;margin-bottom:18px;position:relative;overflow:hidden}
.hero::after{content:"";position:absolute;right:-60px;top:-60px;width:260px;height:260px;border-radius:50%;background:rgba(255,255,255,.10)}
.hero-crit{background:linear-gradient(135deg,#7f1d1d,#dc2626)} .hero-high{background:linear-gradient(135deg,#9a3412,#ea580c)}
.hero-med{background:linear-gradient(135deg,#92400e,#d97706)} .hero-ok{background:linear-gradient(135deg,#065f46,#059669)}
.hero-none{background:linear-gradient(135deg,#3730a3,#6366f1)}
.hero-eyebrow{font-size:.72rem;letter-spacing:.12em;text-transform:uppercase;font-weight:700;opacity:.85}
.hero h2{color:#fff!important;font-size:1.85rem;font-weight:800;margin:6px 0 8px;padding:0;max-width:760px}
.hero p{color:rgba(255,255,255,.88)!important;margin:0;max-width:760px;font-size:.98rem}

/* stat tiles */
.stat{background:#fff;border:1px solid var(--line);border-radius:14px;padding:16px 18px 14px 22px;position:relative;overflow:hidden;height:100%}
.stat::before{content:"";position:absolute;left:0;top:0;bottom:0;width:5px;background:var(--tone,#4f46e5)}
.stat-label{font-size:.72rem;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);font-weight:700}
.stat-value{font-family:var(--head);font-size:2rem;font-weight:800;color:var(--ink);line-height:1.15;margin:4px 0 2px}
.stat-sub{font-size:.78rem;color:var(--muted)}

/* chips, pills */
.chip{display:inline-block;background:#f1f5f9;color:#334155;border-radius:999px;padding:2px 10px;font-size:.72rem;font-weight:600;margin:2px 5px 2px 0}
.chip.mono{font-family:var(--mono);font-weight:500} .chip.acc{background:var(--accent-soft);color:var(--accent)}
.pill{display:inline-block;border-radius:8px;padding:3px 10px;font-size:.72rem;font-weight:700;letter-spacing:.04em;white-space:nowrap}

/* threat cards */
.tc{display:flex;gap:16px;align-items:center;background:#fff;border:1px solid var(--line);border-left:5px solid var(--c);
  border-radius:14px;padding:12px 16px;margin-bottom:10px}
.tc-main{flex:1;min-width:0}
.tc-entity{font-family:var(--mono);font-weight:600;font-size:.95rem;color:var(--ink);word-break:break-all}
.tc-meta{font-size:.76rem;color:var(--muted);margin:2px 0 4px}
.tc-side{display:flex;flex-direction:column;align-items:center;gap:6px}
.ring{--p:0;--c:#4f46e5;width:54px;height:54px;border-radius:50%;background:conic-gradient(var(--c) calc(var(--p)*1%),#e2e8f0 0);
  display:grid;place-items:center;position:relative}
.ring::before{content:"";position:absolute;inset:6px;background:#fff;border-radius:50%}
.ring span{position:relative;font-family:var(--head);font-weight:800;font-size:.92rem;color:var(--ink)}

/* chain chips */
.chain{display:flex;flex-wrap:wrap;align-items:center;gap:4px;margin:4px 0}
.chain .arrow{color:var(--faint);font-weight:700;margin:0 2px}
.phase{display:inline-block;border-radius:8px;padding:3px 10px;font-size:.74rem;font-weight:700;color:#fff;background:var(--c,#475569)}

/* stepper */
.steps{display:flex;margin:8px 0 6px}
.step{flex:1;text-align:center;position:relative}
.step::before{content:"";position:absolute;top:16px;left:-50%;width:100%;height:3px;background:var(--line)}
.step:first-child::before{display:none}
.step.done::before,.step.run::before{background:var(--ok)}
.step .dotn{width:34px;height:34px;border-radius:50%;margin:0 auto;display:grid;place-items:center;font-weight:700;font-size:.82rem;
  background:#fff;border:2px solid var(--line);color:var(--muted);position:relative;z-index:1}
.step.run .dotn{border-color:var(--accent);color:var(--accent);box-shadow:0 0 0 5px var(--accent-soft)}
.step.done .dotn{background:var(--ok);border-color:var(--ok);color:#fff}
.step.fail .dotn{background:var(--crit);border-color:var(--crit);color:#fff}
.step .lbl{font-size:.8rem;font-weight:700;margin-top:8px;color:var(--ink2)}
.step .st{font-size:.66rem;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}

/* timeline */
.tl{margin:8px 0 0 10px;padding-left:28px;border-left:2px solid var(--line)}
.tl-item{position:relative;padding-bottom:24px}
.tl-dot{position:absolute;left:-39px;top:2px;width:18px;height:18px;border-radius:50%;background:var(--c);border:3px solid #fff;box-shadow:0 0 0 2px var(--c)}
.tl-time{font-family:var(--mono);font-size:.74rem;color:var(--muted)}
.tl-title{font-size:.92rem;font-weight:600;color:var(--ink);margin:3px 0}
.tl-text{font-size:.82rem;color:var(--ink2);line-height:1.5}
.artifact{margin-top:8px;background:#0f172a;color:#e2e8f0;border-radius:10px;padding:10px 12px;font-family:var(--mono);font-size:.74rem;word-break:break-all;line-height:1.55}
.artifact b{color:#a5b4fc;font-weight:600}

/* checklist */
.chk{display:flex;gap:10px;align-items:flex-start;padding:7px 0;border-bottom:1px dashed var(--line);font-size:.86rem}
.chk:last-child{border-bottom:none}
.chk .ic{width:24px;height:20px;border-radius:10px;display:grid;place-items:center;font-size:.62rem;font-weight:800;flex-shrink:0;margin-top:1px}
.chk .ic.y{background:var(--ok-soft);color:var(--ok)} .chk .ic.n{background:var(--crit-soft);color:var(--crit)} .chk .ic.w{background:#fffbeb;color:#b45309}
.chk small{display:block;color:var(--muted);font-size:.74rem}

.evi{font-family:var(--mono);font-size:.78rem;background:#f8fafc;border:1px solid var(--line);border-radius:10px;padding:9px 12px;margin:0 0 7px;
  color:var(--ink2);word-break:break-word;line-height:1.5}
.kv{display:grid;grid-template-columns:130px 1fr;gap:6px 14px;font-size:.86rem}
.kv .k{color:var(--muted);font-weight:600}

/* widgets */
div.stButton>button,div.stDownloadButton>button{border-radius:10px;font-weight:600;border:1px solid var(--line);background:#fff;color:var(--ink);transition:all .12s}
div.stButton>button:hover,div.stDownloadButton>button:hover{border-color:var(--accent);color:var(--accent);background:var(--accent-soft)}
div.stButton>button[kind="primary"]{background:var(--accent);border-color:var(--accent);color:#fff}
div.stButton>button[kind="primary"] *,div.stDownloadButton>button[kind="primary"] *{color:#fff!important}
div.stButton>button[kind="primary"]:hover{background:var(--accent-hover);border-color:var(--accent-hover);color:#fff}
div[data-baseweb="input"],div[data-baseweb="select"]>div,div[data-baseweb="textarea"]{border-radius:10px!important;background:#fff!important}
div[data-testid="stDataFrame"]{border:1px solid var(--line);border-radius:12px;overflow:hidden}
div[data-testid="stExpander"]{border:1px solid var(--line);border-radius:12px;background:#fff}
div.stButton>button:disabled{opacity:.45!important;cursor:not-allowed}
button[data-baseweb="tab"]{font-weight:600}
.stAppDeployButton,[data-testid="stAppDeployButton"]{display:none!important}
div[data-testid="stFileUploader"] section{border-radius:12px;background:#fafbff;border:1.5px dashed #c7d2fe}
</style>
"""


LOGO_SVG = (
    '<svg class="logo" viewBox="0 0 236 48" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="PCAP SOAR">'
    '<defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#4f46e5"/>'
    '<stop offset="1" stop-color="#7c3aed"/></linearGradient></defs>'
    '<path d="M24 2 43 9v14c0 11.5-8 19.5-19 23C13 42.500 5 34.500 5 23V9z" fill="url(#lg)"/>'
    '<path d="M10 25h6l3-8 5 15 4-11 2 4h8" fill="none" stroke="#fff" stroke-width="2.600" stroke-linecap="round" stroke-linejoin="round"/>'
    '<circle cx="38" cy="25" r="2.800" fill="#fff"/>'
    '<text x="56" y="31" font-family="Manrope,Inter,sans-serif" font-size="23" font-weight="800" letter-spacing="-0.5" fill="#0f172a">PCAP</text>'
    '<text x="121" y="31" font-family="Manrope,Inter,sans-serif" font-size="23" font-weight="800" letter-spacing="-0.5" fill="#4f46e5">SOAR</text>'
    '</svg>'
)


def page_header(title: str, sub: str = "", eyebrow: str = "") -> None:
    st.markdown(
        f'<div class="ph"><div class="ph-eyebrow">{esc(eyebrow)}</div><h1>{esc(title)}</h1><p>{esc(sub)}</p></div>',
        unsafe_allow_html=True,
    )


def card(name: str):
    return st.container(border=True, key=f"card-{name}")


def stat_html(label: str, value: Any, sub: str = "", tone: str = "#4f46e5") -> str:
    return (f'<div class="stat" style="--tone:{tone}"><div class="stat-label">{esc(label)}</div>'
            f'<div class="stat-value">{esc(value)}</div><div class="stat-sub">{esc(sub)}</div></div>')


ICON_OK = ('<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.800" '
           'stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.500l4.500 4.500L19 7.500"/></svg>')
ICON_BAD = ('<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.800" '
            'stroke-linecap="round" stroke-linejoin="round"><path d="M6.500 6.500l11 11M17.500 6.500l-11 11"/></svg>')


def health_tile_html(title: str, ok: bool, detail: str) -> str:
    cls = "ok" if ok else "bad"
    return (f'<div class="hc {cls}"><div class="hc-icon">{ICON_OK if ok else ICON_BAD}</div>'
            f'<div class="hc-body"><div class="hc-title">{esc(title)}</div>'
            f'<div class="hc-detail">{esc(detail)}</div></div></div>')


def pill_html(text: str, style: Tuple[str, str]) -> str:
    return f'<span class="pill" style="color:{style[0]};background:{style[1]}">{esc(text)}</span>'


def ring_html(score: int, color: str) -> str:
    return f'<div class="ring" style="--p:{int(score)};--c:{color}"><span>{int(score)}</span></div>'


def chips_html(items: List[str], mono: bool = False) -> str:
    cls = "chip mono" if mono else "chip"
    return "".join(f'<span class="{cls}">{esc(i)}</span>' for i in items)


def chain_html(chain: str) -> str:
    phases = [p.strip() for p in chain.split("->") if p.strip()]
    parts = [f'<span class="phase" style="--c:{PHASE_COLOR.get(p, "#475569")}">{esc(p)}</span>' for p in phases]
    return '<div class="chain">' + '<span class="arrow">→</span>'.join(parts) + "</div>"


def threat_card_html(inc: Dict[str, Any], live_blocked: bool) -> str:
    sev = str(inc.get("severity", "LOW"))
    color = SEV_COLOR.get(sev, "#64748b")
    action = "BLOCKED" if live_blocked else str(inc.get("action", "LOG"))
    meta = f'{esc(inc.get("type", "IP"))} · {esc(inc.get("scope", "external"))} · MITRE {esc(inc.get("mitre", "N/A"))}'
    return (
        f'<div class="tc" style="--c:{color}"><div class="tc-main">'
        f'<div class="tc-entity">{esc(inc.get("entity"))}</div><div class="tc-meta">{meta}</div>'
        f'{chips_html([str(d) for d in inc.get("detections", [])[:4]])}</div>'
        f'<div class="tc-side">{ring_html(int(inc.get("score", 0)), color)}'
        f'{pill_html(action, ACTION_STYLE.get(action, ACTION_STYLE["LOG"]))}</div></div>'
    )


def steps_html(states: List[str]) -> str:
    out = []
    for n, ((_, label), state) in enumerate(zip(STAGES, states), 1):
        cls = {"RUNNING": "run", "COMPLETED": "done", "FAILED": "fail"}.get(state, "")
        glyph = "OK" if state == "COMPLETED" else ("!" if state == "FAILED" else str(n))
        out.append(f'<div class="step {cls}"><div class="dotn">{glyph}</div><div class="lbl">{label}</div>'
                   f'<div class="st">{state.title()}</div></div>')
    return '<div class="steps">' + "".join(out) + "</div>"


def timeline_html(events: List[Dict[str, Any]]) -> str:
    items = []
    for ev in events:
        color = PHASE_COLOR.get(str(ev.get("phase")), "#475569")
        verb = "raised" if ev.get("role") == "actor" else "is linked to"
        files_html = ""
        for f in ev.get("files") or []:
            digest = f.get("sha256") or f.get("sha1") or f.get("md5") or "unavailable (Zeek file hashing was not enabled)"
            files_html += (
                f'<div class="artifact"><b>FILE</b> {esc(f.get("filename"))} · {esc(f.get("mime_type"))} · '
                f'{f.get("size_bytes", 0) / 1024:.1f} KB · {esc(str(f.get("direction", "")).replace("->", " → "))}'
                f'<br><b>SHA256</b> {esc(digest)}</div>'
            )
        items.append(
            f'<div class="tl-item" style="--c:{color}"><div class="tl-dot"></div>'
            f'<div class="tl-time">{esc(ev.get("ts_str"))}</div>'
            f'<div class="tl-title"><span class="phase" style="--c:{color}">{esc(ev.get("phase"))}</span> &nbsp;'
            f'{esc(ev.get("title"))}</div>'
            f'<div class="tl-text">Host {verb} <code>{esc(ev.get("detection"))}</code> involving '
            f'<code>{esc(ev.get("counterpart"))}</code> · MITRE <code>{esc(ev.get("mitre"))}</code><br>'
            f'{esc(ev.get("evidence"))}</div>{files_html}</div>'
        )
    return '<div class="tl">' + "".join(items) + "</div>"


# ==============================================================================
# SESSION / SHARED STATE
# ==============================================================================
PAGES: Dict[str, Any] = {}
PERSIST = ["w_vt_key", "w_no_vt", "w_rule", "w_rules_mode", "w_min", "w_watch", "w_block",
           "w_no_llm", "w_mode", "w_llm_limit", "w_model"]


def bind(keys: List[str]) -> None:
    """Restore settings after navigating away (Streamlit drops widget state of hidden pages)."""
    for k in keys:
        saved = st.session_state.get("_s_" + k)
        if k not in st.session_state and saved is not None:
            st.session_state[k] = saved


def save(keys: List[str]) -> None:
    for k in keys:
        if k in st.session_state:
            st.session_state["_s_" + k] = st.session_state[k]


def show_flash() -> None:
    flash = st.session_state.pop("flash", None)
    if flash:
        ok, msg = flash
        notify(msg, kind="success" if ok else "error")


def selected_run() -> Tuple[Optional[Path], Optional[Dict[str, Any]]]:
    name = st.session_state.get("run_select")
    if not name or name == "—":
        return None, None
    run_dir = OUTPUT_DIR / name
    return run_dir, load_report(run_dir)


def live_blocks() -> Tuple[Set[str], Set[str]]:
    try:
        return get_active_soar_blocks()
    except Exception:
        return set(), set()


def stale_report_notice(report: Optional[Dict[str, Any]]) -> bool:
    """Reports from engines older than 2.2 carry no kill-chain data; say so instead of showing empty pages."""
    if report and "kill_chains" not in report:
        ver = report.get("meta", {}).get("Engine version", "unknown")
        st.warning(f"This analysis was produced by an older soar_engine.py (version {ver}) and has no attack-chain "
                   "or file-hash data. Replace soar_engine.py with the current version and run the analysis again.")
        return True
    return False


def real_phases(chain: str) -> List[str]:
    return [p.strip() for p in chain.split("->")
            if p.strip() and p.strip() not in ("IDS-Flagged Activity", "Anomalous Activity", "Single isolated detection")]


def assessment_html(report: Dict[str, Any], run_dir: Optional[Path], multi: List[str]) -> str:
    """Summary card for the Overview page. Every report-derived string is escaped."""
    incidents: List[Dict[str, Any]] = report.get("incidents", [])
    sev = report.get("summary", {}).get("severity", {})
    stats, meta, policy = report.get("stats", {}), report.get("meta", {}), report.get("policy", {})
    chains = report.get("kill_chains", {}) or {}
    peak = max((int(i.get("score", 0)) for i in incidents), default=0)
    crit, high = int(sev.get("CRITICAL", 0)), int(sev.get("HIGH", 0))
    if multi:
        tone, status = "#b91c1c", "Probable compromise"
        head = f"{len(multi)} {plural(len(multi), 'host')} show{'s' if len(multi) == 1 else ''} a multi-stage attack pattern"
    elif crit:
        tone, status, head = "#dc2626", "Critical findings", f"{crit} critical {plural(crit, 'finding')} require attention"
    elif high:
        tone, status, head = "#ea580c", "High-risk activity", f"{high} high-risk {plural(high, 'finding')} worth investigating"
    elif incidents:
        tone, status, head = "#d97706", "Low-risk findings", f"{len(incidents)} lower-risk {plural(len(incidents), 'finding')} to review"
    else:
        tone, status, head = "#059669", "No suspicious activity", "Nothing in this capture crossed the reporting threshold"

    findings: List[str] = []
    for host, tl in sorted(chains.items(), key=lambda kv: -int(kv[1].get("max_score", 0))):
        ph = real_phases(str(tl.get("phase_chain", "")))
        if len(ph) >= 2 and len(findings) < 2:
            findings.append(f"<b>{esc(host)}</b> progressed through {len(ph)} attack phases: {esc(' → '.join(ph[:5]))}.")
    blockers = [i for i in incidents if i.get("action") == "BLOCK"]
    if blockers:
        names = ", ".join(esc(i.get("entity")) for i in sorted(blockers, key=lambda i: -int(i.get("score", 0)))[:2])
        findings.append(f"<b>{len(blockers)}</b> external {plural(len(blockers), 'indicator')} recommended for blocking, led by {names}.")
    seen: Dict[str, Dict[str, Any]] = {}
    for i in incidents:
        for f in i.get("files") or []:
            seen.setdefault(str(f.get("sha256") or f.get("md5") or f.get("filename")), f)
    if seen:
        f0 = next(iter(seen.values()))
        digest = str(f0.get("sha256") or f0.get("sha1") or f0.get("md5") or "")
        tail = f" (SHA-256 {esc(digest[:16])}…)" if digest else ""
        findings.append(f"<b>{len(seen)}</b> executable {plural(len(seen), 'file')} transferred, e.g. {esc(f0.get('filename'))}{tail}.")
    if not findings:
        findings.append("No attack chain, block recommendation or executable transfer was identified.")

    window = " to ".join(x for x in (str(stats.get("first_ts") or "").replace(" UTC", ""), str(stats.get("last_ts") or "").replace(" UTC", "")) if x) or "n/a"
    sha = str(meta.get("SHA-256", ""))
    kv = [("Capture", meta.get("PCAP", run_dir.name if run_dir else "")), ("Window (UTC)", window),
          ("Size", meta.get("Size", "n/a")), ("SHA-256", (sha[:20] + "…") if sha else "n/a"),
          ("Volume", f"{int(stats.get('conn_total', 0)):,} flows · {int(stats.get('suricata_alerts', 0)):,} IDS alerts"),
          ("Mode", ("Enforced" if policy.get("enforce") else "Dry-run") + (f" · {meta['Duration']}" if meta.get("Duration") else ""))]
    sev_pills = "".join(
        f'<span class="sevpill" style="--c:{SEV_COLOR[k]}"><i></i>{k.title()} <b>{int(sev.get(k, 0))}</b></span>' for k in SEV_ORDER)
    return (
        f'<div class="assess" style="--tone:{tone}">'
        '<div class="assess-top"><span class="assess-label">Assessment</span>'
        f'<span class="assess-status" style="color:{tone};background:{tone}14;border-color:{tone}40">{esc(status)}</span></div>'
        '<div class="assess-grid">'
        f'<div class="assess-risk">{ring_html(peak, tone)}<div class="assess-risk-lbl">Peak risk</div></div>'
        f'<div class="assess-main"><h2>{esc(head)}</h2><ul>' + "".join(f"<li>{f}</li>" for f in findings) + "</ul></div>"
        '<dl class="assess-kv">' + "".join(f"<div><dt>{esc(k)}</dt><dd>{esc(v)}</dd></div>" for k, v in kv) + "</dl></div>"
        f'<div class="assess-foot">{sev_pills}</div></div>'
    )


EMPTY_MARK = (
    '<svg viewBox="0 0 48 48" width="76" height="76" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
    '<defs><linearGradient id="eg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#4f46e5"/>'
    '<stop offset="1" stop-color="#7c3aed"/></linearGradient></defs>'
    '<path d="M24 2 43 9v14c0 11.500-8 19.500-19 23C13 42.500 5 34.500 5 23V9z" fill="url(#eg)"/>'
    '<path d="M10 25h6l3-8 5 15 4-11 2 4h8" fill="none" stroke="#fff" stroke-width="2.600" stroke-linecap="round" stroke-linejoin="round"/>'
    '<circle cx="38" cy="25" r="2.800" fill="#fff"/></svg>'
)


def empty_state(title: str, body: str, cta: bool = True) -> None:
    st.markdown(
        f'<div class="empty"><div class="empty-mark">{EMPTY_MARK}</div><h3>{esc(title)}</h3><p>{esc(body)}</p>'
        + ('<div class="empty-steps"><span><b>1</b>Upload a capture</span><i></i><span><b>2</b>Run the analysis</span><i></i>'
           '<span><b>3</b>Review the findings</span></div>' if cta else "")
        + '</div>', unsafe_allow_html=True)
    if cta:
        c = st.columns([1.2, 1, 1.2])[1]
        with c:
            st.page_link(PAGES["analyze"], label="Start a new analysis", icon=":material/rocket_launch:", width="stretch")
        st.write("")


@st.dialog("Confirm firewall change")
def firewall_dialog(items: List[Tuple[str, str]], block: bool) -> None:
    verb = "Block" if block else "Unblock"
    st.markdown(f"**{verb} {len(items)} {plural(len(items), 'indicator')}** in the `{SOAR_CHAIN}` iptables chain:")
    for entity, etype in items[:12]:
        st.markdown(f"- `{entity}` ({etype})")
    if len(items) > 12:
        st.caption(f"… and {len(items) - 12} more")
    private = []
    for entity, etype in items:
        try:
            if etype == "IP" and not ipaddress.ip_address(entity).is_global:
                private.append(entity)
        except ValueError:
            pass
    if block and private:
        st.warning(f"{', '.join(private[:3])} is an internal/non-public address. Blocking it cuts that host off the network.")
    if block:
        st.caption("Takes effect immediately on this machine. Undo any time from Response → Active blocks or Emergency rollback.")
    c1, c2 = st.columns(2)
    if c1.button(verb, type="primary", width="stretch"):
        results = [manual_firewall_override(e, t, block=block) for e, t in items]
        failures = [m for ok, m in results if not ok]
        if failures:
            st.session_state["flash"] = (False, failures[0] + (f" (+{len(failures) - 1} more failed)" if len(failures) > 1 else ""))
        else:
            st.session_state["flash"] = (True, f"{verb}ed {len(items)} {plural(len(items), 'indicator')}.".replace("Blocked", "Blocked").replace("Unblocked", "Unblocked"))
        st.rerun()
    if c2.button("Cancel", width="stretch"):
        st.rerun()


# ==============================================================================
# PIPELINE EXECUTION
# ==============================================================================
def execute_pipeline(pcap: Path, cfg: Dict[str, Any], steps_ph: Any, console_ph: Any) -> Tuple[int, Path, List[str]]:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir = OUTPUT_DIR / f"{pcap.stem}_{stamp}"
    outdir.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, str(ENGINE_PATH), str(pcap), "-o", str(outdir),
           "--set", f"block_score={int(cfg['block'])}", "--set", f"watch_score={int(cfg['watch'])}",
           "--set", f"min_score={int(cfg['min'])}", "--set", f"llm_limit={int(cfg.get('llm_limit', 5))}", "--rules-mode", cfg["rules_mode"],
           "--ollama-model", cfg.get("model") or OLLAMA_MODEL, "--ollama-url", f"{OLLAMA_BASE_URL}/api/generate"]
    rule = cfg.get("rule_path")
    if rule and Path(rule).is_file():
        cmd += ["--rules", str(rule)]
    for flag, on in (("--enforce", cfg["enforce"]), ("--no-vt", cfg["no_vt"]), ("--no-llm", cfg.get("no_llm")),
                     ("--ai-later", not cfg.get("no_llm"))):
        if on:
            cmd.append(flag)
    env = os.environ.copy()
    typed_key = (cfg.get("vt_key") or "").strip()
    if typed_key:  # a key typed in the console wins; otherwise keep any VT_API_KEY already in the environment
        env["VT_API_KEY"] = typed_key
    env["PYTHONUNBUFFERED"] = "1"

    states = ["PENDING"] * 5
    lines: List[str] = [f"$ {' '.join(shlex.quote(c) for c in cmd[:3])} …"]
    steps_ph.markdown(steps_html(states), unsafe_allow_html=True)
    console_ph.code("\n".join(lines), language="bash")
    proc = subprocess.Popen(cmd, cwd=str(BASE_DIR), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1, errors="replace", start_new_session=True)
    assert proc.stdout is not None
    for raw in iter(proc.stdout.readline, ""):
        line = raw.rstrip("\r\n")
        if not line:
            continue
        lines.append(line)
        for idx, (marker, _) in enumerate(STAGES):
            if marker in line:
                for prev in range(idx):
                    states[prev] = "COMPLETED"
                states[idx] = "RUNNING"
                break
        steps_ph.markdown(steps_html(states), unsafe_allow_html=True)
        console_ph.code("\n".join(lines[-160:]), language="bash")
        if "AI narratives continue in the background" in line:
            # The engine detached its output; findings are final, only the prose is still being written.
            lines.append("(AI narratives are being written in the background; open the results now.)")
            for k in range(4):
                states[k] = "COMPLETED"
            states[4] = "RUNNING"
            steps_ph.markdown(steps_html(states), unsafe_allow_html=True)
            console_ph.code("\n".join(lines[-160:]), language="bash")
            try:
                proc.stdout.close()
            except OSError:
                pass
            return 0, outdir, lines
    rc = proc.wait()
    if rc == 0:
        states = ["COMPLETED"] * 5
    else:
        states = ["FAILED" if s == "RUNNING" else s for s in states]
        if "FAILED" not in states:
            states[0] = "FAILED"
    steps_ph.markdown(steps_html(states), unsafe_allow_html=True)
    console_ph.code("\n".join(lines[-160:]), language="bash")
    return rc, outdir, lines


# ==============================================================================
# PAGE: OVERVIEW
# ==============================================================================
def coverage_notes(report: Dict[str, Any]) -> List[str]:
    """Plain-language reasons this analysis may under- or over-state risk."""
    meta = report.get("meta", {})
    notes = []
    if str(meta.get("VirusTotal", "")).lower() == "off":
        notes.append("VirusTotal was off. Scores come from signatures, behaviour and feeds only; a VirusTotal match normally raises "
                     "the score of a malicious address, so turn it on for the most reliable result.")
    if str(meta.get("Threat feeds", "")).startswith("not installed"):
        notes.append("Threat feeds are not installed. Open System and choose Update threat feeds for a free offline cross-check.")
    if str(meta.get("AI model", "")).startswith("off"):
        notes.append("AI narratives were off. The rule-based analyst briefs are complete; only the written stories are missing.")
    return notes


@st.fragment(run_every=8)
def ai_progress_banner(run_dir: Path) -> None:
    """Shows while the engine is still writing narratives in the background, then refreshes the page once."""
    report = load_report(run_dir) or {}
    flag = f"_ai_wait_{run_dir.name}"
    running = report.get("meta", {}).get("AI status") == "running"
    rp = run_dir / "report.json"
    if running and rp.is_file() and datetime.now().timestamp() - rp.stat().st_mtime > 3600:
        running = False  # the background process is gone; do not show a spinner forever
    if running:
        st.session_state[flag] = True
        step = ""
        try:
            lines = [ln for ln in (run_dir / "ai.log").read_text(encoding="utf-8", errors="replace").splitlines() if "AI narrative " in ln]
            step = lines[-1].split("AI narrative ", 1)[1] if lines else ""
        except OSError:
            pass
        st.info("The findings and scores below are final. AI narratives are still being written in the background"
                + (f" ({step.strip()})" if step else "") + "; this page updates by itself.", icon=":material/hourglass_top:")
    elif st.session_state.pop(flag, False):
        st.rerun()


def page_overview() -> None:
    show_flash()
    run_dir, report = selected_run()
    page_header("Overview", "Plain-language assessment of the selected capture.", "Command center")
    if not report:
        with card("empty-overview"):
            empty_state("No analysis selected yet",
                        "Upload a PCAP and run the pipeline, or pick an earlier analysis from the sidebar.")
        return

    stale_report_notice(report)
    if run_dir is not None:
        ai_progress_banner(run_dir)
    notes = coverage_notes(report)
    if notes:
        with st.expander(f"Coverage notes ({len(notes)})", expanded=any("VirusTotal" in n for n in notes)):
            for n in notes:
                st.markdown(f"- {n}")
    incidents: List[Dict[str, Any]] = report.get("incidents", [])
    sev = report.get("summary", {}).get("severity", {})
    stats = report.get("stats", {})
    chains = report.get("kill_chains", {}) or {}
    crit, high = int(sev.get("CRITICAL", 0)), int(sev.get("HIGH", 0))
    blocks = sum(1 for i in incidents if i.get("action") == "BLOCK")
    multi = [h for h, tl in chains.items()
             if len(real_phases(str(tl.get("phase_chain", "")))) >= 3
             or (len(real_phases(str(tl.get("phase_chain", "")))) >= 2
                 and tl.get("max_score", 0) >= report.get("policy", {}).get("block_score", 70))]
    st.markdown(assessment_html(report, run_dir, multi), unsafe_allow_html=True)

    ips, hexes = live_blocks()
    live_count = len(ips) + len(hexes)
    c = st.columns(4, gap="medium")
    tiles = [("Entities flagged", len(incidents), f"{crit} critical · {high} high", "#4f46e5"),
             ("Recommended blocks", blocks, f"{live_count} rules live in firewall", "#dc2626"),
             ("Attack chains", len(multi), "hosts with 3+ kill-chain stages", "#7c3aed"),
             ("Flows analysed", f"{int(stats.get('conn_total', 0)):,}",
              f"{int(stats.get('dns_queries', 0)):,} DNS · {int(stats.get('http_requests', 0)):,} HTTP", "#059669")]
    for col, (lbl, val, s, tn) in zip(c, tiles):
        col.markdown(stat_html(lbl, val, s, tn), unsafe_allow_html=True)
    st.write("")

    left, right = st.columns(2, gap="medium")
    with left:
        with card("sev-mix"):
            st.markdown("##### Severity mix")
            df = pd.DataFrame({"Severity": SEV_ORDER, "Count": [int(sev.get(s, 0)) for s in SEV_ORDER]})
            if df["Count"].sum() == 0:
                st.caption("Nothing to chart.")
            else:
                chart = (alt.Chart(df).mark_arc(innerRadius=62, outerRadius=100, cornerRadius=4)
                         .encode(theta="Count:Q",
                                 color=alt.Color("Severity:N", sort=SEV_ORDER,
                                                 scale=alt.Scale(domain=SEV_ORDER, range=[SEV_COLOR[s] for s in SEV_ORDER]),
                                                 legend=alt.Legend(orient="right", title=None)),
                                 tooltip=["Severity", "Count"]).properties(height=230))
                st.altair_chart(chart, width="stretch")
    with right:
        with card("det-types"):
            st.markdown("##### What was detected")
            counts: Dict[str, int] = {}
            for i in incidents:
                for d in i.get("detections", []):
                    counts[d] = counts.get(d, 0) + 1
            if not counts:
                st.caption("Nothing to chart.")
            else:
                top = sorted(counts.items(), key=lambda kv: -kv[1])[:8]
                df2 = pd.DataFrame(top, columns=["Detection", "Entities"])
                chart2 = (alt.Chart(df2).mark_bar(cornerRadiusEnd=5, color="#4f46e5")
                          .encode(x=alt.X("Entities:Q", axis=alt.Axis(tickMinStep=1, title=None)),
                                  y=alt.Y("Detection:N", sort="-x", title=None, axis=alt.Axis(labelLimit=220)),
                                  tooltip=["Detection", "Entities"]).properties(height=230))
                st.altair_chart(chart2, width="stretch")

    st.write("")
    a, b = st.columns([1.25, 1], gap="medium")
    with a:
        with card("priority"):
            st.markdown("##### Priority threats")
            top5 = sorted(incidents, key=lambda i: -int(i.get("score", 0)))[:5]
            if not top5:
                st.caption("No flagged entities.")
            for inc in top5:
                live = is_entity_blocked_in_kernel(str(inc.get("entity")), str(inc.get("type", "IP")), ips, hexes)
                st.markdown(threat_card_html(inc, live), unsafe_allow_html=True)
            st.page_link(PAGES["threats"], label="Open all threats", icon=":material/arrow_forward:")
    with b:
        with card("chains"):
            st.markdown("##### Attack chains")
            if not chains:
                st.caption("No host showed correlated activity.")
            for host, tl in sorted(chains.items(), key=lambda kv: -int(kv[1].get("max_score", 0)))[:4]:
                st.markdown(f'<div style="margin-bottom:12px"><code>{esc(host)}</code> '
                            f'<span class="chip acc">{int(tl.get("event_count", 0))} events</span>'
                            f'{chain_html(str(tl.get("phase_chain", "")))}</div>', unsafe_allow_html=True)
            st.page_link(PAGES["chains"], label="Open attack chains", icon=":material/arrow_forward:")


# ==============================================================================
# PAGE: NEW ANALYSIS
# ==============================================================================
def page_analyze() -> None:
    show_flash()
    bind(PERSIST)
    health = cached_health()
    page_header("New analysis", "Pick a capture, tune detection and response, then run the five-stage pipeline.", "Analyze")

    left, right = st.columns([1.6, 1], gap="large")
    with left:
        with card("capture"):
            st.markdown("##### 1 · Capture")
            up = st.file_uploader("Drop a .pcap / .pcapng file", type=["pcap", "pcapng", "cap"], key="w_pcap_upload")
            if up is not None:
                sig = (up.name, up.size)
                if st.session_state.get("_pcap_sig") != sig:
                    dest = UPLOADS_DIR / sanitize_filename(up.name)
                    dest.write_bytes(up.getvalue())
                    st.session_state["_pcap_sig"] = sig
                    st.session_state["pcap_path"] = str(dest)
            earlier = sorted((p.name for p in UPLOADS_DIR.iterdir()
                              if p.is_file() and p.suffix.lower() in (".pcap", ".pcapng", ".cap")), reverse=True)
            cur = Path(st.session_state["pcap_path"]).name if st.session_state.get("pcap_path") else None
            if earlier:
                opts = ["—"] + earlier
                choice = st.selectbox("…or reuse an earlier upload", opts, index=opts.index(cur) if cur in opts else 0)
                if choice != "—" and choice != cur:
                    st.session_state["pcap_path"] = str(UPLOADS_DIR / choice)
                    st.rerun()
            pcap_path = Path(st.session_state["pcap_path"]) if st.session_state.get("pcap_path") else None
            if pcap_path and not pcap_path.is_file():
                pcap_path = None
            if pcap_path:
                size = pcap_path.stat().st_size
                st.markdown(f'<span class="chip acc">Staged</span><code>{esc(pcap_path.name)}</code> '
                            f'<span class="chip">{size / 1048576:.2f} MB</span>', unsafe_allow_html=True)
                warn = check_pcap_magic(pcap_path)
                if warn:
                    st.warning(warn)

        with card("config"):
            st.markdown("##### 2 · Configure")
            t_det, t_ti, t_ai, t_resp = st.tabs(["Detection", "Threat intel", "AI narratives", "Response"])
            with t_det:
                rules = list_rule_files()
                if rules and st.session_state.get("w_rule") not in rules:
                    st.session_state["w_rule"] = "pcap-anomaly.rules" if "pcap-anomaly.rules" in rules else rules[0]
                c1, c2 = st.columns([2, 1])
                rule_name = c1.selectbox("Suricata ruleset", rules or ["(none)"], key="w_rule")
                c2.selectbox("Rule mode", ["additive", "exclusive"], key="w_rules_mode",
                             help="additive = your rules + system rules · exclusive = your rules only (faster)")
                s1, s2, s3 = st.columns(3)
                for _k, _v in (("w_min", 20), ("w_watch", 40), ("w_block", 70)):
                    st.session_state.setdefault(_k, _v)  # default lives in session state, not in the widget call
                s1.slider("Report from score", 0, 100, step=5, key="w_min")
                s2.slider("Watchlist from", 0, 100, step=5, key="w_watch")
                s3.slider("Block from", 0, 100, step=5, key="w_block")
            with t_ti:
                st.checkbox("Skip VirusTotal enrichment", key="w_no_vt",
                            help="Fastest option and works fully offline. The free API tier is limited to ~4 lookups/minute.")
                default_key = os.environ.get("VT_API_KEY", "")
                if "w_vt_key" not in st.session_state and default_key and default_key != "YOUR_VT_API_KEY":
                    st.session_state["w_vt_key"] = default_key
                st.text_input("VirusTotal API key", type="password", key="w_vt_key",
                              disabled=bool(st.session_state.get("w_no_vt")), placeholder="64-character v3 API key")
            with t_ai:
                st.checkbox("Skip local AI narratives", key="w_no_llm",
                            help="Deterministic scoring still runs. AI narratives is the slowest stage on a CPU-only VM.")
                st.session_state.setdefault("w_llm_limit", 5)
                st.slider("Entities sent to AI", 1, 15, key="w_llm_limit",
                          disabled=bool(st.session_state.get("w_no_llm")),
                          help="Each entity is a separate model call. On a CPU-only VM expect roughly 1 to 3 minutes per entity.")
                models = list_ollama_models() or [OLLAMA_MODEL]
                if st.session_state.get("w_model") not in models:
                    st.session_state["w_model"] = OLLAMA_MODEL if OLLAMA_MODEL in models else models[0]
                st.selectbox("Model", models, key="w_model", disabled=bool(st.session_state.get("w_no_llm")),
                             help="Any model installed in Ollama. Larger models (for example qwen2.5:7b-instruct) write better "
                                  "narratives but are slower on a CPU-only VM.")
                st.caption(f"{health['ollama']['detail']} · Only entities scoring 50 or more are sent. The page opens as soon as the "
                           "findings are ready; narratives keep writing in the background.")
            with t_resp:
                mode = st.radio("Firewall behaviour", ["Dry-run (recommended)", "Enforce automatically"], key="w_mode",
                                help="Dry-run writes scripts and recommendations only. You can still apply blocks later from Response.")
                enforce = mode.startswith("Enforce")
                confirm_enforce = True
                if enforce:
                    st.warning("Enforcement edits live iptables rules on this host for every entity scored BLOCK.")
                    confirm_enforce = st.checkbox("I understand and want to enforce", key="w_confirm_enforce")
    save(PERSIST)

    no_vt = bool(st.session_state.get("w_no_vt"))
    vt_key = str(st.session_state.get("w_vt_key", "")).strip()
    vt_ok = no_vt or bool(vt_key and vt_key != "YOUR_VT_API_KEY")
    engines_ok = health["suricata"]["active"] or health["zeek"]["active"]
    thresholds_ok = st.session_state.get("w_min", 20) <= st.session_state.get("w_watch", 40) <= st.session_state.get("w_block", 70)

    def row(ok: Optional[bool], title: str, detail: str) -> str:
        cls, glyph = ("y", "OK") if ok else (("w", "!") if ok is None else ("n", "X"))
        return f'<div class="chk"><div class="ic {cls}">{glyph}</div><div>{esc(title)}<small>{esc(detail)}</small></div></div>'

    with right:
        with card("ready"):
            st.markdown("##### 3 · Run")
            st.markdown(
                row(bool(pcap_path), "Capture staged", pcap_path.name if pcap_path else "Upload or choose a file")
                + row(engines_ok, "Detection engine",
                      f"Zeek {'ready' if health['zeek']['active'] else 'missing'} · Suricata {'ready' if health['suricata']['active'] else 'missing'}"
                      + ("" if engines_ok else " — apt install zeek suricata"))
                + row(vt_ok, "Threat intel", "Skipped" if no_vt else ("API key set" if vt_ok else "Add a key or skip VirusTotal"))
                + row(None if not health["ollama"]["active"] else True, "AI narratives",
                      "Skipped" if st.session_state.get("w_no_llm") else health["ollama"]["detail"])
                + row(thresholds_ok, "Thresholds", "Report ≤ Watch ≤ Block" if thresholds_ok else "Order must be Report ≤ Watch ≤ Block")
                + row(health["privilege"]["active"] or not enforce, "Firewall access", health["privilege"]["detail"]),
                unsafe_allow_html=True)
            ready = bool(pcap_path) and engines_ok and vt_ok and thresholds_ok and confirm_enforce
            start = st.button("Run analysis", type="primary", width="stretch", disabled=not ready,
                              icon=":material/play_arrow:")

    run_zone = st.container()
    if start and pcap_path:
        rule_path = (RULES_DIR / rule_name) if rules else None
        cfg = {"min": st.session_state["w_min"], "watch": st.session_state["w_watch"], "block": st.session_state["w_block"],
               "rules_mode": st.session_state["w_rules_mode"], "rule_path": rule_path, "enforce": enforce,
               "no_vt": no_vt, "vt_key": vt_key, "no_llm": bool(st.session_state.get("w_no_llm")),
               "llm_limit": st.session_state.get("w_llm_limit", 5), "model": st.session_state.get("w_model") or OLLAMA_MODEL}
        with run_zone:
            with card("run-live"):
                st.markdown("##### Pipeline")
                steps_ph = st.empty()
                with st.expander("Live engine output", expanded=True):
                    console_ph = st.empty()
                rc, outdir, lines = execute_pipeline(pcap_path, cfg, steps_ph, console_ph)
        st.session_state["last_log"] = lines
        if rc == 0:
            st.session_state["pending_run"] = outdir.name
            st.session_state["flash"] = (True, "Analysis complete.")
            st.switch_page(PAGES["overview"])
        else:
            st.error(f"The engine exited with status {rc}. The last lines of output are above.")
    elif st.session_state.get("last_log"):
        with run_zone:
            with st.expander("Output of the previous run"):
                st.code("\n".join(st.session_state["last_log"][-120:]), language="bash")


# ==============================================================================
# PAGE: THREATS
# ==============================================================================
def incidents_frame(items: List[Dict[str, Any]], ips: Set[str], hexes: Set[str]) -> pd.DataFrame:
    rows = []
    for i in items:
        vt = i.get("virustotal")
        vt_txt = (f"{vt.get('malicious', 0)}/{vt.get('total', 0)}" if vt and not vt.get("unknown") else ("unseen" if vt else "—"))
        live = is_entity_blocked_in_kernel(str(i.get("entity")), str(i.get("type", "IP")), ips, hexes)
        dets = i.get("detections", [])
        rows.append({
            "Severity": SEV_LABEL.get(str(i.get("severity")), str(i.get("severity"))),
            "Entity": i.get("entity"), "Type": i.get("type"), "Scope": i.get("scope"),
            "Risk": int(i.get("score", 0)),
            "Detections": ", ".join(dets[:3]) + (f" +{len(dets) - 3}" if len(dets) > 3 else ""),
            "MITRE": i.get("mitre", "N/A"), "VirusTotal": vt_txt,
            "Action": "BLOCKED (live)" if live else i.get("action", "LOG"),
        })
    return pd.DataFrame(rows)


def threat_detail(inc: Dict[str, Any], ips: Set[str], hexes: Set[str], key_prefix: str) -> None:
    entity, etype = str(inc.get("entity")), str(inc.get("type", "IP"))
    sev = str(inc.get("severity", "LOW"))
    live = is_entity_blocked_in_kernel(entity, etype, ips, hexes)
    with card(f"detail-{key_prefix}"):
        h1, h2 = st.columns([3, 1.2], vertical_alignment="center")
        with h1:
            st.markdown(
                f'<div style="display:flex;gap:16px;align-items:center">{ring_html(int(inc.get("score", 0)), SEV_COLOR.get(sev, "#64748b"))}'
                f'<div><div class="tc-entity" style="font-size:1.15rem">{esc(entity)}</div>'
                f'<div class="tc-meta">{esc(etype)} · {esc(inc.get("scope"))} · {esc(sev.title())} · MITRE {esc(inc.get("mitre"))}</div>'
                f'{chips_html([str(d) for d in inc.get("detections", [])])}</div></div>', unsafe_allow_html=True)
        with h2:
            if live:
                if st.button("Unblock", key=f"unb-{key_prefix}", width="stretch", icon=":material/lock_open:"):
                    firewall_dialog([(entity, etype)], False)
            else:
                if st.button("Block…", key=f"blk-{key_prefix}", type="primary", width="stretch", icon=":material/block:"):
                    firewall_dialog([(entity, etype)], True)
            st.caption("Live in firewall" if live else f"Policy: {inc.get('action', 'LOG')}")

        t_sum, t_evi, t_files, t_net, t_ai = st.tabs(["Summary", "Evidence", "Files & hashes", "Network", "Analyst brief"])
        with t_sum:
            vt = inc.get("virustotal")
            if vt and not vt.get("unknown"):
                st.markdown(f"**VirusTotal:** {vt.get('malicious', 0)} of {vt.get('total', 0)} engines flag this as malicious"
                            + (f" · [open report]({vt['link']})" if vt.get("link") else ""))
            if inc.get("family"):
                st.markdown(f"**Suspected family:** {inc['family']} (from the signature name)")
            ai = inc.get("ai")
            first = (inc.get("evidence") or ["No evidence recorded."])[0]
            brief = inc.get("brief") or {}
            st.markdown(f"**What we saw:** {brief.get('what_happened') or first}")
            for m in inc.get("mitigation", []) or []:
                st.markdown(f"- {m}")
            st.caption(f"Window: {inc.get('first_seen', 'n/a')} → {inc.get('last_seen', 'n/a')}")
        with t_evi:
            for line in inc.get("evidence", []) or ["No evidence recorded."]:
                st.markdown(f'<div class="evi">{esc(line)}</div>', unsafe_allow_html=True)
        with t_files:
            files = inc.get("files") or []
            if not files:
                st.caption("No executable transfers are attached to this entity.")
            for f in files:
                st.markdown(f"**{f.get('filename', 'unnamed')}** · {f.get('mime_type', '?')} · "
                            f"{f.get('size_bytes', 0) / 1024:.1f} KB · {str(f.get('direction', '')).replace('->', ' → ')} · "
                            f"delivered to {', '.join(f.get('delivered_to', [])) or 'n/a'}")
                for algo in ("sha256", "sha1", "md5"):
                    if f.get(algo):
                        st.code(f"{algo.upper()}  {f[algo]}", language="text")
                if not any(f.get(a) for a in ("sha256", "sha1", "md5")):
                    st.caption("No hash available — enable Zeek file hashing for this capture.")
        with t_net:
            k1, k2 = st.columns(2)
            k1.markdown("**Ports**")
            k1.markdown(chips_html([str(p) for p in inc.get("ports", [])], mono=True) or "—", unsafe_allow_html=True)
            k2.markdown("**Peers**")
            k2.markdown(chips_html([str(p) for p in inc.get("peers", [])[:14]], mono=True) or "—", unsafe_allow_html=True)
            alerts = inc.get("suricata_alerts") or []
            if alerts:
                st.markdown("**Suricata signatures**")
                st.dataframe(pd.DataFrame(alerts).rename(columns={"sid": "SID", "msg": "Signature", "count": "Hits"}),
                             hide_index=True, width="stretch")
        with t_ai:
            brief = inc.get("brief") or {}
            ai = inc.get("ai") or {}
            if brief:
                st.markdown(f"**What happened.** {brief.get('what_happened', '')}")
                st.markdown(f"**Impact.** {brief.get('impact', '')}")
                if brief.get("next_steps"):
                    st.markdown("**Next steps**")
                    for n, step in enumerate(brief["next_steps"], 1):
                        st.markdown(f"{n}. {step}")
                if brief.get("rule_out"):
                    st.markdown(f"**Rule out.** {brief['rule_out']}")
            else:
                st.caption("This report predates analyst briefs. Re-run the analysis to generate one.")
            if ai.get("narrative"):
                st.divider()
                chk = "evidence-checked" if ai.get("verified") else "unverified"
                st.caption(f"AI-written · {chk} · confidence {ai.get('confidence', 'n/a')} · {ai.get('model', '')}")
                st.markdown(ai["narrative"])
                if ai.get("benign"):
                    st.markdown(f"**Possible benign explanation.** {ai['benign']}")
            else:
                st.caption("No AI narrative for this entity (not in the top entities, skipped, or rejected by the evidence check).")


def page_threats() -> None:
    show_flash()
    run_dir, report = selected_run()
    page_header("Threats", "Every flagged IP and domain, ranked by risk. Select a row to investigate.", "Investigate")
    if not report:
        with card("empty-threats"):
            empty_state("Nothing to investigate yet", "Run an analysis or choose one in the sidebar.")
        return
    incidents = sorted(report.get("incidents", []), key=lambda i: -int(i.get("score", 0)))
    if not incidents:
        st.success("No entity crossed the reporting threshold in this capture.")
        return
    ips, hexes = live_blocks()

    with card("filters"):
        f1, f2, f3, f4 = st.columns([2.2, 1.5, 1.5, 1.2], vertical_alignment="bottom")
        query = f1.text_input("Search", placeholder="IP, domain or detection (e.g. C2_BEACONING)", key="t_query")
        sevs = f2.multiselect("Severity", SEV_ORDER, key="t_sev")
        acts = f3.multiselect("Action", ACTION_ORDER, key="t_act")
        scope = f4.selectbox("Scope", ["All", "External", "Internal"], key="t_scope")

    def keep(i: Dict[str, Any]) -> bool:
        if sevs and i.get("severity") not in sevs:
            return False
        if acts and i.get("action") not in acts:
            return False
        if scope != "All" and str(i.get("scope", "")).lower() != scope.lower():
            return False
        if query and query.strip().lower() not in (str(i.get("entity", "")) + " " + " ".join(i.get("detections", []))).lower():
            return False
        return True

    view = [i for i in incidents if keep(i)]
    st.caption(f"{len(view)} of {len(incidents)} entities")
    if not view:
        st.info("No entity matches those filters.")
        return
    df = incidents_frame(view, ips, hexes)
    event = st.dataframe(
        df, hide_index=True, width="stretch", height=min(60 + 36 * len(df), 420),
        on_select="rerun", selection_mode="single-row", key="threat_table",
        column_config={"Risk": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%d"),
                       "Detections": st.column_config.TextColumn("Detections", width="large")})
    rows = event.selection.rows if event and event.selection else []
    idx = rows[0] if rows else 0
    if not rows:
        st.caption("Showing the highest-risk entity. Select any row above to switch.")
    threat_detail(view[idx], ips, hexes, key_prefix=f"{idx}-{view[idx].get('entity')}")


# ==============================================================================
# PAGE: ATTACK CHAINS
# ==============================================================================
def page_chains() -> None:
    show_flash()
    run_dir, report = selected_run()
    page_header("Attack chains", "Every alert touching one host, stitched into a single time-ordered story.", "Investigate")
    chains = (report or {}).get("kill_chains") or {}
    if not report or not chains:
        if report and stale_report_notice(report):
            return
        with card("empty-chains"):
            if report:
                inc = report.get("incidents", [])
                internal = sum(1 for i in inc if i.get("scope") == "internal")
                reason = (f"{len(inc)} {plural(len(inc), 'entity', 'entities')} flagged, {internal} internal. A chain needs at least one "
                          "flagged entity that is tied to an internal host. Lower 'Report from' on the New analysis page and re-run to include weaker signals.")
                empty_state("No correlated host activity", reason, cta=False)
            else:
                empty_state("No analysis selected", "Choose an analysis in the sidebar.", cta=True)
        return
    hosts = sorted(chains.items(), key=lambda kv: -int(kv[1].get("max_score", 0)))
    labels = [f"{h}  ·  risk {tl.get('max_score', 0)}  ·  {tl.get('event_count', 0)} events" for h, tl in hosts]
    with card("chain-picker"):
        choice = st.selectbox("Host", labels, key="chain_host")
    host, tl = hosts[labels.index(choice)]
    ext = sorted({str(e.get("counterpart")) for e in tl.get("events", []) if e.get("counterpart") not in (None, "", "n/a")})
    c = st.columns(3, gap="medium")
    c[0].markdown(stat_html("Peak risk", f"{tl.get('max_score', 0)}/100", "highest score in this chain", "#dc2626"), unsafe_allow_html=True)
    c[1].markdown(stat_html("Events", tl.get("event_count", 0), f"{len({e.get('phase') for e in tl.get('events', [])})} kill-chain phases", "#7c3aed"), unsafe_allow_html=True)
    c[2].markdown(stat_html("Artifacts", len(tl.get("artifacts", [])), "files with hashes", "#ea580c"), unsafe_allow_html=True)
    st.write("")
    ai_c = tl.get("ai") or {}
    if tl.get("story") or ai_c.get("story") or tl.get("containment"):
        with card("chain-narrative"):
            st.markdown("##### Narrative")
            if tl.get("story"):
                st.markdown(tl["story"])
            if ai_c.get("story"):
                chk = "evidence-checked" if ai_c.get("verified") else "unverified"
                st.caption(f"AI-written · {chk} · {ai_c.get('model', '')}")
                st.markdown(ai_c["story"])
                if ai_c.get("root_cause"):
                    st.markdown(f"**Likely root cause (hypothesis).** {ai_c['root_cause']}")
            if tl.get("containment"):
                st.markdown("**Containment**")
                for n, step in enumerate(tl["containment"], 1):
                    st.markdown(f"{n}. {step}")
    with card("chain-story"):
        st.markdown("##### Progression")
        st.markdown(chain_html(str(tl.get("phase_chain", ""))), unsafe_allow_html=True)
        st.markdown(timeline_html(tl.get("events", [])), unsafe_allow_html=True)
    if tl.get("artifacts"):
        with card("chain-artifacts"):
            st.markdown("##### Files observed")
            st.dataframe(pd.DataFrame([{"File": f.get("filename"), "Type": f.get("mime_type"),
                                        "Size (KB)": round(f.get("size_bytes", 0) / 1024, 1),
                                        "Direction": str(f.get("direction", "")).replace("->", " → "),
                                        "SHA256": f.get("sha256") or f.get("sha1") or f.get("md5") or "n/a"}
                                       for f in tl["artifacts"]]), hide_index=True, width="stretch")
    if ext:
        st.caption("Counterparts involved: " + ", ".join(ext[:12]))


# ==============================================================================
# PAGE: RESPONSE
# ==============================================================================
def page_response() -> None:
    show_flash()
    run_dir, report = selected_run()
    health = cached_health()
    page_header("Response", "See what is blocked right now, apply recommendations, or undo everything.", "Respond")
    if not health["privilege"]["active"]:
        st.warning(f"Firewall changes will fail: {health['privilege']['detail']}. Re-run install.sh to grant iptables access.")

    ips, hexes = live_blocks()
    active = [(ip, "IP") for ip in sorted(ips)] + [(decode_wire_hex(h), "DOMAIN") for h in sorted(hexes)]

    a, b = st.columns([1.35, 1], gap="medium")
    with a:
        with card("active"):
            st.markdown(f"##### Active blocks · {len(active)}")
            if not active:
                st.caption(f"The {SOAR_CHAIN} chain is empty or does not exist.")
            else:
                df = pd.DataFrame(active, columns=["Indicator", "Type"])
                ev = st.dataframe(df, hide_index=True, width="stretch", height=min(60 + 36 * len(df), 320),
                                  on_select="rerun", selection_mode="multi-row", key="active_blocks")
                chosen = [active[r] for r in (ev.selection.rows if ev and ev.selection else [])]
                if st.button(f"Unblock {len(chosen)} selected" if chosen else "Select rows to unblock",
                             disabled=not chosen, icon=":material/lock_open:"):
                    firewall_dialog(chosen, False)
    with b:
        with card("manual"):
            st.markdown("##### Block manually")
            target = st.text_input("IP address or domain", placeholder="203.0.113.9 or bad.example.org", key="manual_target")
            kind = classify_indicator(target) if target.strip() else None
            if target.strip() and not kind:
                st.caption("That does not look like an IP address or a domain name.")
            if st.button("Block…", type="primary", disabled=not kind, icon=":material/block:"):
                firewall_dialog([(target.strip().lower().rstrip("."), kind or "IP")], True)

    with card("recommended"):
        st.markdown("##### Recommended by the selected analysis")
        if not report:
            st.caption("Choose an analysis in the sidebar to see its recommendations.")
        else:
            cand = [i for i in report.get("incidents", []) if i.get("action") == "BLOCK"
                    and not is_entity_blocked_in_kernel(str(i.get("entity")), str(i.get("type", "IP")), ips, hexes)]
            if not cand:
                st.caption("Nothing left to block: every BLOCK recommendation is already live, or none were made.")
            else:
                st.dataframe(pd.DataFrame([{"Entity": i["entity"], "Type": i.get("type"), "Risk": int(i.get("score", 0)),
                                            "Why": ", ".join(i.get("detections", [])[:3])} for i in cand]),
                             hide_index=True, width="stretch",
                             column_config={"Risk": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%d")})
                if st.button(f"Apply {len(cand)} {plural(len(cand), 'block')}…", type="primary", icon=":material/shield_lock:"):
                    firewall_dialog([(str(i["entity"]), str(i.get("type", "IP"))) for i in cand], True)

    with card("rollback"):
        st.markdown("##### Emergency rollback")
        st.caption(f"Removes the {SOAR_CHAIN} chain and every rule in it, for IPv4 and IPv6. Nothing else in your firewall is touched.")
        armed = st.toggle("Arm rollback", key="arm_rb")
        if st.button("Remove all SOAR firewall rules", disabled=not armed, icon=":material/delete_sweep:"):
            ok, msg = execute_emergency_rollback(run_dir)
            st.session_state["flash"] = (ok, "Firewall rules removed." if ok else f"Rollback warning: {msg}")
            st.session_state["arm_rb"] = False
            st.rerun()


# ==============================================================================
# PAGE: TELEMETRY
# ==============================================================================
def page_telemetry() -> None:
    show_flash()
    run_dir, report = selected_run()
    page_header("Telemetry", "Raw Suricata and Zeek records behind the findings.", "Investigate")
    if not run_dir or not report:
        with card("empty-telemetry"):
            empty_state("No analysis selected", "Telemetry is stored per analysis.")
        return
    sources: Dict[str, Path] = {}
    eve = run_dir / "suricata" / "eve.json"
    if eve.is_file():
        sources["Suricata alerts"] = eve
    zdir = run_dir / "zeek"
    if zdir.is_dir():
        for p in sorted(zdir.glob("*.log*")):
            sources[f"Zeek · {p.name.split('.log')[0]}"] = p
    if not sources:
        st.info("This analysis has no engine output on disk (Zeek/Suricata were not run or the folder was removed).")
        return
    with card("tele-controls"):
        c1, c2 = st.columns([1.2, 2], vertical_alignment="bottom")
        pick = c1.selectbox("Source", list(sources), key="tele_src")
        needle = c2.text_input("Filter rows", placeholder="any value: IP, port, domain, signature…", key="tele_q")
    path = sources[pick]
    df = load_suricata_eve_dataframe(path, 5000) if pick == "Suricata alerts" else load_zeek_dataframe(path, 5000)
    if df.empty:
        st.caption("No records.")
        return
    if needle.strip():
        mask = df.astype(str).apply(lambda col: col.str.contains(needle.strip(), case=False, na=False, regex=False)).any(axis=1)
        df = df[mask]
    st.caption(f"{len(df):,} rows (capped at 5,000)")
    st.dataframe(df, hide_index=True, width="stretch", height=460)
    st.download_button("Download filtered CSV", df.to_csv(index=False).encode("utf-8"),
                       file_name=f"{run_dir.name}_{pick.split('· ')[-1].replace(' ', '_')}.csv", mime="text/csv",
                       icon=":material/download:")


# ==============================================================================
# PAGE: REPORTS
# ==============================================================================
def compare_runs(a: Dict[str, Any], b: Dict[str, Any]) -> Tuple[pd.DataFrame, List[str]]:
    """Entity-level diff of two reports plus the run settings that differ (they usually explain a score change)."""
    ia = {i["entity"]: i for i in a.get("incidents", [])}
    ib = {i["entity"]: i for i in b.get("incidents", [])}
    rows = []
    for ent in sorted(set(ia) | set(ib), key=lambda e: -max((ia.get(e) or {}).get("score", 0), (ib.get(e) or {}).get("score", 0))):
        x, y = ia.get(ent), ib.get(ent)
        sa, sb = (x or {}).get("score"), (y or {}).get("score")
        status = "only in newer" if x is None else "only in older" if y is None else \
                 ("changed" if (sa != sb or x.get("action") != y.get("action")) else "same")
        rows.append({"Entity": ent, "Older score": sa, "Newer score": sb,
                     "Change": (sb or 0) - (sa or 0), "Older action": (x or {}).get("action", "-"),
                     "Newer action": (y or {}).get("action", "-"), "Status": status})
    df = pd.DataFrame(rows, columns=["Entity", "Older score", "Newer score", "Change", "Older action", "Newer action", "Status"])
    for col in ("Older score", "Newer score"):
        df[col] = df[col].astype("Int64")
    ma, mb = a.get("meta", {}), b.get("meta", {})
    diffs = []
    for key in ("PCAP", "SHA-256", "Engine version", "VirusTotal", "AI model", "Threat feeds", "Custom rules"):
        va, vb = ma.get(key, "n/a"), mb.get(key, "n/a")
        if va != vb:
            diffs.append(f"{key}: {va}  ->  {vb}")
    return df, diffs


def compare_card(runs: List[Path]) -> None:
    st.write("")
    with card("compare"):
        st.markdown("##### Compare two analyses")
        names = [r.name for r in runs]
        c1, c2 = st.columns(2, gap="medium")
        newer = c1.selectbox("Newer", names, index=0, key="cmp_new", format_func=pretty_run)
        older = c2.selectbox("Older", names, index=min(1, len(names) - 1), key="cmp_old", format_func=pretty_run)
        if newer == older:
            st.caption("Pick two different analyses.")
            return
        ra, rb = load_report(OUTPUT_DIR / older), load_report(OUTPUT_DIR / newer)
        if not ra or not rb:
            st.caption("One of the selected analyses has no report.json.")
            return
        df, diffs = compare_runs(ra, rb)
        if diffs:
            st.markdown("**Settings that differ between the two runs**")
            for d in diffs:
                st.markdown(f"- {d}")
        else:
            st.caption("Same capture and same settings.")
        show_same = st.checkbox("Show unchanged entities", value=False, key="cmp_same")
        view = df if show_same else df[df["Status"] != "same"]
        if view.empty:
            st.success("No differences in scores or actions.")
        else:
            st.dataframe(view, hide_index=True, width="stretch", height=min(60 + 36 * len(view), 360))


def page_reports() -> None:
    show_flash()
    page_header("Reports", "Past analyses and everything you can export from them.", "Review")
    runs = list_scan_history()[:60]
    if not runs:
        with card("empty-reports"):
            empty_state("No analyses yet", "Finished runs are kept in soar_output/.")
        return
    rows, mapping = [], []
    for r in runs:
        rep = load_report(r) or {}
        sev = rep.get("summary", {}).get("severity", {})
        rows.append({"Capture": rep.get("meta", {}).get("PCAP", r.name), "When": pretty_run(r.name).split("·")[-1].strip(),
                     "Entities": len(rep.get("incidents", [])), "Critical": int(sev.get("CRITICAL", 0)),
                     "High": int(sev.get("HIGH", 0)), "Chains": len(rep.get("kill_chains", {}) or {}),
                     "Mode": "enforced" if rep.get("policy", {}).get("enforce") else "dry-run",
                     "Took": rep.get("meta", {}).get("Duration", "")})
        mapping.append(r)
    with card("history"):
        st.markdown("##### History")
        ev = st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch", height=min(60 + 36 * len(rows), 340),
                          on_select="rerun", selection_mode="single-row", key="history_table")
        sel = ev.selection.rows if ev and ev.selection else []
        if sel and st.button("Open selected analysis", type="primary", icon=":material/open_in_new:"):
            st.session_state["pending_run"] = mapping[sel[0]].name
            st.session_state["flash"] = (True, f"Opened {pretty_run(mapping[sel[0]].name)}.")
            st.switch_page(PAGES["overview"])

    if len(runs) >= 2:
        compare_card(runs)
    run_dir, report = selected_run()
    if not run_dir or not report:
        return
    with card("exports"):
        st.markdown(f"##### Export · {pretty_run(run_dir.name)}")
        files = [("report.md", "Markdown report", "text/markdown"), ("report.json", "Structured JSON", "application/json"),
                 ("iocs.csv", "IOC table (CSV)", "text/csv"), ("blocklist_ips.txt", "IP blocklist", "text/plain"),
                 ("blocklist_domains.txt", "Domain blocklist", "text/plain"), ("soar_ioc.rules", "Suricata IOC rules", "text/plain"),
                 ("firewall_rules.sh", "Firewall script", "text/x-shellscript"), ("rollback_firewall.sh", "Rollback script", "text/x-shellscript")]
        present = [(n, lbl, m) for n, lbl, m in files if (run_dir / n).is_file()]
        cols = st.columns(4)
        for k, (n, lbl, m) in enumerate(present):
            cols[k % 4].download_button(lbl, (run_dir / n).read_bytes(), file_name=f"{run_dir.name}_{n}", mime=m,
                                        key=f"dl-{n}", width="stretch", icon=":material/download:")
        if st.button("Package everything as ZIP", icon=":material/folder_zip:"):
            with st.spinner("Archiving…"):
                st.session_state["zip_ready"] = str(zip_run_directory(run_dir))
        z = st.session_state.get("zip_ready")
        if z and Path(z).is_file() and Path(z).stem == run_dir.name:
            st.download_button("Download ZIP", Path(z).read_bytes(), file_name=Path(z).name, mime="application/zip",
                               icon=":material/download:", type="primary")
    md = run_dir / "report.md"
    if md.is_file():
        with st.expander("Read the full report"):
            st.markdown(md.read_text(encoding="utf-8", errors="replace"))


# ==============================================================================
# PAGE: SYSTEM
# ==============================================================================
def purge_files(kind: str) -> int:
    """Delete saved analyses or uploads. Only direct children of the two managed folders are removed."""
    removed = 0
    if kind == "analyses" and OUTPUT_DIR.is_dir():
        base = OUTPUT_DIR.resolve()
        for child in list(OUTPUT_DIR.iterdir()):
            real = child.resolve()
            if real.parent != base or child.is_symlink():
                continue
            if child.is_dir() and ((child / "report.json").is_file() or (child / "report.md").is_file()):
                shutil.rmtree(child, ignore_errors=True)
                removed += 1
            elif child.is_file() and child.suffix == ".zip":
                child.unlink(missing_ok=True)
                removed += 1
    elif kind == "captures" and UPLOADS_DIR.is_dir():
        base = UPLOADS_DIR.resolve()
        for child in list(UPLOADS_DIR.iterdir()):
            if child.is_file() and not child.is_symlink() and child.resolve().parent == base:
                child.unlink(missing_ok=True)
                removed += 1
    return removed


@st.dialog("Confirm deletion")
def purge_dialog(kind: str) -> None:
    what = "all saved analyses (reports, IOC lists, firewall and rollback scripts, Zeek and Suricata output) and their ZIP exports" \
        if kind == "analyses" else "all uploaded PCAP files"
    st.markdown(f"This permanently deletes **{what}**. It cannot be undone.")
    c1, c2 = st.columns(2)
    if c1.button("Delete", type="primary", width="stretch"):
        n = purge_files(kind)
        st.cache_data.clear()
        for k in ("run_select", "zip_ready", "pcap_path", "_pcap_sig", "last_log"):
            st.session_state.pop(k, None)
        st.session_state["flash"] = (True, f"Deleted {n} {plural(n, 'item')}.")
        st.rerun()
    if c2.button("Cancel", width="stretch"):
        st.rerun()


def page_system() -> None:
    show_flash()
    health = cached_health()
    page_header("System", "Engine readiness and detection rules.", "Configure")
    cols = st.columns(4, gap="medium")
    items = [("Suricata IDS", health["suricata"]), ("Zeek NSM", health["zeek"]),
             ("Ollama AI", health["ollama"]), ("Firewall access", health["privilege"])]
    for col, (title, h) in zip(cols, items):
        col.markdown(health_tile_html(title, bool(h["active"]), str(h["detail"])), unsafe_allow_html=True)
    st.write("")
    if st.button("Re-check", icon=":material/refresh:"):
        cached_health.clear()
        st.rerun()
    if not (health["suricata"]["active"] and health["zeek"]["active"]):
        st.info("Install the engines with `sudo apt install zeek suricata`. One is enough to run; both give full coverage.")


    st.write("")
    with card("maintenance"):
        st.markdown("##### Maintenance")
        runs = list_scan_history()
        pcaps = [f for f in UPLOADS_DIR.iterdir() if f.is_file()] if UPLOADS_DIR.is_dir() else []
        run_bytes = sum(f.stat().st_size for r in runs for f in r.rglob("*") if f.is_file())
        zips = [z for z in OUTPUT_DIR.glob("*.zip")] if OUTPUT_DIR.is_dir() else []
        m = st.columns(3, gap="medium")
        m[0].markdown(stat_html("Saved analyses", len(runs), f"{run_bytes / 1048576:.1f} MB on disk", "#4f46e5"), unsafe_allow_html=True)
        m[1].markdown(stat_html("Uploaded captures", len(pcaps), f"{sum(f.stat().st_size for f in pcaps) / 1048576:.1f} MB on disk", "#7c3aed"), unsafe_allow_html=True)
        m[2].markdown(stat_html("Export archives", len(zips), f"{sum(z.stat().st_size for z in zips) / 1048576:.1f} MB on disk", "#ea580c"), unsafe_allow_html=True)
        st.write("")
        c1, c2, c3 = st.columns(3, gap="medium")
        if c1.button("Reset dashboard", icon=":material/cleaning_services:", key="clear_cache", width="stretch",
                     help="Clears cached data and every filter, selection and remembered setting, then reloads the dashboard."):
            st.cache_data.clear()
            keep = {"pcap_path"}
            for k in list(st.session_state.keys()):
                if k not in keep:
                    del st.session_state[k]
            st.session_state["flash"] = (True, "Dashboard reset: cache, filters and selections cleared.")
            st.rerun()
        if c2.button("Delete all analyses…", icon=":material/delete_sweep:", key="del_runs", width="stretch", disabled=not (runs or zips)):
            purge_dialog("analyses")
        if c3.button("Delete uploaded captures…", icon=":material/folder_delete:", key="del_pcaps", width="stretch", disabled=not pcaps):
            purge_dialog("captures")
        st.caption("Reset dashboard only clears what the dashboard remembers. The delete buttons remove files from disk and ask for confirmation first. "
                   "Firewall rules are never touched by either; use Response for those.")

    st.write("")
    with card("intel-updates"):
        st.markdown("##### Detection data")
        c1, c2 = st.columns(2, gap="large")
        with c1:
            st.markdown("**Threat feeds** (abuse.ch, no API key)")
            for f in feed_status():
                if f["ok"]:
                    st.caption(f"{f['label']}: {f['count']:,} entries, updated {f['age']:.0f} day(s) ago" + (" (stale)" if f["age"] > 7 else ""))
                else:
                    st.caption(f"{f['label']}: not installed")
            if st.button("Update threat feeds", icon=":material/cloud_download:", key="upd_feeds"):
                with st.spinner("Downloading feeds"):
                    ok, msg = update_threat_feeds()
                st.session_state["flash"] = (ok, msg)
                st.rerun()
        with c2:
            st.markdown("**Suricata signatures** (Emerging Threats)")
            st.caption("New malware only has a signature if the rules are current. Update before analysing recent captures.")
            if st.button("Update Suricata rules", icon=":material/sync:", key="upd_rules"):
                with st.spinner("Running suricata-update (can take a few minutes)"):
                    ok, msg = update_suricata_rules()
                st.session_state["rules_update"] = (ok, msg)
            res = st.session_state.get("rules_update")
            if res:
                (st.success if res[0] else st.error)("Rules updated." if res[0] else "Could not update rules.")
                st.code(res[1], language="text")

    st.write("")
    with card("rules"):
        st.markdown("##### Suricata rules")
        rules = list_rule_files()
        c1, c2 = st.columns([1.3, 1], gap="large")
        with c1:
            if not rules:
                st.caption("No .rules files in ./rules/.")
            else:
                name = st.selectbox("Ruleset", rules, key="sys_rule")
                path = RULES_DIR / name
                text = path.read_text(encoding="utf-8", errors="replace")
                n_rules = sum(1 for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#"))
                st.caption(f"{n_rules} rules · {path.stat().st_size / 1024:.1f} KB")
                if st.button("Validate syntax (suricata -T)", icon=":material/rule:"):
                    ok, diag = validate_suricata_rule(path)
                    st.session_state["rule_check"] = (ok, name, diag)
                chk = st.session_state.get("rule_check")
                if chk and chk[1] == name:
                    (st.success if chk[0] else st.error)(f"{'Valid' if chk[0] else 'Invalid'}: {name}")
                    if not chk[0]:
                        st.code(chk[2], language="text")
                with st.expander("Preview"):
                    st.code("\n".join(text.splitlines()[:80]), language="text")
        with c2:
            up = st.file_uploader("Add a .rules file", type=["rules"], key="rule_upload")
            if up is not None and st.session_state.get("_rule_sig") != (up.name, up.size):
                safe = sanitize_filename(up.name)
                safe = safe if safe.endswith(".rules") else safe + ".rules"
                (RULES_DIR / safe).write_bytes(up.getvalue())
                st.session_state["_rule_sig"] = (up.name, up.size)
                st.session_state["flash"] = (True, f"Added {safe}.")
                st.rerun()


# ==============================================================================
# SHELL
# ==============================================================================
def sidebar() -> None:
    with st.sidebar:
        st.markdown(f'<div class="brand">{LOGO_SVG}</div>', unsafe_allow_html=True)
        st.markdown('<div class="side-label">Active analysis</div>', unsafe_allow_html=True)
        names = [r.name for r in list_scan_history()]
        if names:
            if st.session_state.get("run_select") not in names:
                st.session_state["run_select"] = names[0]
            st.selectbox("Active analysis", names, key="run_select", format_func=pretty_run, label_visibility="collapsed")
        else:
            st.session_state["run_select"] = "—"
            st.caption("No analyses yet.")
        h = cached_health()
        st.markdown('<div class="side-label">Engines</div>', unsafe_allow_html=True)
        rows = [("Zeek", h["zeek"]["active"]), ("Suricata", h["suricata"]["active"]),
                ("Ollama", h["ollama"]["active"]), ("Firewall access", h["privilege"]["active"])]
        st.markdown("".join(f'<div class="dotrow"><span><span class="dot {"ok" if ok else "bad"}"></span>{n}</span>'
                            f'<span style="color:var(--muted);font-size:.72rem">{"ready" if ok else "missing"}</span></div>'
                            for n, ok in rows), unsafe_allow_html=True)
        st.markdown(f'<div class="side-label">{esc(local_now_str())}</div>', unsafe_allow_html=True)


def main() -> None:
    st.set_page_config(page_title="PCAP SOAR", page_icon=":material/shield:", layout="wide",
                       initial_sidebar_state="expanded")
    ensure_directories()
    st.html(CSS)
    st.session_state.setdefault("pcap_path", None)
    pending = st.session_state.pop("pending_run", None)
    if pending:
        st.session_state["run_select"] = pending
    sidebar()
    PAGES["overview"] = st.Page(page_overview, title="Overview", icon=":material/space_dashboard:", url_path="overview", default=True)
    PAGES["analyze"] = st.Page(page_analyze, title="New analysis", icon=":material/rocket_launch:", url_path="analyze")
    PAGES["threats"] = st.Page(page_threats, title="Threats", icon=":material/gpp_maybe:", url_path="threats")
    PAGES["chains"] = st.Page(page_chains, title="Attack chains", icon=":material/account_tree:", url_path="chains")
    PAGES["response"] = st.Page(page_response, title="Response", icon=":material/shield_lock:", url_path="response")
    PAGES["telemetry"] = st.Page(page_telemetry, title="Telemetry", icon=":material/query_stats:", url_path="telemetry")
    PAGES["reports"] = st.Page(page_reports, title="Reports", icon=":material/description:", url_path="reports")
    PAGES["system"] = st.Page(page_system, title="System", icon=":material/settings:", url_path="system")
    st.navigation(list(PAGES.values()), position="top").run()


if __name__ == "__main__":
    main()
