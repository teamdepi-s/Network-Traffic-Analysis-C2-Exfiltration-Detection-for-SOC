#!/usr/bin/env bash
# ==============================================================================
# install.sh - Automated Setup & Global Launcher Installer for PCAP SOAR GUI
# Target OS: Kali Linux (Debian-based)
#
# Security model
#   The Streamlit app and the soar_engine.py subprocess it launches run as the
#   INVOKING (non-root) user - never as root. The only privileged operation the
#   tool performs is managing a dedicated iptables/ip6tables chain (SOAR_BLOCK).
#   This installer grants that one user passwordless sudo for iptables/ip6tables
#   ONLY, via a dedicated /etc/sudoers.d drop-in, so the app can apply or roll
#   back firewall rules without ever running the whole web server as root.
# ==============================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAUNCHER_PATH="/usr/local/bin/soar-gui"
CONFIG_DIR="${PROJECT_DIR}/.streamlit"
SUDOERS_FILE="/etc/sudoers.d/soar-gui-iptables"

echo "[1/7] Resolving installation directory: ${PROJECT_DIR}"
if [[ ! -f "${PROJECT_DIR}/soar_engine.py" || ! -f "${PROJECT_DIR}/app.py" ]]; then
    echo "[ERROR] soar_engine.py or app.py not found in ${PROJECT_DIR}." >&2
    exit 1
fi

# Identify the real (non-root) invoking user, even when this script itself is
# run with sudo. The GUI and the engine always run as this user.
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    TARGET_USER="${SUDO_USER}"
elif [[ "$(id -u)" -ne 0 ]]; then
    TARGET_USER="$(id -un)"
else
    TARGET_USER="$(logname 2>/dev/null || echo root)"
fi
if [[ "${TARGET_USER}" == "root" ]]; then
    echo "[WARN] Could not determine a non-root invoking user; the app will be"
    echo "       installed to run as root, which this tool does not recommend."
    echo "       Re-run as a normal user (optionally with 'sudo -E') for a safer setup."
fi
echo "       Target (non-root) user for the GUI: ${TARGET_USER}"

echo "[2/7] Initializing directory structure (rules/, uploads/, soar_output/)"
mkdir -p "${PROJECT_DIR}/rules" "${PROJECT_DIR}/uploads" "${PROJECT_DIR}/soar_output" "${CONFIG_DIR}"
if [[ "${TARGET_USER}" != "root" ]] && command -v chown >/dev/null 2>&1; then
    chown -R "${TARGET_USER}" "${PROJECT_DIR}/rules" "${PROJECT_DIR}/uploads" \
        "${PROJECT_DIR}/soar_output" "${CONFIG_DIR}" 2>/dev/null || true
fi

if [[ -f "${PROJECT_DIR}/pcap-anomaly.rules" ]]; then
    cp -f "${PROJECT_DIR}/pcap-anomaly.rules" "${PROJECT_DIR}/rules/pcap-anomaly.rules"
    echo "      Seeded default ruleset: ${PROJECT_DIR}/rules/pcap-anomaly.rules"
else
    echo "[WARN] pcap-anomaly.rules not found in root directory; place custom .rules files in ${PROJECT_DIR}/rules/"
fi

echo "[3/7] Writing Streamlit configuration (upload limits, headless server)"
cat > "${CONFIG_DIR}/config.toml" <<'EOF'
[server]
address = "127.0.0.1"
headless = true
# PCAPs can be large; raise Streamlit's default 200MB upload ceiling.
maxUploadSize = 2048
maxMessageSize = 2048

[browser]
gatherUsageStats = false

[theme]
base = "light"
primaryColor = "#4f46e5"
backgroundColor = "#f6f7fb"
secondaryBackgroundColor = "#ffffff"
textColor = "#0f172a"
font = "sans serif"
EOF
if [[ "${TARGET_USER}" != "root" ]] && command -v chown >/dev/null 2>&1; then
    chown "${TARGET_USER}" "${CONFIG_DIR}/config.toml" 2>/dev/null || true
fi

echo "[4/7] Installing Python UI dependencies system-wide (pinned versions)"
PIP_PACKAGES="streamlit>=1.50,<2.0 pandas>=2.0 requests>=2.31 altair>=5.0"
if pip3 install --help 2>&1 | grep -q -- "--break-system-packages"; then
    pip3 install --upgrade --break-system-packages ${PIP_PACKAGES}
else
    pip3 install --upgrade ${PIP_PACKAGES}
fi

echo "[5/7] Setting executable permissions on project scripts"
chmod +x "${PROJECT_DIR}/soar_engine.py" "${PROJECT_DIR}/app.py" "${PROJECT_DIR}/install.sh"

echo "[6/7] Granting ${TARGET_USER} passwordless sudo for iptables/ip6tables ONLY"
IPTABLES_BIN="$(command -v iptables || echo /usr/sbin/iptables)"
IP6TABLES_BIN="$(command -v ip6tables || echo /usr/sbin/ip6tables)"
if [[ "${TARGET_USER}" != "root" ]]; then
    TMP_SUDOERS="$(mktemp)"
    cat > "${TMP_SUDOERS}" <<EOF
# Managed by pcap-soar install.sh - do not edit by hand.
# Lets ${TARGET_USER} manage the dedicated SOAR_BLOCK iptables/ip6tables chain
# without running the Streamlit app itself as root.
${TARGET_USER} ALL=(root) NOPASSWD: ${IPTABLES_BIN}, ${IP6TABLES_BIN}
EOF
    if command -v visudo >/dev/null 2>&1 && visudo -cf "${TMP_SUDOERS}" >/dev/null 2>&1; then
        # This step always needs root, regardless of whether install.sh itself
        # was invoked with sudo (installing as our own user is the norm).
        if [[ "$(id -u)" -eq 0 ]]; then
            INSTALL_SUDOERS_RC=0
            install -m 0440 -o root -g root "${TMP_SUDOERS}" "${SUDOERS_FILE}" || INSTALL_SUDOERS_RC=$?
        else
            INSTALL_SUDOERS_RC=0
            sudo install -m 0440 -o root -g root "${TMP_SUDOERS}" "${SUDOERS_FILE}" || INSTALL_SUDOERS_RC=$?
        fi
        if [[ "${INSTALL_SUDOERS_RC}" -eq 0 ]]; then
            echo "      Wrote ${SUDOERS_FILE}"
        else
            echo "[WARN] Failed to write ${SUDOERS_FILE} (sudo declined or unavailable)."
            echo "       Firewall actions will fail until it is created manually, e.g.:"
            echo "         sudo tee ${SUDOERS_FILE} <<<'${TARGET_USER} ALL=(root) NOPASSWD: ${IPTABLES_BIN}, ${IP6TABLES_BIN}' && sudo chmod 0440 ${SUDOERS_FILE}"
        fi
    else
        echo "[WARN] Could not validate sudoers syntax (visudo missing or rule invalid) - skipping."
        echo "       Firewall actions will fail until ${SUDOERS_FILE} is created manually, e.g.:"
        echo "         sudo tee ${SUDOERS_FILE} <<<'${TARGET_USER} ALL=(root) NOPASSWD: ${IPTABLES_BIN}, ${IP6TABLES_BIN}' && sudo chmod 0440 ${SUDOERS_FILE}"
    fi
    rm -f "${TMP_SUDOERS}"
else
    echo "      Skipped (running as root; no sudo rule needed)."
fi

echo "[7/7] Installing global launcher command: ${LAUNCHER_PATH}"
LAUNCHER_TMP="$(mktemp)"
cat > "${LAUNCHER_TMP}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
APP_DIR="${PROJECT_DIR}"
# Runs as the invoking user, NOT root. Firewall actions escalate individually
# via passwordless sudo for iptables/ip6tables only (see ${SUDOERS_FILE}).
exec python3 -m streamlit run "\${APP_DIR}/app.py" "\$@"
EOF
if [[ "$(id -u)" -eq 0 ]]; then
    install -m 0755 -o root -g root "${LAUNCHER_TMP}" "${LAUNCHER_PATH}"
else
    sudo install -m 0755 -o root -g root "${LAUNCHER_TMP}" "${LAUNCHER_PATH}"
fi
rm -f "${LAUNCHER_TMP}"

echo ""
echo "Installation complete."
echo "Launch the SOC dashboard from any terminal directory with:"
echo "  soar-gui"
echo ""
echo "Notes:"
echo "  - The app and engine run as '${TARGET_USER}', never as root."
echo "  - Only iptables/ip6tables calls escalate, via passwordless sudo."
echo "  - Install Zeek and/or Suricata separately for live detection engines:"
echo "      sudo apt install zeek suricata"
echo "  - Set VT_API_KEY in your shell profile to pre-fill the VirusTotal key,"
echo "    or tick "Skip VirusTotal" on the New analysis page."
