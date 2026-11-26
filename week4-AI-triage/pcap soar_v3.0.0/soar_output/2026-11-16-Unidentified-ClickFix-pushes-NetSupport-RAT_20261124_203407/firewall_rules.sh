#!/usr/bin/env bash
# SOAR firewall rules - review before running as root
set -u
iptables -L SOAR_BLOCK -n >/dev/null 2>&1 || iptables -N SOAR_BLOCK
iptables -C INPUT -j SOAR_BLOCK >/dev/null 2>&1 || iptables -I INPUT 1 -j SOAR_BLOCK
iptables -C OUTPUT -j SOAR_BLOCK >/dev/null 2>&1 || iptables -I OUTPUT 1 -j SOAR_BLOCK
iptables -C FORWARD -j SOAR_BLOCK >/dev/null 2>&1 || iptables -I FORWARD 1 -j SOAR_BLOCK
iptables -C SOAR_BLOCK -s 93.152.209.36 -j DROP >/dev/null 2>&1 || iptables -A SOAR_BLOCK -s 93.152.209.36 -j DROP
iptables -C SOAR_BLOCK -d 93.152.209.36 -j DROP >/dev/null 2>&1 || iptables -A SOAR_BLOCK -d 93.152.209.36 -j DROP
iptables -C SOAR_BLOCK -s 94.26.0.162 -j DROP >/dev/null 2>&1 || iptables -A SOAR_BLOCK -s 94.26.0.162 -j DROP
iptables -C SOAR_BLOCK -d 94.26.0.162 -j DROP >/dev/null 2>&1 || iptables -A SOAR_BLOCK -d 94.26.0.162 -j DROP
