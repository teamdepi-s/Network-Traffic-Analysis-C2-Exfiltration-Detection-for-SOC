#!/usr/bin/env bash
# SOAR firewall rules - review before running as root
set -u
iptables -L SOAR_BLOCK -n >/dev/null 2>&1 || iptables -N SOAR_BLOCK
iptables -C INPUT -j SOAR_BLOCK >/dev/null 2>&1 || iptables -I INPUT 1 -j SOAR_BLOCK
iptables -C OUTPUT -j SOAR_BLOCK >/dev/null 2>&1 || iptables -I OUTPUT 1 -j SOAR_BLOCK
iptables -C FORWARD -j SOAR_BLOCK >/dev/null 2>&1 || iptables -I FORWARD 1 -j SOAR_BLOCK
iptables -C SOAR_BLOCK -p udp --dport 53 -m string --algo bm --hex-string '|0e 6c 6f 67 69 6e 63 72 79 70 74 38 33 33 38 03 63 6f 6d 00|' -j DROP >/dev/null 2>&1 || iptables -A SOAR_BLOCK -p udp --dport 53 -m string --algo bm --hex-string '|0e 6c 6f 67 69 6e 63 72 79 70 74 38 33 33 38 03 63 6f 6d 00|' -j DROP
iptables -C SOAR_BLOCK -p tcp --dport 53 -m string --algo bm --hex-string '|0e 6c 6f 67 69 6e 63 72 79 70 74 38 33 33 38 03 63 6f 6d 00|' -j DROP >/dev/null 2>&1 || iptables -A SOAR_BLOCK -p tcp --dport 53 -m string --algo bm --hex-string '|0e 6c 6f 67 69 6e 63 72 79 70 74 38 33 33 38 03 63 6f 6d 00|' -j DROP
ip6tables -L SOAR_BLOCK -n >/dev/null 2>&1 || ip6tables -N SOAR_BLOCK
ip6tables -C INPUT -j SOAR_BLOCK >/dev/null 2>&1 || ip6tables -I INPUT 1 -j SOAR_BLOCK
ip6tables -C OUTPUT -j SOAR_BLOCK >/dev/null 2>&1 || ip6tables -I OUTPUT 1 -j SOAR_BLOCK
ip6tables -C FORWARD -j SOAR_BLOCK >/dev/null 2>&1 || ip6tables -I FORWARD 1 -j SOAR_BLOCK
ip6tables -C SOAR_BLOCK -p udp --dport 53 -m string --algo bm --hex-string '|0e 6c 6f 67 69 6e 63 72 79 70 74 38 33 33 38 03 63 6f 6d 00|' -j DROP >/dev/null 2>&1 || ip6tables -A SOAR_BLOCK -p udp --dport 53 -m string --algo bm --hex-string '|0e 6c 6f 67 69 6e 63 72 79 70 74 38 33 33 38 03 63 6f 6d 00|' -j DROP
ip6tables -C SOAR_BLOCK -p tcp --dport 53 -m string --algo bm --hex-string '|0e 6c 6f 67 69 6e 63 72 79 70 74 38 33 33 38 03 63 6f 6d 00|' -j DROP >/dev/null 2>&1 || ip6tables -A SOAR_BLOCK -p tcp --dport 53 -m string --algo bm --hex-string '|0e 6c 6f 67 69 6e 63 72 79 70 74 38 33 33 38 03 63 6f 6d 00|' -j DROP
