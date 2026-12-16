#!/bin/bash
set -euo pipefail

# Ensure noninteractive debconf
export DEBIAN_FRONTEND=noninteractive

echo "[*] Updating apt package cache..."
sudo apt-get update -y

echo "[*] Installing required packages: ssdeep, libfuzzy-dev, python3-pip, firejail, iptables-persistent, netfilter-persistent..."
sudo apt-get install -y ssdeep libfuzzy-dev python3-pip firejail iptables-persistent netfilter-persistent

echo "[*] Ensuring sandbox user is in docker group..."
sudo usermod -aG docker sandbox || true

echo "[*] Ensuring /opt/detonation directory structure..."
sudo mkdir -p /opt/detonation/{queue,quarantine,logs,output,ops}
sudo chown -R sandbox:sandbox /opt/detonation
sudo chmod 750 /opt/detonation

echo "[*] Hardening Firejail profile at /etc/firejail/agora-harvester.profile..."
sudo tee /etc/firejail/agora-harvester.profile > /dev/null << 'EOF'
# Firejail profile for Honeypot Detonation Sandbox Harvester
# Restricts capabilities, filesystem access, and protects sensitive hosts

include /etc/firejail/default.profile

# Capabilities: drop all root capabilities
caps.drop all
nonewprivs
noroot
seccomp

# Private / isolated directories
private-tmp
private-dev

# Deny access to sensitive files and credentials
blacklist /root
blacklist /home/*/.ssh
blacklist /home/*/.gnupg
blacklist /etc/shadow
blacklist /etc/ssh

# Filesystem permissions: strict read-only everywhere except detonation quarantine & logs
read-only /
read-write /opt/detonation/quarantine
read-write /opt/detonation/logs
read-write /opt/detonation/output
read-write /opt/detonation/queue
read-write /tmp

# Network safety
protocol inet,inet6
EOF

echo "[*] Applying network isolation boundary via iptables..."
# Load protected sensor IPs from environment or private .sensor_env files (AGORA_DENYLIST_IPS)
DENYLIST_RAW="${AGORA_DENYLIST_IPS:-}"
for env_file in /opt/detonation/env-stack/private/.sensor_env /opt/detonation/.sensor_env; do
    if [ -f "$env_file" ]; then
        file_ips="$(grep -E '^(export[[:space:]]+)?AGORA_DENYLIST_IPS=' "$env_file" | tail -n 1 | sed -E 's/^(export[[:space:]]+)?AGORA_DENYLIST_IPS=//; s/^["\x27]|["\x27]$//g')"
        if [ -n "$file_ips" ]; then
            DENYLIST_RAW="${DENYLIST_RAW},${file_ips}"
        fi
    fi
done

for ip in $(printf '%s\n' "$DENYLIST_RAW" | tr ',;' '  ' | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u); do
    sudo iptables -C OUTPUT -d "$ip" -j DROP 2>/dev/null || sudo iptables -I OUTPUT 1 -d "$ip" -j DROP
done

# Rate limiting outbound TCP connections on HTTP/HTTPS/FTP to prevent secondary amplification
sudo iptables -C OUTPUT -p tcp -m multiport --dports 80,443,8080,21 -m conntrack --ctstate NEW -m hashlimit --hashlimit-name egress_rate --hashlimit-above 20/min --hashlimit-burst 25 --hashlimit-mode dstip -j DROP 2>/dev/null || \
sudo iptables -A OUTPUT -p tcp -m multiport --dports 80,443,8080,21 -m conntrack --ctstate NEW -m hashlimit --hashlimit-name egress_rate --hashlimit-above 20/min --hashlimit-burst 25 --hashlimit-mode dstip -j DROP

echo "[*] Persisting iptables rules..."
sudo netfilter-persistent save

echo "[*] Verifying status..."
echo "--- iptables OUTPUT chain ---"
sudo iptables -L OUTPUT -v -n
echo "--- ssdeep version ---"
ssdeep -V
echo "--- Directories ---"
ls -ld /opt/detonation /opt/detonation/*
echo "[*] Setup complete."
