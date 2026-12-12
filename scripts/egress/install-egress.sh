#!/bin/bash
# Install the controlled-egress helper for flarevm-mcp (run once, as root, from the repo):
#   sudo scripts/egress/install-egress.sh <VM-IP> [user]
# Installs root-owned copies (the repo stays user-writable, so sudo must never point into it),
# writes /etc/flarevm-egress.conf if missing, and one NOPASSWD sudoers rule for the helper only.
set -euo pipefail
VM=${1:?usage: install-egress.sh <VM-IP> [user]}
USER_=${2:-${SUDO_USER:-kali}}
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
[[ $VM =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || { echo "bad VM IP" >&2; exit 1; }
id "$USER_" >/dev/null
SRC=$(cd "$(dirname "$0")" && pwd)

for t in nft iptables dnsmasq mitmweb tcpdump conntrack mergecap editcap tshark capinfos; do
  command -v $t >/dev/null || echo "WARNING: $t not found (apt install nftables dnsmasq mitmproxy tcpdump conntrack tshark)"
done
# dnsmasq is started on demand by the helper; the distro service would grab port 53 on every interface.
systemctl is-enabled dnsmasq >/dev/null 2>&1 && systemctl disable --now dnsmasq || true

install -o root -g root -m 0755 "$SRC/flarevm-egressctl" /usr/local/sbin/flarevm-egressctl
install -d -o root -g root -m 0755 /usr/local/share/flarevm-egress
install -o root -g root -m 0644 "$SRC/egress_addon.py" /usr/local/share/flarevm-egress/egress_addon.py

if [ ! -e /etc/flarevm-egress.conf ]; then
  cat > /etc/flarevm-egress.conf <<EOF
# flarevm-egressctl settings (sourced by root: keep root-owned, not group/world-writable)
VM=$VM
RUNAS=$USER_
ADDON=/usr/local/share/flarevm-egress/egress_addon.py
# Optional; auto-detected when empty:
GW=          # analyst-host address facing the VM
IN=          # VM-facing interface
OUT=         # internet-facing interface
DATA=        # default ~RUNAS/Desktop/analysis/flarevm-egress
# MITM_PORT=18080  WEB_PORT=8082  UPSTREAM_DNS="1.1.1.1 8.8.8.8"
# PCAP_RING_MB=100 PCAP_RING_FILES=50 EXCLUDE_PORTS="5985 5986"
EOF
  chmod 0644 /etc/flarevm-egress.conf
fi

RULE="$USER_ ALL=(root) NOPASSWD: /usr/local/sbin/flarevm-egressctl"
TMP=$(mktemp); echo "$RULE" > "$TMP"
visudo -cf "$TMP" >/dev/null && install -o root -g root -m 0440 "$TMP" /etc/sudoers.d/flarevm-egress
rm -f "$TMP"
echo "installed: /usr/local/sbin/flarevm-egressctl, /etc/flarevm-egress.conf, /etc/sudoers.d/flarevm-egress"
sudo -u "$USER_" sudo -n /usr/local/sbin/flarevm-egressctl status
