#!/usr/bin/env bash
# QUIC / HTTP-3 posture (F12, v7.2) — print the OS firewall commands that
# close the documented blind spot: a client that dials UDP/443 directly
# bypasses an HTTP(S) proxy completely. The proxy cannot block UDP; the
# operating system can. Review the commands, then run the ones for YOUR
# platform. Nothing here is executed automatically.
set -euo pipefail

cat <<'EOF'
myproxy QUIC/HTTP-3 posture
===========================
The proxy speaks TCP only. It strips alt-svc/alt-used in BOTH directions
so a proxied client is never TOLD to leave — but a client that is
hard-configured for h3 (QUIC-only origin, --alt-svc-resolve, browser
flags) will dial UDP/443 directly and the perimeter never sees a byte.

Close the blind spot at the OS level. Pick YOUR platform:

Linux (nftables, as root):
  nft add rule inet filter output udp dport 443 reject
  nft add rule inet filter output udp sport 443 reject   # optional, inbound too

Linux (iptables, as root):
  iptables -A OUTPUT -p udp --dport 443 -j REJECT
  iptables -A INPUT  -p udp --sport 443 -j DROP          # optional

macOS (pf, once per boot or in /etc/pf.conf):
  echo "block drop out proto udp to any port 443" | sudo pfctl -f -
  sudo pfctl -e

Windows (PowerShell, admin):
  New-NetFirewallRule -DisplayName 'block quic egress' -Direction Outbound `
    -Protocol UDP -RemotePort 443 -Action Block

Verify (should time out, not answer):
  curl -s --max-time 3 https://cloudflare-quic.com/ -o /dev/null \
       -w "%{http_code}\n" || echo "blocked (expected)"

Re-enable later: remove the rule you added
  (nft delete rule ... / iptables -D OUTPUT ... / pfctl -f /etc/pf.conf /
   Remove-NetFirewallRule -DisplayName 'block quic egress')
EOF
