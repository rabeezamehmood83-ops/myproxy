"""
QUIC / HTTP-3 posture — finish the alt-svc story.

The  work strips `alt-svc`/`alt-used` from RESPONSES (the perimeter
cannot honor an h3 upgrade, so an advertisement is an invitation to leave
the proxy and never be seen again). Two gaps remained:

  * REQUEST direction: a client that already learned an h3 endpoint sends
    `alt-used: :443` on its next proxied request — stripped here too now.
  * The blind spot is documented, switchable and auditable instead of
    being an accident: the proxy speaks TCP only, so a client hard-
    configured to dial UDP/443 directly bypasses it completely. The
    posture is either `strip` (default — headers removed both ways,
    blind spot WARNED about at boot and in /api/quic/posture) or `off`
    (stripping disabled — an explicit, recorded foot-gun). No mode of
    this proxy can block UDP/443; the OS firewall does that, and
    scripts/quic_block.sh prints the exact commands per platform.

Every strip is still a signed vault record (`alt_svc_stripped`), and the
posture at boot is one (`quic_posture`).
"""
import os

from . import db

MODES = ("strip", "off")


def mode() -> str:
    m = os.environ.get("MYPROXY_QUIC", "strip").strip().lower()
    return m if m in MODES else "strip"


def acknowledged() -> bool:
    """The blind-spot warning can be silenced only by explicitly naming it:
    MYPROXY_QUIC_BLINDSPOT=acknowledge."""
    return os.environ.get("MYPROXY_QUIC_BLINDSPOT", "").strip().lower()\
        == "acknowledge"


def strip_request_headers(request) -> bool:
    """Remove alt-svc/alt-used from the REQUEST direction. Returns True
    when something was stripped."""
    if mode() != "strip" or request is None:
        return False
    stripped = False
    for h in ("alt-svc", "alt-used"):
        try:
            if h in request.headers:
                request.headers.pop(h)
                stripped = True
        except Exception:
            pass
    return stripped


def posture() -> dict:
    return {
        "mode": mode(),
        "acknowledged": acknowledged(),
        "strip_response_alt_svc": mode() == "strip",
        "strip_request_alt_used": mode() == "strip",
        "proxy_speaks": "TCP (HTTP/1.1, HTTP/2 via MYPROXY_HTTP2)",
        "blind_spot": "a client that dials UDP/443 directly (hard-coded h3, "
                      "QUIC-only origin) bypasses this proxy completely — "
                      "the wire cannot stop that; the OS firewall can",
        "firewall": {
            "linux_nft": "nft add rule inet filter output udp dport 443 reject",
            "linux_iptables": "iptables -A OUTPUT -p udp --dport 443 -j REJECT",
            "macos_pf": 'echo "block drop out proto udp to any port 443" | '
                        'sudo pfctl -f -',
            "windows": "New-NetFirewallRule -DisplayName 'block quic' "
                       "-Direction Outbound -Protocol UDP -RemotePort 443 "
                       "-Action Block",
        },
        "script": "scripts/quic_block.sh",
    }


def record_posture():
    """One signed posture record per boot."""
    try:
        from . import vault as _vault
        _vault.record("quic_posture", posture())
    except Exception:
        pass
