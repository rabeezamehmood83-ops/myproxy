"""The tls_clienthello hook must record JA4 with mitmproxy's REAL hook data.

Field finding 2026-11-18: the hook read ``data.client_conn``, which mitmproxy's
ClientHelloData does not have (the client lives at ``data.context.client``).
Every handshake raised inside a bare ``except`` → zero fingerprints, History
rows never tagged, and the setup bar stuck on "install the certificate" even
while HTTPS was being decrypted. These tests drive the hook with mitmproxy's
own types and a real ClientHello produced by Python's TLS stack.
"""
import ssl

from mitmproxy import options, tls
from mitmproxy.proxy.context import Context
from mitmproxy.proxy.layers.tls import parse_client_hello
from mitmproxy.test import tflow

from backend.core import MyProxyCore


def _real_client_hello(sni="example.com"):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    sock = ctx.wrap_bio(inc, out, server_hostname=sni)
    try:
        sock.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return parse_client_hello(out.read())


def _hook_data(sni="example.com"):
    client = tflow.tclient_conn()
    data = tls.ClientHelloData(Context(client, options.Options()),
                               _real_client_hello(sni))
    return client, data


def test_clienthello_data_has_no_client_conn():
    # documents the API the old code assumed — if mitmproxy ever adds it back
    # this still passes; the hook must not depend on it either way
    _, data = _hook_data()
    assert hasattr(data, "context") and data.context.client is not None


def test_hook_records_ja4_for_real_handshake():
    core = MyProxyCore()
    client, data = _hook_data("example.com")
    core.tls_clienthello(data)
    assert core.client_ja4.get(client.id), "JA4 not stamped on the client"
    fp = core.client_ja4[client.id]
    assert fp.startswith("t13d") or fp.startswith("t12d")
    seen = core.client_ja4_seen[fp]
    assert seen["count"] == 1 and seen["sni"] == "example.com"


def test_hook_counts_repeat_handshakes():
    core = MyProxyCore()
    for _ in range(3):
        _, data = _hook_data("example.com")
        core.tls_clienthello(data)
    assert sum(v["count"] for v in core.client_ja4_seen.values()) == 3


def test_passthrough_still_applies():
    import re
    core = MyProxyCore()
    core.tls_passthrough = [re.compile(r"^bank\.example$")]
    _, data = _hook_data("bank.example")
    core.tls_clienthello(data)
    assert data.ignore_connection is True
