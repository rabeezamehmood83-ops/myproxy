"""
Entry point — starts the proxy engine and the API in ONE asyncio event loop.

Running both on the same loop matters: it lets API handlers safely resume or
kill flows that the proxy has paused.

: mitmproxy's internal logs (previously swallowed by with_termlog=False,
which made one transient startup failure impossible to diagnose) are now
mirrored to logs/myproxy.log.

Run from the project root:   python -m backend.main
Binds to 127.0.0.1 only — never 0.0.0.0 — so nobody else on the network can
use your proxy or API.
"""
import asyncio
import logging
import os
import sys

from mitmproxy.options import Options
from mitmproxy.tools.dump import DumpMaster

from . import db, scope
from . import checks as dropins
from . import oob
from .core import MyProxyCore

PROXY_HOST = "127.0.0.1"
PROXY_PORT = int(os.environ.get("MYPROXY_PROXY_PORT", "8080"))
API_HOST = "127.0.0.1"
API_PORT = int(os.environ.get("MYPROXY_API_PORT", "8000"))

#  release-hygiene (audit R1): keys are CREATED with mode 0600, but files
# left behind by older builds (pre-0600 code) or restored from backups stay
# group/world readable. Every boot, force 0600 on any key-like dotfile next
# to the DB and report what was tightened.
KEY_DOTFILES = (".token", ".vaultkey", ".grantkey", ".traffickey",
                ".checkpointkey", ".headseq")


def harden_key_perms() -> list[str]:
    """Force 0600 on key files; returns the names that were tightened."""
    import stat as _stat
    fixed: list[str] = []
    try:
        db_dir = os.path.dirname(os.path.abspath(db.DB_PATH)) or "."
    except Exception:
        return fixed
    for name in KEY_DOTFILES:
        p = os.path.join(db_dir, name)
        try:
            if os.path.exists(p) and\
                    _stat.S_IMODE(os.stat(p).st_mode) != 0o600:
                os.chmod(p, 0o600)
                fixed.append(name)
        except OSError:
            pass
    return fixed


def preflight_ports():
    """Fail with a CLEAR message if the ports are taken.

    mitmproxy's own failure mode here is an invisible 'Error logged during
    startup, exiting...' — this turns that into something actionable.
    """
    import socket
    for label, port in (("Proxy", PROXY_PORT), ("API/UI", API_PORT)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((PROXY_HOST, port))
        except OSError:
            print(f"ERROR: {label} port {port} is already in use.", file=sys.stderr)
            print("  Is another myproxy instance (or another program) using it? Stop it, or")
            print("  start myproxy on free ports:")
            # suggest ports that differ from BOTH current ones, so the hint never
            # points back at the port that is busy
            sp, ap = PROXY_PORT + 1, API_PORT + 1
            if os.name == "nt":
                # Windows cmd has no `VAR=x cmd` syntax — give commands that work there
                print(f"    run.bat {sp} {ap}")
                print(f'    (cmd: set "MYPROXY_PROXY_PORT={sp}" && set "MYPROXY_API_PORT={ap}"'
                      ' && python -m backend.main)')
            else:
                print(f"    MYPROXY_PROXY_PORT={sp} MYPROXY_API_PORT={ap} python -m backend.main")
            sys.exit(1)
        finally:
            sock.close()


def setup_logging():
    os.makedirs(os.path.dirname(db.LOG_PATH) or ".", exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    fh = logging.FileHandler(db.LOG_PATH, encoding="utf-8")
    fh.setFormatter(fmt)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(fh)
    # mitmproxy logs through the "mitmproxy" logger — mirror it to our file
    logging.getLogger("mitmproxy").addHandler(fh)


def run():
    """Sync wrapper so the `myproxy` console-script entry point actually works
    ( pointed it at the async main() coroutine, which never ran)."""
    asyncio.run(main())


async def main():
    setup_logging()
    _tightened = harden_key_perms()
    if _tightened:
        print(f"Keys  : tightened to 0600: {', '.join(_tightened)} "
              "(stale key files)")
    preflight_ports()
    db.init()
    scope.load_persisted()          # restore scope rules from the last run
    # retention — enforce MYPROXY_MAX_HISTORY / MYPROXY_MAX_DB_MB
    # at boot and hourly (the dev DB crossed 687 MB with no cleanup path).
    try:
        from . import retention as _retention
        _retention.start_background()
        lim = _retention.limits()
        if lim["max_rows"] or lim["max_mb"]:
            print(f"Keep  : history ≤ {lim['max_rows'] or '∞'} rows, "
                  f"≤ {lim['max_mb'] or '∞'} MB (MYPROXY_MAX_HISTORY/"
                  f"MYPROXY_MAX_DB_MB)")
    except Exception as e:
        logging.getLogger(__name__).warning("retention unavailable: %s", e)
    # the QUIC/HTTP-3 posture is one signed record per boot —
    # the blind spot (clients dialing UDP/443 directly) is documented, not
    # hidden. alt-svc/alt-used are stripped from BOTH directions.
    try:
        from . import quic as _quic
        _quic.record_posture()
        if not _quic.acknowledged():
            print("QUIC  : alt-svc/alt-used stripped both directions. Blind "
                  "spot: a client that dials UDP/443 directly bypasses the "
                  "proxy — block it in the OS firewall (scripts/"
                  "quic_block.sh). Set MYPROXY_QUIC_BLINDSPOT=acknowledge "
                  "to silence this notice.")
    except Exception as e:
        logging.getLogger(__name__).warning("quic posture unavailable: %s", e)
    # the Evidence Vault starts with a signed genesis record on every
    # boot — the public-key fingerprint is stable from day one.
    try:
        from . import vault as _vault
        _vault.ensure_genesis()
    except Exception:
        pass                        # evidence layer must not block a boot

    core = MyProxyCore()
    core.load_state()               # restore intercept/mnr/tls settings
    import backend.api as api
    api.attach_core(core)

    #  boot: drop-in checks (checks/*.py) and the OOB listener. Since 
    # the listener binds 127.0.0.1 by default (red-team H2: forged callbacks
    # are evidence poisoning); set MYPROXY_OOB_HOST=0.0.0.0 when the target
    # runs on another machine. MYPROXY_OOB=0 runs without it.
    dropins.load()
    if os.environ.get("MYPROXY_OOB", "1").strip().lower() not in ("0", "false", "no"):
        try:
            await oob.start()
            bind_host = os.environ.get("MYPROXY_OOB_HOST", "127.0.0.1")
            print(f"OOB   : http://{bind_host}:{oob.PORT}/<token>"
                  + ("  (loopback only — MYPROXY_OOB_HOST=0.0.0.0 for remote targets)"
                     if bind_host == "127.0.0.1" else ""))
        except OSError as e:
            logging.getLogger(__name__).warning("OOB listener unavailable: %s", e)

    opts = Options(listen_host=PROXY_HOST, listen_port=PROXY_PORT)
    # HTTP/2 to upstreams is on by default; MYPROXY_HTTP2=0 downgrades for
    # targets/interceptions that only behave under HTTP/1.1.
    if os.environ.get("MYPROXY_HTTP2", "1").strip().lower() in ("0", "false", "no"):
        opts.http2 = False
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    master.addons.add(core)

    print(f"Proxy : http://{PROXY_HOST}:{PROXY_PORT}")
    print(f"API/UI: http://{API_HOST}:{API_PORT}")
    #  (red-team C1/C2/M1): token mode is ON by default — the console
    # gets the token injected into the served HTML; scripts/CI must send it.
    if api.TOKEN_MODE == "auto":
        print("Token : AUTO (stored in .token next to the DB) — clients need "
              "the x-myproxy-token header; the console has it already")
    elif api.TOKEN_MODE == "fixed":
        print("Token : from MYPROXY_TOKEN env — clients need x-myproxy-token")
    else:
        print("Token : *** OFF (MYPROXY_TOKEN disabled) — ANY local process "
              "can drive the API and write to the evidence vault ***")
    print(f"Logs  : {os.path.abspath(db.LOG_PATH)}")
    print(f"Checks: {len(dropins.summary()['checks'])} loaded from {dropins.CHECKS_DIR}")
    print("Configure your (test-profile) browser to use the proxy, then install")
    print("the CA from http://mitm.it for HTTPS. Test only what you may test.")
    logging.getLogger(__name__).info("myproxy started (proxy=%s:%s api=%s:%s)",
                                     PROXY_HOST, PROXY_PORT, API_HOST, API_PORT)

    # Run both engines as tasks and stop the pair together.  relied on
    # asyncio.gather + KeyboardInterrupt, which meant a bare SIGTERM (pkill,
    # systemd stop) terminated only uvicorn while mitmproxy kept the port
    # hostage as a zombie. Whichever task ends first now cancels the other.
    #
    #  hardening: uvicorn installs its own SIGTERM handler and then waits
    # for keep-alive connections to drain — observed in the field as a
    # process that survived its own pkill and held :8080 hostage (the
    # "second myproxy can't start" failure). So SIGINT/SIGTERM now go
    # through US: we stop both engines and, if graceful shutdown drags past
    # 5 seconds, exit hard. A proxy that won't die is worse than one that
    # dies slightly impolitely.
    import signal
    import uvicorn
    config = uvicorn.Config(api.app, host=API_HOST, port=API_PORT,
                            log_level="warning")
    uvicorn_server = uvicorn.Server(config)
    uvicorn_task = asyncio.create_task(uvicorn_server.serve())
    master_task = asyncio.create_task(master.run())

    loop = asyncio.get_running_loop()
    stop = asyncio.Event()

    def _request_stop():
        if stop.is_set():                        # second signal: die now
            os._exit(0)
        stop.set()
        uvicorn_server.should_exit = True
        logging.getLogger(__name__).info("signal received: shutting down")

        def _force():
            logging.getLogger(__name__).warning(
                "graceful shutdown timed out — forcing exit")
            os._exit(0)
        loop.call_later(5.0, _force)

    # Windows' event loop has no add_signal_handler (NotImplementedError), so
    # there we fall back to plain signal.signal and hop back onto the loop.
    loop_signals = []
    for s in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(s, _request_stop)
            loop_signals.append(s)
        except (NotImplementedError, RuntimeError):
            try:
                signal.signal(s, lambda *_: loop.call_soon_threadsafe(_request_stop))
            except (ValueError, OSError):
                pass                             # not the main thread: skip

    stop_task = asyncio.create_task(stop.wait())
    done, pending = await asyncio.wait({uvicorn_task, master_task, stop_task},
                                       return_when=asyncio.FIRST_COMPLETED)
    if pending:
        logging.getLogger(__name__).info("shutdown: stopping remaining engines")
        for t in pending:
            t.cancel()
        try:
            await asyncio.wait_for(
                asyncio.gather(*pending, return_exceptions=True), timeout=4.5)
        except asyncio.TimeoutError:
            pass
    for s in loop_signals:                       # default death for late signals
        loop.remove_signal_handler(s)
    logging.getLogger(__name__).info("myproxy stopped")


if __name__ == "__main__":
    try:
        run()
    except KeyboardInterrupt:
        print("\nStopped.")
