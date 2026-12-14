#!/usr/bin/env python3
"""
smuggle_lab.py — a deliberately vulnerable HTTP front-end/back-end pair for
HTTP request smuggling (CWE-444), the same topology as the PortSwigger labs:

  :5056  CL.TE  lab — the front-end frames bodies by Content-Length and
                    IGNORES Transfer-Encoding; the back-end frames by
                    Transfer-Encoding: chunked. Classic CL.TE desync.
  :5057  TE.CL  lab — the front-end honours Transfer-Encoding: chunked and
                    re-frames with Content-Length upstream; the back-end
                    honours Content-Length. Classic TE.CL desync.

Each lab also logs every request BOTH hops see:

  GET /_log   →  {"lab":..., "front": [[method, path], ...], "back": [[method, path], ...]}

A request that shows up under "back" but not "front" IS the smuggled one —
that is the proof the probes (and you) look for. Both back-ends answer
/admin with 200 "ADMIN-AREA" and unknown paths with 404 so differential
detection has something to differ.

Run:   python examples/smuggle_lab.py            (both labs)
       python examples/smuggle_lab.py --port-a 5056 --port-b 5057

This is a deliberately vulnerable TARGET for authorised testing with myproxy.
Bind only to 127.0.0.1 by default.
"""
import argparse
import asyncio
import json
import re
import sys

ADMIN_BODY = "ADMIN-AREA (backend-served)"
NOT_FOUND = "lab 404"


async def _read_one_response(reader: asyncio.StreamReader,
                             timeout: float = 10.0) -> bytes:
    """Read exactly ONE complete HTTP/1.1 response (head + Content-Length
    body). The lab's relay needs this — a bare read(65536) can return a
    partial response or coalesce two of them, which desynchronises the
    probe's own framing and makes results flaky."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = await asyncio.wait_for(reader.read(4096), timeout)
        if not chunk:
            return buf
        buf += chunk
    head_end = buf.find(b"\r\n\r\n")
    m = re.search(rb"content-length:\s*(\d+)", buf[:head_end].lower())
    target = head_end + 4 + (int(m.group(1)) if m else 0)
    while len(buf) < target:
        chunk = await asyncio.wait_for(reader.read(4096), timeout)
        if not chunk:
            break
        buf += chunk
    return buf[:target]


def _backend_response(status: int, body: str, reason: str = "OK") -> bytes:
    body_b = body.encode()
    head = (f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body_b)}\r\n"
            f"X-Lab-Hop: backend\r\n"
            f"Connection: keep-alive\r\n\r\n")
    return head.encode() + body_b


def _parse_head(buf: bytes):
    """Parse one request head out of buf. Returns (method, path, headers,
    header_end_index) or None if incomplete. header_end_index is the offset
    one past the \\r\\n\\r\\n. Header keys are stripped + lowercased, which is
    what makes 'Transfer-Encoding : chunked' land on the TE key."""
    end = buf.find(b"\r\n\r\n")
    if end < 0:
        return None
    head = buf[:end].decode("utf-8", "replace")
    lines = head.split("\r\n")
    try:
        method, path, _ver = lines[0].split(" ", 2)
    except ValueError:
        return ("BAD", "/", {}, end + 4)
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, _, v = ln.partition(":")
            headers[k.strip().lower()] = v.strip()
    return method, path, headers, end + 4


class Lab:
    """One lab = a vulnerable front-end + a strict back-end + shared logs."""

    def __init__(self, name: str, front_uses: str):
        self.name = name
        self.front_uses = front_uses      # "cl" or "te"
        self.front_log: list = []
        self.back_log: list = []
        self.backend_addr = ("127.0.0.1", 0)

    # ------------------------------------------------------------- back-end
    async def _backend_conn(self, reader: asyncio.StreamReader,
                            writer: asyncio.StreamWriter):
        """The STRICT parser. TE: chunked wins over CL when present; else CL;
        else no body. Keep-alive: loop forever, log every request.

        On an incomplete/ambiguous chunked body it WAITS (the textbook
        behaviour that turns an incomplete chunk into the timing oracle)."""
        buf = b""

        async def need(n: int) -> bool:
            nonlocal buf
            while len(buf) < n:
                chunk = await reader.read(4096)
                if not chunk:
                    return False
                buf += chunk
            return True

        async def need_line() -> bool:
            nonlocal buf
            while b"\r\n" not in buf:
                chunk = await reader.read(4096)
                if not chunk:
                    return False
                buf += chunk
            return True

        try:
            while True:
                while (parsed := _parse_head(buf)) is None:
                    chunk = await reader.read(4096)
                    if not chunk:
                        return
                    buf += chunk
                method, path, headers, end = parsed
                buf = buf[end:]

                te = headers.get("transfer-encoding", "")
                if "chunked" in te.lower():
                    # ---- honest chunked framing: consume until 0-chunk
                    while True:
                        if not await need_line():
                            return
                        line, _, buf = buf.partition(b"\r\n")
                        try:
                            size = int(line.split(b";")[0].strip() or b"zz", 16)
                        except ValueError:
                            continue            # not a size line — keep waiting
                        if size == 0:
                            if not await need(2):
                                return
                            buf = buf[2:]       # trailing CRLF after 0-chunk
                            break
                        if not await need(size + 2):
                            return
                        buf = buf[size + 2:]
                else:
                    cl = int(headers.get("content-length", "0") or "0")
                    if not await need(cl):
                        return
                    buf = buf[cl:]

                self.back_log.append([method, path])
                if path == "/admin" or path.startswith("/admin?"):
                    resp = _backend_response(200, ADMIN_BODY)
                elif path == "/" or path.startswith("/?"):
                    resp = _backend_response(200, f"backend ok ({self.name})")
                else:
                    resp = _backend_response(404, f"{NOT_FOUND}: {path}",
                                             reason="Not Found")
                writer.write(resp)
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError, ValueError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _start_backend(self):
        server = await asyncio.start_server(self._backend_conn,
                                            "127.0.0.1", 0)
        self.backend_addr = server.sockets[0].getsockname()
        return server

    # ------------------------------------------------------------ front-end
    def _serve_diag(self) -> bytes:
        body = json.dumps({"lab": self.name, "front_uses": self.front_uses,
                           "front": self.front_log, "back": self.back_log},
                          ).encode()
        head = (f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
        return head.encode() + body

    def _rewrite_for_backend(self, method, path, headers) -> str:
        """Front-end → back-end head. The VULNERABLE half of the lab is the
        framing choice made by the caller; this only picks headers."""
        keep = []
        for k, v in headers.items():
            lk = k.lower()
            if self.front_uses == "te" and lk in ("transfer-encoding",
                                                  "content-length"):
                continue                      # TE-lab re-frames the body
            keep.append(f"{k}: {v}")
        keep.append(f"X-Lab-Front: {self.name}")
        return f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(keep) + "\r\n\r\n"

    async def _front_conn(self, reader: asyncio.StreamReader,
                          writer: asyncio.StreamWriter):
        """The VULNERABLE parser.

        CL.TE lab: frames the client body by Content-Length, ignoring TE —
        a chunked body full of smuggling bytes is forwarded verbatim and the
        back-end re-parses it as chunked framing.

        TE.CL lab: frames the client body by chunked, strips the framing
        headers and re-sends upstream with Content-Length = de-chunked
        length — trailing bytes after the 0-chunk become the next pipelined
        request the front-end happily forwards.
        """
        up_reader = up_writer = None
        try:
            up_reader, up_writer = await asyncio.open_connection(*self.backend_addr)
            buf = b""

            async def need(n: int) -> bool:
                nonlocal buf
                while len(buf) < n:
                    chunk = await reader.read(4096)
                    if not chunk:
                        return False
                    buf += chunk
                return True

            while True:
                while (parsed := _parse_head(buf)) is None:
                    chunk = await reader.read(4096)
                    if not chunk:
                        return
                    buf += chunk
                method, path, headers, end = parsed
                buf = buf[end:]

                if path == "/_log":
                    writer.write(self._serve_diag())
                    await writer.drain()
                    return

                self.front_log.append([method, path])

                if self.front_uses == "cl":
                    # body framed by Content-Length ONLY — TE never consulted
                    cl = int(headers.get("content-length", "0") or "0")
                    if not await need(cl):
                        return
                    body, buf = buf[:cl], buf[cl:]
                    head = self._rewrite_for_backend(method, path, headers)
                    up_writer.write(head.encode() + body)
                    await up_writer.drain()
                else:
                    # front honours Transfer-Encoding when chunked is
                    # declared; falls back to CL / no-body otherwise
                    te_val = headers.get("transfer-encoding", "")
                    if "chunked" in te_val.lower():
                        body = b""
                        while True:
                            while b"\r\n" not in buf:
                                chunk = await reader.read(4096)
                                if not chunk:
                                    return
                                buf += chunk
                            line, _, buf = buf.partition(b"\r\n")
                            try:
                                size = int(line.split(b";")[0].strip() or b"zz", 16)
                            except ValueError:
                                size = -1
                                break                     # malformed chunk — stop
                            if size == 0:
                                if not await need(2):
                                    return
                                buf = buf[2:]
                                break
                            if not await need(size + 2):
                                return
                            body += buf[:size]
                            buf = buf[size + 2:]
                    else:
                        # no chunked declared: read by Content-Length (last
                        # header wins) or not at all — the desync lives in
                        # WHICH CL a downstream hop picks
                        cl = int(headers.get("content-length", "0") or "0")
                        if not await need(cl):
                            return
                        body, buf = buf[:cl], buf[cl:]
                    head = self._rewrite_for_backend(method, path, headers)
                    head = _replace_cl(head, len(body))
                    up_writer.write(head.encode() + body)
                    await up_writer.drain()

                # relay exactly ONE backend response per client request
                resp = await _read_one_response(up_reader)
                if not resp:
                    return
                writer.write(resp)
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError, ValueError,
                asyncio.TimeoutError):
            pass
        finally:
            for w in (writer, up_writer):
                try:
                    w.close()
                except Exception:
                    pass


def _replace_cl(head: str, cl: int) -> str:
    """Set Content-Length on a raw head string (TE was already dropped)."""
    lines = [ln for ln in head.split("\r\n") if ln]
    out = [lines[0], f"Content-Length: {cl}"] + [
        ln for ln in lines[1:] if not ln.lower().startswith("content-length:")]
    return "\r\n".join(out) + "\r\n\r\n"


async def main_async(args):
    labs = [Lab("CL.TE", "cl"), Lab("TE.CL", "te")]
    servers = []
    for lab, port in zip(labs, (args.port_a, args.port_b)):
        backend = await lab._start_backend()
        front = await asyncio.start_server(lab._front_conn, args.bind, port)
        servers += [backend, front]
        print(f"[{lab.name}] front :{port}  back-end :{backend.sockets[0].getsockname()[1]}",
              file=sys.stderr)
    print("smuggle-lab ready — CL.TE and TE.CL both armed. Ctrl+C to stop.",
          file=sys.stderr)
    await asyncio.Event().wait()


def main():
    ap = argparse.ArgumentParser(description="vulnerable smuggling labs")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port-a", type=int, default=5056, help="CL.TE lab port")
    ap.add_argument("--port-b", type=int, default=5057, help="TE.CL lab port")
    args = ap.parse_args()
    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        print("bye", file=sys.stderr)


if __name__ == "__main__":
    main()
