"""
SQLite storage for captured traffic.

Highlights over :
  * WAL journal + a lock so writes are safe from any thread.
  * Migration system (PRAGMA user_version) — old  databases upgrade in place.
  * FTS5 full-text index over URL / headers / bodies → instant body search.
  * New tables: settings (persisted config), ws_messages (WebSocket capture),
    endpoints (API discovery from JS/JSON responses).
  * history stores DECODED bodies (gzip/brotli/deflate transparently expanded)
    and records failed flows via the `error` column.
"""
import json
import os
import re
import sqlite3
import threading
import time

DB_PATH = os.environ.get("MYPROXY_DB", "project.db")
LOG_PATH = os.environ.get("MYPROXY_LOG", os.path.join("logs", "myproxy.log"))

_LOCK = threading.RLock()
DB: sqlite3.Connection | None = None
SCHEMA_VERSION = 9

# Issue event bus: every finding that lands in `issues` — passive scan,
# active scan, IDOR probes, OOB auto-issues — fires listeners. webhooks.py
# registers on import so Slack/Discord fire from ONE place, no matter which
# module produced the finding.
_issue_listeners: list = []


def add_issue_listener(fn):
    """Register fn(history_id, issues) — called after each save_issues."""
    if fn not in _issue_listeners:
        _issue_listeners.append(fn)
    return fn


def connect(path: str | None = None) -> sqlite3.Connection:
    """Open (or reopen) the database. Called by init() and tests."""
    global DB, DB_PATH
    if path:
        DB_PATH = path
        DB = None
    if DB is None:
        os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
        DB = sqlite3.connect(DB_PATH, check_same_thread=False)
        #  (H1, sealed traffic store): the row factory is the SINGLE
        # decrypt choke point — every existing reader (console, exporter,
        # scanner, grants harvest, docket samples) unseals transparently.
        from . import seal
        DB.row_factory = seal.row_factory
        DB.execute("PRAGMA journal_mode=WAL")
        DB.execute("PRAGMA synchronous=NORMAL")
    return DB


def init():
    """Create tables, run migrations. Safe to call on an existing  database."""
    db = connect()
    with _LOCK:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS history (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                ts           REAL,
                method       TEXT,
                scheme       TEXT,
                host         TEXT,
                port         INTEGER,
                path         TEXT,
                url          TEXT,
                status       INTEGER,
                mime         TEXT,
                req_headers  TEXT,
                req_body     BLOB,
                resp_headers TEXT,
                resp_body    BLOB,
                length       INTEGER,
                duration_ms  INTEGER,
                notes        TEXT,
                highlight    TEXT,
                error        TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_host   ON history(host);
            CREATE INDEX IF NOT EXISTS idx_status ON history(status);
            CREATE INDEX IF NOT EXISTS idx_ts     ON history(ts);
            -- duration_ms sits AFTER resp_body in the row,
            -- so Stats' latency queries walked every stored body (~0.9 s per
            -- call on a 2.5k-row session, on the loop the proxy shares).
            -- Covering indexes answer them without touching bodies.
            CREATE INDEX IF NOT EXISTS idx_dur_status ON history(duration_ms, status);
            CREATE INDEX IF NOT EXISTS idx_method ON history(method);
            CREATE INDEX IF NOT EXISTS idx_mime   ON history(mime);

            CREATE TABLE IF NOT EXISTS issues (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                history_id INTEGER,
                severity   TEXT,
                title      TEXT,
                detail     TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_issues_history ON issues(history_id);

            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT
            );

            CREATE TABLE IF NOT EXISTS ws_messages (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                ts        REAL,
                flow_id   TEXT,
                host      TEXT,
                path      TEXT,
                direction TEXT,
                is_text   INTEGER,
                payload   TEXT,
                secure    INTEGER DEFAULT 0
            );

            -- Interaction completeness ledger: one digest row per
            -- captured interaction; every 64 rows a Merkle root is signed
            -- into the vault. Traffic is disposable; the ledger is not.
            CREATE TABLE IF NOT EXISTS interactions (
                seq   INTEGER PRIMARY KEY AUTOINCREMENT,
                ts    REAL,
                kind  TEXT DEFAULT 'http',
                ref_id INTEGER,
                hash  TEXT
            );

            CREATE TABLE IF NOT EXISTS endpoints (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                host       TEXT,
                path       TEXT,
                source     TEXT,
                first_seen REAL,
                last_seen  REAL,
                UNIQUE(host, path)
            );
            CREATE INDEX IF NOT EXISTS idx_endpoints_host ON endpoints(host);

            CREATE TABLE IF NOT EXISTS oob_hits (
                id     INTEGER PRIMARY KEY AUTOINCREMENT,
                ts     REAL,
                token  TEXT,
                remote TEXT,
                method TEXT,
                path   TEXT,
                hosthdr TEXT,
                note   TEXT
            );

            CREATE TABLE IF NOT EXISTS macros (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                name       TEXT UNIQUE,
                requests   TEXT,      -- JSON list of raw HTTP request strings
                expect     TEXT,      -- JSON {status:[...], word:"..."} success check
                scheme     TEXT DEFAULT 'https',
                created_at REAL
            );
            """
        )
        # -- migrations --------------------------------------------------
        if version < 2:
            cols = {r[1] for r in db.execute("PRAGMA table_info(history)")}
            if "error" not in cols:
                db.execute("ALTER TABLE history ADD COLUMN error TEXT")
        if version < 3:
            wcols = {r[1] for r in db.execute("PRAGMA table_info(ws_messages)")}
            if "secure" not in wcols:
                try:
                    db.execute("ALTER TABLE ws_messages ADD COLUMN secure INTEGER DEFAULT 0")
                except sqlite3.OperationalError:
                    pass
        if version < 4:
            # flow tags (JSON) — JA4 client fingerprint lands here
            hcols = {r[1] for r in db.execute("PRAGMA table_info(history)")}
            if "tags" not in hcols:
                db.execute("ALTER TABLE history ADD COLUMN tags TEXT")
        if version < 5:
            # endpoints gain a method column (OpenAPI/Postman imports are
            # method-level; passive discovery keeps method='' rows). SQLite
            # cannot change a UNIQUE constraint in place — rebuild the table.
            ecols = {r[1] for r in db.execute("PRAGMA table_info(endpoints)")}
            if "method" not in ecols:
                db.executescript(
                    """
                    CREATE TABLE endpoints_new (
                        id         INTEGER PRIMARY KEY AUTOINCREMENT,
                        host       TEXT,
                        path       TEXT,
                        method     TEXT DEFAULT '',
                        source     TEXT,
                        first_seen REAL,
                        last_seen  REAL,
                        UNIQUE(host, path, method)
                    );
                    INSERT INTO endpoints_new (host, path, method, source,
                                               first_seen, last_seen)
                        SELECT host, path, '', source, first_seen, last_seen
                        FROM endpoints;
                    DROP TABLE endpoints;
                    ALTER TABLE endpoints_new RENAME TO endpoints;
                    """)
                db.execute("CREATE INDEX IF NOT EXISTS idx_endpoints_host "
                           "ON endpoints(host)")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS oob_origins (
                    token      TEXT PRIMARY KEY,
                    ts         REAL,
                    history_id INTEGER,
                    origin     TEXT
                );
                """)
        if version < 6:
            #  "Evidence Era": the verification layer. These tables are
            # deliberately append-only and are NOT cleared by db.clear() —
            # traffic is disposable, evidence is permanent.
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS vault (
                    seq       INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts        REAL,
                    type      TEXT,
                    payload   TEXT,
                    prev_hash TEXT,
                    hash      TEXT,
                    sig       TEXT
                );

                CREATE TABLE IF NOT EXISTS docket (
                    fp        TEXT PRIMARY KEY,
                    severity  TEXT,
                    title     TEXT,
                    host      TEXT,
                    state     TEXT,
                    note      TEXT,
                    ts        REAL
                );

                CREATE TABLE IF NOT EXISTS scoreboard (
                    rule      TEXT,
                    host      TEXT,
                    raised    INTEGER DEFAULT 0,
                    confirmed INTEGER DEFAULT 0,
                    denied    INTEGER DEFAULT 0,
                    last_ts   REAL,
                    PRIMARY KEY (rule, host)
                );

                CREATE TABLE IF NOT EXISTS grants (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    name       TEXT,
                    host       TEXT,
                    port       INTEGER,
                    path_prefix TEXT,
                    methods    TEXT,
                    token_hash TEXT UNIQUE,
                    cookie_enc TEXT,
                    rate_min   INTEGER,
                    budget_kb  INTEGER,
                    max_uses   INTEGER,
                    uses       INTEGER DEFAULT 0,
                    bytes_out  INTEGER DEFAULT 0,
                    allowed    INTEGER DEFAULT 0,
                    blocked    INTEGER DEFAULT 0,
                    created    REAL,
                    expires    REAL,
                    revoked    INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS missions (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    name      TEXT,
                    include   TEXT,
                    tools     TEXT,
                    status    TEXT DEFAULT 'open',
                    created   REAL,
                    closed    REAL
                );

                CREATE TABLE IF NOT EXISTS verifications (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    fp         TEXT,
                    status     TEXT,
                    reason     TEXT,
                    sig        TEXT,
                    rec_hash   TEXT,
                    tool       TEXT,
                    ts         REAL
                );
                CREATE INDEX IF NOT EXISTS idx_verifications_fp
                    ON verifications(fp);
                """)
        if version < 7:
            # grants gain an optional PORT lock —
            # a grant scoped to a bare hostname worked on EVERY port of that
            # host, which let a borrowed session reach other services (the OOB
            # listener, admin panels) on the same machine. Existing grants keep
            # port NULL = any port (documented back-compat).
            gcols = {r[1] for r in db.execute("PRAGMA table_info(grants)")}
            if "port" not in gcols:
                db.execute("ALTER TABLE grants ADD COLUMN port INTEGER")
        if version < 9:
            #  TELOS era: signed intent contracts (tamper-evident agent
            # authority), continuity checkpoints (cosigned continuity
            # markers), and harm metering on grants (weighted exfil cost).
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS contracts (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    name         TEXT,
                    host         TEXT,
                    port         INTEGER,
                    path_prefix  TEXT,
                    intent       TEXT,
                    require_intent INTEGER DEFAULT 0,
                    action       TEXT,
                    detectors    TEXT,
                    max_body_kb  INTEGER,
                    bind_grant_id INTEGER,
                    sig          TEXT,
                    key_fp       TEXT,
                    created      REAL,
                    revoked      INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS checkpoints (
                    vault_seq   INTEGER PRIMARY KEY,
                    rec_hash    TEXT,
                    cosig       TEXT,
                    ck_pub_fp   TEXT,
                    ts          REAL
                );
                """)
            hcols = {r[1] for r in db.execute("PRAGMA table_info(grants)")}
            if "harm_budget" not in hcols:
                db.execute("ALTER TABLE grants ADD COLUMN "
                           "harm_budget INTEGER DEFAULT 0")
            if "harm_out" not in hcols:
                db.execute("ALTER TABLE grants ADD COLUMN "
                           "harm_out INTEGER DEFAULT 0")
        # Full-text index (recreated; contentless with delete support)
        db.execute("DROP TABLE IF EXISTS fts")
        _create_fts(db)
        db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        db.commit()


def reopen(path: str):
    """Switch to a different database file (used by tests / project switch)."""
    global DB
    with _LOCK:
        if DB is not None:
            try:
                DB.close()
            except Exception:
                pass
        DB = None
        connect(path)
        init()


# ------------------------------------------------------------------ helpers
def headers_text(h) -> str:
    """Flatten a mitmproxy Headers object to raw text (keeps duplicates).

    Plain dicts (tests, user code) have no .items(multi=True) — degrade."""
    try:
        items = h.items(multi=True)
    except (TypeError, AttributeError):
        items = h.items()
    return "\n".join(f"{k}: {v}" for k, v in items)


def _decode(b: bytes | None) -> bytes:
    return b or b""


def save_flow(flow, error: str | None = None, tags: str | None = None) -> int | None:
    """Persist one flow (success or failure) and return its history id.
    `tags` is a JSON string — JA4 client fingerprint lives there."""
    rq = flow.request
    rs = getattr(flow, "response", None)
    dur = 0
    if rs is not None and rs.timestamp_end and rq.timestamp_start:
        dur = int((rs.timestamp_end - rq.timestamp_start) * 1000)
    elif rq.timestamp_start:
        # failed / cancelled flows showed "0 ms" — record how long the
        # client actually waited before the error (mitmproxy stamps it)
        err = getattr(flow, "error", None)
        t_end = getattr(err, "timestamp", None) if err is not None else None
        if t_end and t_end >= rq.timestamp_start:
            dur = int((t_end - rq.timestamp_start) * 1000)

    if rs is not None:
        # store the DECODED body (mitmproxy transparently unwraps
        # gzip / deflate / brotli / zstd) so history is human readable.
        try:
            resp_body = rs.content
        except ValueError:
            resp_body = rs.raw_content
        status = rs.status_code
        mime = rs.headers.get("content-type", "").split(";")[0]
        resp_headers = headers_text(rs.headers)
    else:
        resp_body, status, mime, resp_headers = b"", 0, "", ""

    try:
        req_body = rq.content
    except ValueError:
        req_body = rq.raw_content

    # Store the full request head INCLUDING the request line — history display,
    # Send-to-Repeater and export all want the complete raw request.
    req_head = f"{rq.method} {rq.path} {getattr(rq, 'http_version', 'HTTP/1.1')}\n"
    req_headers_text = req_head + headers_text(rq.headers)

    # seal the raw wire at rest; FTS input credential-redacted.
    # one ledger digest per interaction (same transaction).
    from . import seal as _seal
    from . import ledger as _ledger
    ts_now = time.time()
    s_req_h, s_req_b = _seal.seal(req_headers_text), _seal.seal(req_body)
    s_resp_h, s_resp_b = _seal.seal(resp_headers), _seal.seal(resp_body)
    s_url = _seal.seal(rq.pretty_url)     # full URL sealed at rest
    bare_path = (rq.path or "/").split("?", 1)[0]   # path WITHOUT query
    db = connect()
    with _LOCK:
        cur = db.execute(
            """INSERT INTO history
               (ts, method, scheme, host, port, path, url, status, mime,
                req_headers, req_body, resp_headers, resp_body, length,
                duration_ms, error, tags)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                ts_now, rq.method, rq.scheme, rq.host, rq.port, bare_path,
                s_url, status, mime,
                s_req_h, s_req_b,
                s_resp_h, s_resp_b,
                len(resp_body or b""), dur, error, tags,
            ),
        )
        row_id = cur.lastrowid
        # FTS index (skip giant bodies to keep writes snappy)
        try:
            db.execute(
                "INSERT INTO fts (rowid, url, req_headers, req_body, resp_headers, resp_body) "
                "VALUES (?,?,?,?,?,?)",
                (
                    row_id, _seal.redact_url_for_index(rq.pretty_url),
                    _seal.redact_for_index(req_headers_text),
                    _seal.redact_for_index(
                        _decode(req_body)[:1_000_000].decode(
                            "utf-8", "replace")),
                    _seal.redact_for_index(resp_headers),
                    _seal.redact_for_index(
                        _decode(resp_body)[:1_000_000].decode(
                            "utf-8", "replace")),
                ),
            )
        except sqlite3.OperationalError:
            pass
        try:
            _ledger.record_interaction(
                cur, _ledger.interaction_hash(
                    ts=ts_now, method=rq.method, scheme=rq.scheme,
                    host=rq.host, port=rq.port, path=rq.path,
                    status=status, req_body=req_body or b"",
                    resp_body=resp_body or b""),
                ts_now, "http", row_id)
        except Exception:
            pass                       # the ledger never breaks traffic
        db.commit()
    return row_id


def save_issues(history_id: int, issues: list):
    if not issues:
        return
    db = connect()
    with _LOCK:
        db.executemany(
            "INSERT INTO issues (history_id, severity, title, detail) VALUES (?,?,?,?)",
            [(history_id, i["severity"], i["title"], i["detail"]) for i in issues],
        )
        db.commit()
    # fire-and-forget event bus — a broken webhook must never break a scan
    for fn in list(_issue_listeners):
        try:
            fn(history_id, issues)
        except Exception:
            pass


def save_raw_flow(*, ts: float, method: str, scheme: str, host: str,
                  port: int, path: str, url: str, status: int, mime: str,
                  req_headers: str, req_body: bytes, resp_headers: str,
                  resp_body: bytes, duration_ms: int = 0,
                  tags: str | None = None) -> int:
    """Insert one flow WITHOUT a mitmproxy flow object (HAR import).

    Same storage contract as save_flow: decoded bodies, FTS-indexed,
    returns the history id.
    """
    req_body = req_body or b""
    resp_body = resp_body or b""
    # seal the raw wire at rest + redact credentials from the
    # FTS index input (contentless index keeps tokens, so values must
    # never reach it). one ledger digest per interaction.
    from . import seal as _seal
    from . import ledger as _ledger
    s_req_h, s_req_b = _seal.seal(req_headers), _seal.seal(req_body)
    s_resp_h, s_resp_b = _seal.seal(resp_headers), _seal.seal(resp_body)
    s_url = _seal.seal(url)          # the full URL (query included)
    bare_path = (path or "/").split("?", 1)[0]   # path WITHOUT query
    db = connect()
    with _LOCK:
        cur = db.execute(
            """INSERT INTO history
               (ts, method, scheme, host, port, path, url, status, mime,
                req_headers, req_body, resp_headers, resp_body, length,
                duration_ms, tags)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (ts, method, scheme, host, port, bare_path, s_url, status, mime,
             s_req_h, s_req_b, s_resp_h, s_resp_b,
             len(resp_body), duration_ms, tags),
        )
        row_id = cur.lastrowid
        try:
            db.execute(
                "INSERT INTO fts (rowid, url, req_headers, req_body, "
                "resp_headers, resp_body) VALUES (?,?,?,?,?,?)",
                (row_id, _seal.redact_url_for_index(url),
                 _seal.redact_for_index(req_headers),
                 _seal.redact_for_index(
                     req_body[:1_000_000].decode("utf-8", "replace")),
                 _seal.redact_for_index(resp_headers),
                 _seal.redact_for_index(
                     resp_body[:1_000_000].decode("utf-8", "replace"))),
            )
        except sqlite3.OperationalError:
            pass
        try:
            _ledger.record_interaction(
                cur, _ledger.interaction_hash(
                    ts=ts, method=method, scheme=scheme, host=host,
                    port=port, path=path, status=status,
                    req_body=req_body, resp_body=resp_body),
                ts, "http", row_id)
        except Exception:
            pass                       # the ledger never breaks traffic
        db.commit()
    return row_id


def get_setting(key: str, default: str = "") -> str:
    db = connect()
    with _LOCK:
        row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key: str, value: str):
    db = connect()
    with _LOCK:
        db.execute(
            "INSERT INTO settings (key,value) VALUES (?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
        db.commit()


def save_ws_message(flow_id: str, host: str, path: str, direction: str,
                    is_text: bool, payload: str, secure: bool = False):
    # ws payloads are raw conversation content — sealed at rest.
    from . import seal as _seal
    db = connect()
    with _LOCK:
        db.execute(
            "INSERT INTO ws_messages (ts, flow_id, host, path, direction, is_text, payload, secure) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (time.time(), flow_id, host, path, direction, int(is_text),
             _seal.seal(payload[:200_000]), int(bool(secure))),
        )
        db.commit()


def save_oob_hit(token: str, remote: str, method: str, path: str,
                 hosthdr: str, note: str = ""):
    db = connect()
    with _LOCK:
        db.execute(
            "INSERT INTO oob_hits (ts, token, remote, method, path, hosthdr, note) "
            "VALUES (?,?,?,?,?,?,?)",
            (time.time(), token[:200], remote, method[:20], path[:500],
             hosthdr[:500], note[:200]),
        )
        db.commit()


def oob_hits(limit: int = 500) -> list:
    db = connect()
    with _LOCK:
        rows = db.execute(
            "SELECT id, ts, token, remote, method, path, hosthdr, note "
            "FROM oob_hits ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 5000)),)).fetchall()
    out = [dict(r) for r in rows]
    # attach the payload origin (which request/template/param planted
    # this token) — one query for all tokens, then merge.
    toks = {r["token"] for r in out if r.get("token")}
    origins: dict[str, dict] = {}
    if toks:
        ph = ",".join("?" for _ in toks)
        with _LOCK:
            orows = db.execute(
                f"SELECT token, origin FROM oob_origins WHERE token IN ({ph})",
                list(toks)).fetchall()
        for orow in orows:
            try:
                origins[orow["token"]] = json.loads(orow["origin"] or "{}")
            except (ValueError, TypeError):
                pass
    for r in out:
        r["origin"] = origins.get(r.get("token"))
    return out


def save_oob_origin(token: str, origin: dict, history_id: int | None = None):
    """Record WHERE a payload token was planted."""
    db = connect()
    with _LOCK:
        db.execute(
            "INSERT INTO oob_origins (token, ts, history_id, origin) "
            "VALUES (?,?,?,?) ON CONFLICT(token) DO NOTHING",
            (token[:200], time.time(), history_id,
             json.dumps(origin or {})))
        db.commit()


def get_oob_origin(token: str) -> dict | None:
    db = connect()
    with _LOCK:
        row = db.execute(
            "SELECT history_id, origin FROM oob_origins WHERE token = ?",
            (token,)).fetchone()
    if not row:
        return None
    try:
        origin = json.loads(row["origin"] or "{}")
    except (ValueError, TypeError):
        origin = {}
    return {"history_id": row["history_id"], "origin": origin}


def upsert_endpoints(host: str, paths, source: str, cap: int = 500):
    if not paths:
        return
    _upsert_method_endpoints(host, [(p, "") for p in set(paths)], source, cap)


def upsert_method_endpoints(host: str, pairs, source: str, cap: int = 2000):
    """Method-level upsert — one row per (host, path, method).

    `pairs` is an iterable of (path, method) with method already normalised
    to UPPER (or '' for method-unknown discovery rows).
    """
    _upsert_method_endpoints(host, pairs, source, cap)


def _upsert_method_endpoints(host: str, pairs, source: str, cap: int):
    if not pairs:
        return
    now = time.time()
    unique = sorted({(p[:500], (m or "").upper()[:10])
                     for p, m in pairs})[:cap]
    db = connect()
    with _LOCK:
        db.executemany(
            """INSERT INTO endpoints (host, path, method, source, first_seen, last_seen)
               VALUES (?,?,?,?,?,?)
               ON CONFLICT(host, path, method)
               DO UPDATE SET last_seen=excluded.last_seen""",
            [(host, p, m, source, now, now) for p, m in unique],
        )
        db.commit()


def _create_fts(db):
    try:
        db.executescript(
            """
            CREATE VIRTUAL TABLE fts USING fts5(
                url, req_headers, req_body, resp_headers, resp_body,
                content='', contentless_delete=1
            );
            """
        )
    except sqlite3.OperationalError:   # older SQLite without contentless_delete
        db.executescript(
            """
            CREATE VIRTUAL TABLE fts USING fts5(
                url, req_headers, req_body, resp_headers, resp_body, content=''
            );
            """
        )


def clear():
    db = connect()
    with _LOCK:
        db.executescript(
            "DELETE FROM history; DELETE FROM issues; DELETE FROM ws_messages; DELETE FROM endpoints;"
        )
        db.execute("DROP TABLE IF EXISTS fts")
        _create_fts(db)
        db.commit()


#  doctrine: traffic is disposable, evidence is permanent. clear() above
# deliberately does NOT touch vault / docket / scoreboard / grants / missions /
# verifications — clearing captured traffic can never erase a verification
# record. These helpers exist for tests and the explicit "wipe vault" button.
EVIDENCE_TABLES = ("vault", "docket", "scoreboard", "grants", "missions",
                   "verifications", "interactions", "contracts", "checkpoints")


def clear_evidence():
    db = connect()
    with _LOCK:
        db.executescript(
            "; ".join(f"DELETE FROM {t}" for t in EVIDENCE_TABLES) + ";")
        # a wipe must produce a CLEAN ledger: without this, AUTOINCREMENT
        # keeps counting and the "new genesis" lands mid-chain with
        # prev_hash=GENESIS — breaking every verification afterwards.
        db.execute("DELETE FROM sqlite_sequence WHERE name IN "
                   f"({','.join('?' * len(EVIDENCE_TABLES))})",
                   EVIDENCE_TABLES)
        db.commit()
    # the export watermark belongs to the ledger it anchors —
    # an EXPLICIT operator wipe resets it too. (A covert truncation that
    # only touches SQL never resets it — that is exactly the attack the
    # watermark exists to catch.)
    try:
        hs = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)),
                          ".headseq")
        if os.path.exists(hs):
            os.remove(hs)
    except OSError:
        pass


def sitemap() -> list:
    """Rows for the sitemap tree: every distinct host+path with method/status.

    Built purely from captured history — no extra requests (Burp's Target tab
    needs a crawl; ours grows from the traffic you already generated).
    """
    db = connect()
    with _LOCK:
        rows = db.execute(
            """SELECT host, path, method, status, mime, MAX(id) AS last_id,
                      COUNT(*) AS hits, MAX(ts) AS last_seen
               FROM history GROUP BY host, path, method
               ORDER BY host, path""").fetchall()
    return [dict(r) for r in rows]


def cookies() -> list:
    """Aggregate every Set-Cookie seen in stored responses, with flags."""
    db = connect()
    out: dict[tuple, dict] = {}
    with _LOCK:
        rows = db.execute(
            # resp_headers is SEALED at rest — a SQL LIKE cannot
            # match ciphertext. Pull recent rows and filter after the row
            # factory unseals them.
            "SELECT host, ts, resp_headers FROM history "
            "WHERE status > 0 ORDER BY ts DESC LIMIT 500").fetchall()
    for r in reversed(rows):          # oldest first: freshest overwrites

        for line in (r["resp_headers"] or "").split("\n"):
            if not line.lower().startswith("set-cookie:"):
                continue
            cookie = line.split(":", 1)[1].strip()
            name, _, value = cookie.partition("=")
            name = name.strip()
            value = value.split(";", 1)[0].strip()
            low = cookie.lower()
            key = (r["host"], name)
            flags = {
                "secure": "secure" in low,
                "httponly": "httponly" in low,
                "samesite": next(
                    (p.split("=", 1)[1].strip()
                     for p in cookie.split(";")[1:]
                     if "samesite" in p.lower() and "=" in p), ""),
                "host_only": "domain=" not in low,
            }
            if key not in out:
                out[key] = {"host": r["host"], "name": name, "value": value[:120],
                            "first_seen": r["ts"], "last_seen": r["ts"],
                            "count": 0, **flags}
            out[key]["last_seen"] = r["ts"]
            out[key]["count"] += 1
            out[key]["value"] = value[:120]   # keep the newest value
    return sorted(out.values(), key=lambda c: (c["host"], c["name"]))


def cookie_header_for(host: str, existing: str = "", rows: list | None = None) -> str | None:
    """Build a merged Cookie header for `host` from the observed cookie jar.

    Matching (deliberately simple and predictable):
      * exact host match, or
      * request host is a subdomain of the cookie's host (dot boundary).

    Merge rule: JAR WINS on name conflicts — the jar always holds the freshest
    value seen through the proxy, while a template's Cookie header may be a
    stale capture. Cookies already in `existing` but absent from the jar are
    kept. Returns the full header VALUE ('a=1; b=2') or None when there is
    nothing to attach. `rows` lets tests inject synthetic jar contents.
    """
    if not host:
        return None
    jar = rows if rows is not None else cookies()
    host = host.lower()
    matches: dict[str, str] = {}
    for c in jar:
        chost = (c.get("host") or "").lower().lstrip(".")
        if not chost:
            continue
        if host == chost or host.endswith("." + chost):
            if c.get("name"):
                matches[c["name"]] = c.get("value", "")
    if not matches and not existing:
        return None
    # existing template cookies first (kept unless the jar overrides)
    merged: dict[str, str] = {}
    for pair in (existing or "").split(";"):
        name, _, val = pair.partition("=")
        name = name.strip()
        if name:
            merged[name] = val.strip()
    merged.update(matches)                     # jar wins on conflicts
    if not merged:
        return None
    return "; ".join(f"{n}={v}" for n, v in merged.items())


_NUM = re.compile(r"^\d+$")


def search_history(q: str, body_search: bool):
    """Return matching history ids: FTS when body_search, else LIKE on url."""
    db = connect()
    if body_search and q:
        try:
            # Quote the whole query as an FTS phrase; fall back to LIKE on bad syntax.
            phrase = '"' + q.replace('"', '""') + '"'
            with _LOCK:
                ids = [r[0] for r in db.execute(
                    "SELECT rowid FROM fts WHERE fts MATCH ? ORDER BY rowid DESC LIMIT 2000",
                    (phrase,))]
            return ids
        except sqlite3.OperationalError:
            return []
    if q:
        with _LOCK:
            ids = [r[0] for r in db.execute(
                "SELECT id FROM history WHERE url LIKE ? ORDER BY id DESC LIMIT 2000",
                (f"%{q}%",))]
        return ids
    return []


# ------------------------------------------------------------------ macros
def save_macro(name: str, requests: list, expect: dict,
               scheme: str = "https") -> int:
    """Insert or update (by name) a login macro; returns its id."""
    db = connect()
    with _LOCK:
        row = db.execute("SELECT id FROM macros WHERE name = ?",
                         (name,)).fetchone()
        if row:
            db.execute(
                "UPDATE macros SET requests = ?, expect = ?, scheme = ? "
                "WHERE id = ?",
                (json.dumps(requests), json.dumps(expect), scheme, row[0]))
            db.commit()
            return row[0]
        cur = db.execute(
            "INSERT INTO macros (name, requests, expect, scheme, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (name, json.dumps(requests), json.dumps(expect), scheme,
             time.time()))
        db.commit()
        return cur.lastrowid


def list_macros() -> list:
    db = connect()
    with _LOCK:
        rows = db.execute(
            "SELECT id, name, requests, expect, scheme, created_at FROM macros "
            "ORDER BY id DESC").fetchall()
    return [{"id": r["id"], "name": r["name"],
             "requests": json.loads(r["requests"]),
             "expect": json.loads(r["expect"]),
             "scheme": r["scheme"] or "https",
             "created_at": r["created_at"],
             "n_requests": len(json.loads(r["requests"]))} for r in rows]


def get_macro(mid: int) -> dict | None:
    db = connect()
    with _LOCK:
        r = db.execute("SELECT id, name, requests, expect, scheme, created_at "
                       "FROM macros WHERE id = ?", (mid,)).fetchone()
    if not r:
        return None
    return {"id": r["id"], "name": r["name"],
            "requests": json.loads(r["requests"]),
            "expect": json.loads(r["expect"]),
            "scheme": r["scheme"] or "https", "created_at": r["created_at"]}


def delete_macro(mid: int) -> bool:
    db = connect()
    with _LOCK:
        cur = db.execute("DELETE FROM macros WHERE id = ?", (mid,))
        db.commit()
    return cur.rowcount > 0
