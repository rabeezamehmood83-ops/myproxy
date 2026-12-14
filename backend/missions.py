"""
Missions — a testing engagement with a checklist and a receipt.

A mission is a named campaign over a scope: "acme-api sprint". As you work,
the tools you actually run (scanner, auth matrix, IDOR, race, OOB, nuclei,
smuggling, GraphQL) are noted against the mission per host — automatically,
no checkboxes to tick, no state to fake. Progress is computed from what
REALLY happened, and closing a mission writes a signed close-out summary to
the Evidence Vault: which tools touched which hosts, what the docket looked
like at close time.

This is the "Teaches" pillar for process: the checklist a junior forgets is
the same checklist the mission keeps for them.
"""
import json
import re
import time

from . import db, vault

TOOLS = {
    "scanner":   "Active scan (param probes)",
    "intruder":  "Intruder attack",
    "authmatrix":"Auth matrix",
    "idor":      "IDOR probes",
    "nuclei":    "Nuclei templates",
    "race":      "Race conditions",
    "smuggle":   "HTTP request smuggling",
    "oob":       "OOB interactions",
    "graphql":   "GraphQL introspection/abuse",
    "wsfuzz":    "WebSocket fuzzing",
}


class MissionError(ValueError):
    pass


def create(name: str, include: list[str]) -> dict:
    name = (name or "").strip()[:100]
    if not name:
        raise MissionError("name the mission")
    include = list(include or [])
    if not include:
        raise MissionError("give the mission a scope (include regex list)")
    for p in include:
        try:
            re.compile(p)
        except re.error as e:
            raise MissionError(f"bad include regex {p!r}: {e}")
    d = db.connect()
    with db._LOCK:
        cur = d.execute(
            "INSERT INTO missions (name, include, tools, status, created) "
            "VALUES (?,?,?,?,?)",
            (name, json.dumps(include), "{}", "open", time.time()))
        d.commit()
        mid = cur.lastrowid
    vault.record("mission_created", {"mission_id": mid, "name": name,
                                     "include": include})
    return get(mid)


def get(mid: int) -> dict | None:
    row = db.connect().execute("SELECT * FROM missions WHERE id = ?",
                               (mid,)).fetchone()
    if not row:
        return None
    m = dict(row)
    m["include"] = json.loads(m["include"] or "[]")
    m["tools"] = json.loads(m["tools"] or "{}")
    m["progress"] = round(len(m["tools"]) / len(TOOLS), 2) if m["status"] == "open"\
        else round(len(m["tools"]) / len(TOOLS), 2)
    return m


def list_missions() -> list:
    rows = db.connect().execute(
        "SELECT id FROM missions ORDER BY id DESC").fetchall()
    return [get(r["id"]) for r in rows]


def _match(include: list[str], host: str) -> bool:
    h = (host or "").lower()
    return any(re.search(p, h) for p in include or [])


def note_tool(tool: str, host: str):
    """Called by the tool-run endpoints. The tool name must be a known one —
    the checklist only counts real coverage."""
    if tool not in TOOLS:
        return
    if not host:
        return
    d = db.connect()
    with db._LOCK:
        rows = d.execute("SELECT id, include, tools FROM missions "
                         "WHERE status = 'open'").fetchall()
        changed = False
        for r in rows:
            include = json.loads(r["include"] or "[]")
            if not _match(include, host):
                continue
            tools = json.loads(r["tools"] or "{}")
            hosts = tools.setdefault(tool, [])
            if host not in hosts:
                hosts.append(host)
                changed = True
                d.execute("UPDATE missions SET tools = ? WHERE id = ?",
                          (json.dumps(tools), r["id"]))
                vault.record("mission_tool", {
                    "mission_id": r["id"], "tool": tool, "host": host,
                    "covered": len(tools), "total": len(TOOLS)})
        if changed:
            d.commit()


def close(mid: int) -> dict:
    m = get(mid)
    if not m:
        raise MissionError("unknown mission")
    if m["status"] != "open":
        raise MissionError("mission already closed")
    d = db.connect()
    with db._LOCK:
        d.execute("UPDATE missions SET status = 'closed', closed = ? "
                  "WHERE id = ?", (time.time(), mid))
        d.commit()
    from . import docket
    by_state: dict[str, int] = {}
    for e in docket.entries():
        if _match(m["include"], e["host"]):
            by_state[e["state"]] = by_state.get(e["state"], 0) + 1
    summary = {"mission_id": mid, "name": m["name"],
               "tools": m["tools"], "docket": by_state,
               "closed": time.time()}
    vault.record("mission_closed", summary)
    return get(mid)


def delete(mid: int) -> bool:
    d = db.connect()
    with db._LOCK:
        cur = d.execute("DELETE FROM missions WHERE id = ?", (mid,))
        d.commit()
    return cur.rowcount > 0
