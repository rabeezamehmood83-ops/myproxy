"""Test bootstrap — : the API token is ON by default now (red-team C1/C2),
so every test run disables it explicitly BEFORE backend.api is imported.
MYPROXY_TOKEN="" is the documented escape hatch (TOKEN_OFF_VALUES).

: tests are HERMETIC — they run against a fresh temp database, never the
live instance's project.db (a live -schema DB made the  grant tests
hit 'no column named port'; tests must own their schema version)."""
import os
import tempfile

os.environ["MYPROXY_TOKEN"] = ""

from backend import db as _db

_db.reopen(os.path.join(tempfile.mkdtemp(prefix="mpx-test-"), "test.db"))
_db.init()
