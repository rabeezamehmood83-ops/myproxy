"""
Tests for the Nuclei template engine (backend/nuclei.py).

No network: the runner accepts an httpx.MockTransport, so the "target" is a
canned handler. Covers loading, interpolation, every matcher type, the dsl
subset, extractors (incl. multi-request internal variables), filters, and the
finding shape that SARIF/export expect.
"""
import asyncio
import json

import httpx

from backend import nuclei


def run(coro):
    return asyncio.run(coro)


# ------------------------------------------------------------------ loading
T_BASIC = """
id: test-basic
info:
  name: Test Basic
  author: tester
  severity: high
  tags: test,exposure
http:
  - method: GET
    path:
      - "{{BaseURL}}/secret"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["SECRET_TOKEN"]
        part: body
"""


def test_load_single_template():
    ts, probs = nuclei.load_templates_text(T_BASIC) if hasattr(
        nuclei, "load_templates_text") else (None, None)
    if ts is None:                       # loader works on files only
        import tempfile, pathlib
        p = pathlib.Path(tempfile.mkdtemp()) / "t.yaml"
        p.write_text(T_BASIC)
        ts, probs = nuclei.load_templates(p)
    assert len(ts) == 1 and not probs
    t = ts[0]
    assert t.id == "test-basic" and t.severity == "high"
    assert t.tags == ["test", "exposure"]
    assert len(t.requests) == 1
    assert t.requests[0].matchers_condition == "and"


def test_load_rejects_bad_regex_and_reports(tmp_path):
    (tmp_path / "bad.yaml").write_text(
        "id: bad\ninfo: {name: B, severity: high}\nhttp:\n"
        "  - path: ['{{BaseURL}}']\n    matchers:\n"
        "      - type: regex\n        regex: ['[unclosed']\n")
    (tmp_path / "dnsish.yaml").write_text(
        "id: not-http\ninfo: {name: N, severity: info}\n"
        "dns:\n  - name: '{{FQDN}}'\n")
    ts, probs = nuclei.load_templates(tmp_path)
    assert ts == []
    errs = " ".join(p["error"] for p in probs)
    assert "bad regex" in errs and "not runnable" in errs


def test_load_skips_non_template_yaml(tmp_path):
    (tmp_path / "notes.yaml").write_text("# just notes\n- a\n- b\n")
    ts, probs = nuclei.load_templates(tmp_path)
    assert ts == []


def test_filter_helpers(tmp_path):
    (tmp_path / "a.yaml").write_text(T_BASIC)
    (tmp_path / "b.yaml").write_text(T_BASIC.replace(
        "test-basic", "test-other").replace("high", "low").replace(
        "tags: test,exposure", "tags: test,flow"))
    ts, _ = nuclei.load_templates(tmp_path)
    assert len(nuclei.filter_templates(ts, severity="high")) == 1
    assert [t.id for t in nuclei.filter_templates(ts, tags="flow")] ==\
        ["test-other"]
    assert len(nuclei.filter_templates(ts, ids="test-")) == 2
    assert nuclei.filter_templates(ts, tags="nope") == []


# ------------------------------------------------------------- interpolation
def test_base_vars():
    v = nuclei.base_vars("https://example.com:8443/a/b?x=1")
    assert v["RootURL"] == "https://example.com:8443"
    assert v["Hostname"] == "example.com:8443"
    assert v["Port"] == "8443" and v["Scheme"] == "https"
    assert v["Path"] == "/a/b" and v["File"] == "b"


def test_render_helpers_stable_within_run():
    ctx = nuclei._RunCtx()
    r1 = nuclei.render("{{randstr}}", ctx)
    r2 = nuclei.render("{{randstr}}", ctx)
    assert r1 == r2 and len(r1) == 8
    assert nuclei.render("{{url_encode('<svg/>')}}", ctx) == "%3Csvg%2F%3E"
    assert nuclei.render("{{base64('hi')}}", ctx) == "aGk="
    assert len(nuclei.render("{{md5('hi')}}", ctx)) == 32
    assert nuclei.render("{{rand_int(5,5)}}", ctx) == "5"


def test_render_variables_and_nesting():
    ctx = nuclei._RunCtx()
    ctx.vars.update(nuclei.base_vars("http://h:1/"))
    ctx.vars["p"] = "{{BaseURL}}/x"
    out = nuclei.render("{{base64('{{p}}')}}", ctx)
    import base64 as b
    assert b.b64decode(out).decode() == "http://h:1/x"


# ------------------------------------------------------------------ matchers
RESP = dict(status=200, headers_text="Server: test\nContent-Type: text/html",
            body="<h1>hello SECRET_TOKEN world</h1>",
            content=b"<h1>hello SECRET_TOKEN world</h1>")


def _m(**kw):
    return nuclei._parse_matcher(kw)


def test_word_matcher():
    m = _m(type="word", words=["SECRET_TOKEN"])
    assert nuclei.match_response(m, **RESP, env={}) is True
    m2 = _m(type="word", words=["SECRET_TOKEN", "absent"], condition="and")
    assert nuclei.match_response(m2, **RESP, env={}) is False
    m3 = _m(type="word", words=["SECRET_TOKEN", "hello"], condition="and")
    assert nuclei.match_response(m3, **RESP, env={}) is True


def test_word_header_part_and_case():
    m = _m(type="word", words=["server: test"], part="header",
           case_insensitive=True)
    assert nuclei.match_response(m, **RESP, env={}) is True
    m2 = _m(type="word", words=["SERVER: TEST"], part="header")
    assert nuclei.match_response(m2, **RESP, env={}) is False


def test_status_regex_size_binary_negative():
    assert nuclei.match_response(_m(type="status", status=[200, 201]),
                                 **RESP, env={})
    assert nuclei.match_response(_m(type="regex", regex=["h1>hello .*<"]),
                                 **RESP, env={})
    assert nuclei.match_response(_m(type="size", size=[len(RESP["content"])]),
                                 **RESP, env={})
    assert nuclei.match_response(_m(type="size", size=[-1]), **RESP, env={})
    import binascii
    sig = binascii.hexlify(b"SECRET").decode()
    assert nuclei.match_response(_m(type="binary", binary=[sig]), **RESP,
                                 env={})
    neg = _m(type="word", words=["absent"], negative=True)
    assert nuclei.match_response(neg, **RESP, env={}) is True


def test_dsl_subset():
    env = {"status_code": 200, "body": RESP["body"],
           "all_headers": RESP["headers_text"], "headers":
           {"server": "test"}, "content_length": len(RESP["content"])}
    assert nuclei._dsl_eval(
        "contains(all_headers, 'Server:') && status_code == 200", env)
    assert nuclei._dsl_eval(
        "contains(body, 'SECRET') && regex('h1>.*<', body)", env)
    assert not nuclei._dsl_eval("status_code >= 500", env)
    # injection attempts evaluate to False, never execute
    assert not nuclei._dsl_eval("__import__('os').system('id')", env)
    assert not nuclei._dsl_eval("().__class__", env)


def test_request_matched_condition_and():
    rq = nuclei.NRequest(matchers=[
        _m(type="status", status=[200]), _m(type="word", words=["nope"])],
        matchers_condition="and")
    ok, desc = nuclei.request_matched(rq, **RESP)
    assert ok is False
    rq2 = nuclei.NRequest(matchers=[
        _m(type="status", status=[200]), _m(type="word", words=["hello"])],
        matchers_condition="and")
    ok2, desc2 = nuclei.request_matched(rq2, **RESP)
    assert ok2 and desc2  # descriptions recorded for the finding detail


# ---------------------------------------------------------------- extractors
def test_extractor_regex_group_internal():
    ex = nuclei._parse_extractor({"type": "regex", "name": "tok",
                                  "regex": ["token=([a-z0-9]+)"],
                                  "internal": True})
    rq = nuclei.NRequest(extractors=[ex])
    internal, visible = nuclei.run_extractors(
        rq, "", "session token=abc123; ok")
    assert internal == {"tok": "abc123"} and visible == []


def test_extractor_json_and_kval():
    body = json.dumps({"user": {"id": 42}, "items": ["a", "b"]})
    j = nuclei._parse_extractor({"type": "json", "name": "uid",
                                 "json": [".user.id"], "internal": True})
    internal, visible = nuclei.run_extractors(
        nuclei.NRequest(extractors=[j]), "", body)
    assert internal == {"uid": "42"} and not visible
    k = nuclei._parse_extractor({"type": "kval", "kval": ["session"]})
    iv, vv = nuclei.run_extractors(
        nuclei.NRequest(extractors=[k]), "Set-Cookie: session=xyz99; Path=/",
        "")
    assert iv == {} and vv == ["xyz99"]   # kval extracts the value only


def test_json_get_brackets():
    doc = {"a": [{"b": 7}]}
    assert nuclei._json_get(doc, "a[0].b") == 7
    assert nuclei._json_get(doc, "a[3].b") is None


# ------------------------------------------------------------- mock runs
def _mock(handler) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


T_FLOW = T_BASIC.replace(
    "{{BaseURL}}/secret", "{{BaseURL}}/start").replace(
    'words: ["SECRET_TOKEN"]\n        part: body',
    'words: ["go"]\n        part: body').replace(
    "id: test-basic", "id: test-flow") + """

# second request uses an internal extractor from the first
"""


def test_run_template_live_shape(tmp_path):
    (tmp_path / "t.yaml").write_text(T_BASIC)
    ts, probs = nuclei.load_templates(tmp_path)
    assert not probs

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/secret":
            return httpx.Response(200, text="data SECRET_TOKEN end")
        return httpx.Response(404, text="nope")

    f, skips = run(nuclei.run_template(
        ts[0], ["http://mock"], transport=_mock(handler)))
    assert skips == [] and len(f) == 1
    hit = f[0]
    # finding shape the SARIF/exporter path expects
    assert {"severity", "title", "detail", "url"} <= set(hit)
    assert hit["severity"] == "High"
    assert hit["url"].endswith("/secret")
    assert "[nuclei:test-basic]" in hit["detail"]


def test_run_template_miss_is_silent(tmp_path):
    (tmp_path / "t.yaml").write_text(T_BASIC)
    ts, _ = nuclei.load_templates(tmp_path)

    def handler(request):
        return httpx.Response(200, text="nothing to see")

    f, skips = run(nuclei.run_template(
        ts[0], ["http://mock"], transport=_mock(handler)))
    assert f == [] and skips == []


def test_multi_request_internal_extractor(tmp_path):
    (tmp_path / "f.yaml").write_text(
        "id: flow\ninfo: {name: F, severity: medium}\nhttp:\n"
        "  - method: GET\n    path: ['{{BaseURL}}/one']\n"
        "    extractors:\n"
        "      - {type: regex, name: nxt, regex: ['next=(/two\\?q=[a-z]+)'],"
        " internal: true}\n    matchers:\n      - {type: status, status: [200]}\n"
        "  - method: GET\n    path: ['{{BaseURL}}{{nxt}}']\n"
        "    matchers-condition: and\n    matchers:\n"
        "      - {type: status, status: [200]}\n"
        "      - {type: word, words: ['FOUND'], part: body}\n")
    ts, probs = nuclei.load_templates(tmp_path)
    assert not probs
    seen = []

    def handler(request):
        seen.append(request.url.path + ("?" + request.url.query.decode()
                                        if request.url.query else ""))
        if request.url.path == "/one":
            return httpx.Response(200, text="next=/two?q=hello")
        return httpx.Response(200, text="FOUND the two page")

    f, _ = run(nuclei.run_template(ts[0], ["http://mock"],
                                   transport=_mock(handler)))
    assert seen == ["/one", "/two?q=hello"]   # extractor fed request 2
    assert len(f) == 1 and f[0]["severity"] == "Medium"


def test_oob_templates_skipped_headless(tmp_path):
    (tmp_path / "o.yaml").write_text(
        "id: oobish\ninfo: {name: O, severity: high}\nhttp:\n"
        "  - path: ['{{BaseURL}}/?x={{interactsh-url}}']\n"
        "    matchers: [{type: word, words: ['ok']}]\n")
    ts, _ = nuclei.load_templates(tmp_path)
    assert ts[0].needs_oob is True
    f, skips = run(nuclei.run_template(ts[0], ["http://mock"]))
    assert f == [] and "interactsh" in skips[0]["reason"]


def test_run_nuclei_stats_and_cancel(tmp_path):
    (tmp_path / "t.yaml").write_text(T_BASIC)
    (tmp_path / "o.yaml").write_text(
        "id: oobish\ninfo: {name: O, severity: high}\nhttp:\n"
        "  - path: ['{{BaseURL}}/?x={{interactsh-url}}']\n"
        "    matchers: [{type: word, words: ['ok']}]\n")
    ts, _ = nuclei.load_templates(tmp_path)

    def handler(request):
        return httpx.Response(200, text="data SECRET_TOKEN end")

    cancel = asyncio.Event()
    progress = {}
    f, stats = run(nuclei.run_nuclei(ts, ["http://mock"], concurrency=4,
                                     transport=_mock(handler),
                                     cancel=cancel, progress=progress))
    assert stats["templates"] == 2 and stats["hits"] == 1
    assert stats["skipped_oob"] == 1
    assert progress["done"] == progress["total"] == 2
