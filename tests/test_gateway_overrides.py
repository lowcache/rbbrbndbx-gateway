"""`overrides`: the owner accepts, per tool and in config only, a named check the library would refuse."""

import http.server
import json
import re
import shutil
import subprocess
import sys
import threading

import pytest

from rubberbandbox.core import ToolManifest
from test_gateway import REPO, _env, owner
from test_gateway_dynamic_tools import audit_events, desc, make_gateway, wire_names
from test_gateway_hardening import _argv, _fs, _start, needs_fs
from test_gateway_public_args import ARGS, _audit

needs_net = pytest.mark.skipif(shutil.which("bwrap") is None or shutil.which("nsenter") is None,
                               reason="bwrap and nsenter are required for a boxed network proxy")
WRITE = {"name": "write_file", "effect": "write-staged", "args": {"path": "destination", "content": "payload"}}
URL = {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}
OPEN_READ = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True}
FETCH = ToolManifest("fake/fetch", "read-private", {"url": "control"})
WEB_SERVER = '''import http.client, json, sys, urllib.parse

def reply(rid, result):
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}), flush=True)

for line in sys.stdin:
    msg = json.loads(line)
    rid = msg.get("id")
    if msg.get("method") == "initialize":
        reply(rid, {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "web"}})
    elif msg.get("method") == "tools/list":
        reply(rid, {"tools": [{"name": "fetch", "inputSchema": %s, "annotations": %s}]})
    elif msg.get("method") == "tools/call":
        url = urllib.parse.urlsplit(msg["params"]["arguments"]["url"])
        try:
            conn = http.client.HTTPConnection("127.0.0.1", 3128, timeout=10)
            conn.set_tunnel(url.hostname, url.port)
            conn.request("GET", url.path)
            text, error = conn.getresponse().read().decode(), False
        except Exception as exc:
            text, error = repr(exc), True
        reply(rid, {"content": [{"type": "text", "text": text}], "isError": error})
''' % (json.dumps(URL), json.dumps(OPEN_READ).replace("true", "True").replace("false", "False"))


def _refused(tmp_path, cfg):
    r = subprocess.run(_argv(tmp_path, cfg), cwd=REPO, env=_env(), stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=30)
    assert r.returncode != 0 and "Traceback" not in r.stderr
    return r.stderr


@pytest.fixture
def site():
    hits = []

    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"hello page")

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_port, hits
    srv.shutdown()
    srv.server_close()


@needs_net
@pytest.mark.parametrize("role", ["control", "payload"])
def test_a_boxed_fetch_tool_with_a_url_arg_works_within_its_net_grant(tmp_path, site, role):
    port, hits = site
    server = tmp_path / "web_mcp.py"
    server.write_text(WEB_SERVER)

    def cfg(**extra):
        return {"servers": [{"name": "web", "command": [sys.executable, str(server)], "ro_paths": [str(server)],
                             "network": True, "manifests": [{
                                 "name": "fetch", "effect": "read-public", "public_output": True,
                                 "public_args": True, "args": {"url": role}, **extra}]}]}

    assert "destination_like" in _refused(tmp_path, cfg())  # off by default
    client = _start(tmp_path, cfg(overrides=["destination_like"]))
    try:
        url = f"http://127.0.0.1:{port}/a"
        assert client.call("web__fetch", {"url": url})["status"] == "failed" and hits == []
        owner(tmp_path / "state", "grant", "net:web", f"127.0.0.1:{port}")
        r = client.call("web__fetch", {"url": url})
        assert r["status"] == "sent", r
        assert r["output"] == "hello page" and hits == ["/a"]
        assert client.call("web__fetch", {"url": f"http://evil.example.test:{port}/b"})["status"] == "failed"
        assert [d["target"] for d in _audit(tmp_path, "net.refused")] == [f"127.0.0.1:{port}", f"evil.example.test:{port}"]
    finally:
        client.close()


@needs_fs
def test_write_file_as_write_staged_is_grantable_and_still_needs_a_commit(tmp_path):
    client = _start(tmp_path, _fs(tmp_path, {**WRITE, "overrides": ["annotations"]}))
    state, host = tmp_path / "state", tmp_path / "notes" / "new.txt"
    try:
        args = {"path": "/data/new.txt", "content": "hello"}
        assert client.call("fs__write_file", args)["status"] == "held"
        owner(state, "grant", "fs/write_file", "/data")
        assert client.call("fs__write_file", args)["status"] == "sent"
        assert not host.exists()
        review = owner(state, "review", "fs")
        assert "+hello" in review
        owner(state, "commit", "fs", re.search(r"digest: (\w+)", review).group(1))
        assert host.read_text() == "hello"
        assert [d["overrides"] for d in _audit(tmp_path, "manifest.approve")] == [["annotations"]]
    finally:
        client.close()


@needs_fs
@pytest.mark.parametrize("bad", [["annotation"], ["annotations", "args"], "annotations", [["annotations"]], None])
def test_a_misdeclared_override_stops_startup_with_a_message(tmp_path, bad):
    err = _refused(tmp_path, _fs(tmp_path, {**WRITE, "overrides": bad}))
    assert "fs/write_file" in err and "annotations, destination_like, path_like" in err


@needs_fs
def test_an_unknown_override_is_refused_even_for_a_tool_the_server_lacks(tmp_path):
    err = _refused(tmp_path, _fs(tmp_path, {"name": "later", "overrides": ["nope"]}))
    assert "fs/later" in err and "'nope'" in err


@needs_fs
def test_changing_only_the_overrides_re_approves_at_startup(tmp_path):
    reader = {"name": "read_text_file", "effect": "read-private", "args": ARGS}
    for overrides in ([], ["path_like"], ["path_like"], []):
        _start(tmp_path, _fs(tmp_path, {**reader, "overrides": overrides})).close()
    assert [d["overrides"] for d in _audit(tmp_path, "manifest.approve")] == [[], ["path_like"], []]

    _start(tmp_path, _fs(tmp_path, {**WRITE, "overrides": ["annotations"]})).close()
    assert "manifest for fs/write_file rejected" in _refused(tmp_path, _fs(tmp_path, WRITE))  # withdrawn


def test_a_tool_added_later_is_approved_with_its_declared_overrides(tmp_path):
    gw, client, _ = make_gateway(tmp_path, [desc("echo")], {"fake/fetch": FETCH})
    gw.config_overrides = {"fake/fetch": frozenset({"destination_like"})}
    client.set_tools([desc("echo"), desc("fetch", URL, OPEN_READ)])
    gw.sync_tools()
    assert "fake__fetch" in wire_names(gw)
    row = gw.sb.store.db.execute("SELECT overrides FROM manifests WHERE tool='fake/fetch'").fetchall()
    assert row == [('["destination_like"]',)]


def test_a_returning_tool_whose_override_was_withdrawn_is_not_served(tmp_path):
    """Its old approval is still in the state database; the rejection must not leave it usable."""
    fetch = desc("fetch", URL, OPEN_READ)
    gw, client, _ = make_gateway(tmp_path, [desc("echo")], {"fake/fetch": FETCH})
    gw.config_overrides = {"fake/fetch": frozenset({"destination_like"})}
    client.set_tools([desc("echo"), fetch])
    gw.sync_tools()
    client.set_tools([desc("echo")])
    gw.sync_tools()

    gw.config_overrides = {}
    for _ in range(2):  # and it stays refused on later syncs
        client.set_tools([desc("echo"), fetch, desc("other")])
        gw.sync_tools()
        assert "fake__fetch" not in gw.by_wire and "fake/fetch" not in gw.descriptors
    assert "manifest.rejected" in audit_events(gw)
    assert "fake/other" in gw.descriptors  # one bad declaration does not stop the rest
    topics = [r[0] for r in gw.sb.store.db.execute("SELECT topic FROM notices").fetchall()]
    assert "manifest.rejected" in topics
