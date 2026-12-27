"""A slow downstream call delays only its own server. The timing tests drive the real gateway with boxed
servers; the ordering ones hold a fake server at an exact point."""

import json
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

import pytest

from rbbrbndbx_gateway import gateway as gateway_module
from rbbrbndbx_gateway.gateway import INTERRUPTED, Session, claim_state, owner_main, run_owner
from rbbrbndbx_gateway.workers import StateLock, UnlockedAdapter
from rubberbandbox.core import ToolManifest
from test_gateway import REPO, _env, _wait_until, owner
from test_gateway_dynamic_tools import desc, make_gateway

needs_box = pytest.mark.skipif(shutil.which("bwrap") is None, reason="bwrap is required for a boxed server")
SERVER = '''import json, sys, time

def reply(rid, result):
    print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}), flush=True)

ARGS = {"type": "object", "properties": {"seconds": {"type": "string"}}, "required": ["seconds"]}
for line in sys.stdin:
    msg = json.loads(line)
    rid = msg.get("id")
    if msg.get("method") == "initialize":
        reply(rid, {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "nap"}})
    elif msg.get("method") == "tools/list":
        reply(rid, {"tools": [
            {"name": "nap", "inputSchema": ARGS, "annotations": {"readOnlyHint": True, "openWorldHint": True}},
            {"name": "post", "inputSchema": ARGS, "annotations": {
                "readOnlyHint": False, "destructiveHint": False, "openWorldHint": False}}]})
    elif msg.get("method") == "tools/call":
        seconds = msg["params"]["arguments"]["seconds"]
        time.sleep(float(seconds))
        reply(rid, {"content": [{"type": "text", "text": "slept " + seconds}]})
'''


class Async:
    """A client that sends without waiting and notes when each reply arrives."""

    def __init__(self, argv):
        self.err, self.closed = tempfile.TemporaryFile("w+"), False
        self.proc = subprocess.Popen(argv, cwd=REPO, env=_env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=self.err, text=True, bufsize=1)
        self.replies, self.order, self._id, self._new = {}, [], 0, threading.Condition()
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self):
        for line in self.proc.stdout:
            msg = json.loads(line)
            with self._new:
                if "id" in msg:
                    self.replies[msg["id"]] = msg
                    self.order.append(msg["id"])
                self._new.notify_all()
        with self._new:
            self.closed = True
            self._new.notify_all()

    def send(self, method, params=None):
        self._id += 1
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method,
                                          "params": params or {}}) + "\n")
        return self._id

    def start(self, name, **arguments):
        return self.send("tools/call", {"name": name, "arguments": arguments})

    def get(self, rid, timeout=15):
        with self._new:
            self._new.wait_for(lambda: rid in self.replies or self.closed, timeout)
        if rid not in self.replies:
            self.err.seek(0)
            raise AssertionError(f"no reply to {rid}; stderr:\n{self.err.read()}")
        result = self.replies[rid]["result"]
        return json.loads(result["content"][0]["text"]) if "content" in result else result

    def call(self, name, **arguments):
        return self.get(self.start(name, **arguments))

    def close(self):
        if not self.proc.stdin.closed:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self._reader.join(5)
        self.proc.stdout.close()
        self.err.close()


@pytest.fixture
def run(tmp_path):
    script = tmp_path / "nap.py"
    script.write_text(SERVER)
    manifests = [{"name": "nap", "effect": "read-public", "public_output": True, "public_args": True,
                  "args": {"seconds": "payload"}},
                 {"name": "post", "effect": "send", "args": {"seconds": "payload"}}]
    config = tmp_path / "gateway.json"
    config.write_text(json.dumps({"servers": [
        {"name": n, "command": [sys.executable, str(script)], "ro_paths": [str(script)], "manifests": manifests}
        for n in ("a", "b")]}))
    state, clients = tmp_path / "state", []

    def start():
        c = Async([sys.executable, "-m", "rbbrbndbx_gateway.gateway", "--state", str(state), "--config", str(config)])
        clients.append(c)
        c.get(c.send("initialize", {"protocolVersion": "2025-06-18"}), 30)
        return c
    start.state = state
    yield start
    for c in clients:
        c.close()


@needs_box
def test_a_slow_call_delays_only_its_own_server(run):
    c = run()
    slow, queued = c.start("a__nap", seconds="5"), c.start("a__nap", seconds="0")
    c.get(c.send("ping"))
    assert len(c.get(c.send("tools/list"))["tools"]) == 5
    assert c.call("b__nap", seconds="0")["output"] == "slept 0"
    held = c.call("b__post", seconds="0")
    owner(run.state, "approve", held["approval"])
    assert c.call("rbb_approval", id=held["approval"], wait=20)["status"] == "sent"
    assert slow not in c.replies  # all of that happened inside the 5 s call
    assert c.get(slow)["output"] == "slept 5" and c.get(queued)["output"] == "slept 0"
    assert c.order.index(slow) < c.order.index(queued)


@needs_box
def test_an_approval_being_sent_says_so_and_wait_collects_it(run):
    c = run()
    aid = c.call("a__post", seconds="4")["approval"]
    began = time.monotonic()
    assert c.call("rbb_approval", id=aid, wait=0.5)["status"] == "pending"
    assert 0.4 < time.monotonic() - began < 2
    waiting = c.start("rbb_approval", id=aid, wait=45)
    owner(run.state, "approve", aid)
    info = c.call("rbb_approval", id=aid)  # approved and consumed, but not "not_sent"
    assert info["status"] == "running" and "do not repeat" in info["note"]
    assert c.get(waiting)["status"] == "sent"


@needs_box
def test_a_grant_revoked_while_its_call_is_queued_no_longer_counts(run):
    c = run()
    gid = owner(run.state, "grant", "a/post", "mcp:a").split("\t")[0]
    assert c.call("a__post", seconds="0")["status"] == "sent"
    c.start("a__nap", seconds="4")
    queued = c.start("a__post", seconds="0")
    owner(run.state, "revoke", gid)
    assert queued not in c.replies
    assert c.get(queued)["status"] == "held"


@needs_box
def test_an_action_cut_off_by_a_crash_is_reported_and_not_retried(run):
    c = run()
    aid = c.call("a__post", seconds="30")["approval"]
    owner(run.state, "approve", aid)
    assert _wait_until(lambda: c.call("rbb_approval", id=aid)["status"] == "running")
    c.proc.send_signal(signal.SIGKILL)
    c.proc.wait()
    c = run()
    info = c.call("rbb_approval", id=aid)
    assert info["status"] == "unknown" and info["owner_result"] == INTERRUPTED
    assert "owner.interrupted" in owner(run.state, "audit", "50")


@needs_box
def test_closing_stdin_finishes_accepted_calls_and_a_cancelled_one_never_runs(run):
    c = run()
    first, dropped, last = (c.start("a__nap", seconds=s) for s in ("1", "0.01", "0"))
    c.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                   "params": {"requestId": dropped}}) + "\n")
    c.close()
    assert first in c.replies and last in c.replies and dropped not in c.replies
    assert owner(run.state, "audit", "50").count("door.sent") == 2


# ---- exact interleavings, against a fake server ----

class Held:
    """A step that reports it was reached and then waits to be let go."""

    def __init__(self):
        self.reached, self.go = threading.Event(), threading.Event()

    def __call__(self, *_):
        self.reached.set()
        assert self.go.wait(10)
        return "ok"


@pytest.fixture
def fake(tmp_path):
    gw, client, adapter = make_gateway(tmp_path, [desc("echo")], {
        "fake/echo": ToolManifest("fake/echo", "send", {"text": "payload"})})
    gw.lock = StateLock()
    gw._seen, gw._seen_label, gw._seen_seq, gw._seen_row = set(), None, 0, 0
    gw.sb._door._adapters["fake/echo"] = UnlockedAdapter(adapter, gw.lock)
    gw.sb.owner_mint(["fake/echo"], ["mcp:fake"], 3600)
    session = Session(gw)
    sent = []
    session.send = sent.append
    session.replies = lambda: {m["id"]: m for m in list(sent) if "id" in m}
    yield gw, client, session
    session.close()


def _call(rid, text="x"):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": "fake__echo", "arguments": {"text": text}}}


def _answers_ping(session):
    done = threading.Event()
    threading.Thread(target=lambda: (session.dispatch({"id": "p", "method": "ping"}), done.set()), daemon=True).start()
    return done.wait(3) and "p" in session.replies()


def test_a_manifest_change_waits_for_the_call_in_progress(fake):
    gw, client, session = fake
    client.call = held = Held()
    session.dispatch(_call(1))
    assert held.reached.wait(5), session.replies()
    owner_main(gw.state, ["manifest", "fake/echo", "read-private", "text=payload"])
    session.pump()
    assert _answers_ping(session)
    assert gw.registry.approved("fake/echo").manifest.effect == "send"
    held.go.set()
    assert _wait_until(lambda: gw.registry.approved("fake/echo").manifest.effect == "read-private")
    assert '\\"sent\\"' in json.dumps(session.replies()[1])


def test_a_commit_does_not_stall_other_requests(fake):
    gw, client, session = fake
    client.commit = held = Held()
    gw.sb.store.db.execute("INSERT INTO owner_queue (at, action, ref) VALUES (0,'commit','fake abc')")
    session.pump()
    assert held.reached.wait(5) and _answers_ping(session)
    held.go.set()
    assert _wait_until(lambda: gw.sb.store.db.execute("SELECT status FROM owner_queue").fetchone() == ("done",))


def test_a_scheduled_send_does_not_stall_other_requests(fake, monkeypatch):
    gw, _, session = fake
    slow = type("Slow", (), {"execute": Held()})()
    monkeypatch.setattr(gw.sb, "tick", lambda: UnlockedAdapter(slow, gw.lock).execute())
    gw.sb.store.db.execute("INSERT INTO scheduled (egress, auth, send_at) VALUES ('{}','[]',0)")
    session.tick()
    assert slow.execute.reached.wait(5) and _answers_ping(session)
    slow.execute.go.set()


def test_a_full_queue_refuses_and_sends_nothing(fake, monkeypatch):
    _, client, session = fake
    monkeypatch.setattr(gateway_module, "MAX_WAITING", 2)
    client.call = held = Held()
    session.dispatch(_call(1))
    assert held.reached.wait(5), session.replies()
    for rid in (2, 3, 4):
        session.dispatch(_call(rid))
    refused = session.replies()[4]["result"]
    assert refused["isError"] and "busy" in refused["content"][0]["text"]
    held.go.set()
    assert _wait_until(lambda: {1, 2, 3} <= set(session.replies()))


def test_an_owner_action_claimed_twice_runs_once(fake):
    gw, client, _ = fake
    commits = []
    client.commit = commits.append
    gw.sb.store.db.execute("INSERT INTO owner_queue (at, action, ref) VALUES (0,'commit','fake abc')")
    threads = [threading.Thread(target=run_owner, args=(gw.sb, gw, 1, "commit", "fake abc")) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert commits == ["abc"]


def test_a_second_gateway_leaves_a_live_ones_action_alone(fake):
    gw, _, _ = fake
    status = lambda: gw.sb.store.db.execute("SELECT status, result FROM owner_queue").fetchone()
    first = claim_state(gw)
    gw.sb.store.db.execute("INSERT INTO owner_queue (at, action, ref, status) VALUES (0,'approve','A1','running')")
    claim_state(gw).close()
    assert status() == ("running", None)
    first.close()
    claim_state(gw).close()
    assert status() == ("failed", INTERRUPTED)


def test_revoke_checks_the_grant_and_grants_lists_only_active_ones(tmp_path, capsys):
    gw, _, _ = make_gateway(tmp_path, [desc("echo")])
    events = lambda: [e for _, e, _ in gw.sb.store.audit_log()].count("grant.end")
    assert owner_main(gw.state, ["grant", "fake/echo", "mcp:fake"]) == 0
    capsys.readouterr()
    assert owner_main(gw.state, ["grants"]) == 0
    assert capsys.readouterr().out.startswith("G1\tfake/echo\tmcp:fake\texpires in ")
    assert owner_main(gw.state, ["revoke", "G9"]) == 2 and owner_main(gw.state, ["revoke", "1"]) == 2
    assert events() == 0
    assert owner_main(gw.state, ["revoke", "G1"]) == 0 and events() == 1
    assert owner_main(gw.state, ["revoke", "G1"]) == 1 and events() == 1
    capsys.readouterr()
    owner_main(gw.state, ["grants"])
    assert capsys.readouterr().out == "no active grants\n"
