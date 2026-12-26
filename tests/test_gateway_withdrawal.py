"""Deleting a manifest entry from the config withdraws its approval at the next start; what the owner
approved by hand with `owner manifest` stays."""

import sqlite3

from test_gateway import owner
from test_gateway_hardening import _fs, _start, needs_fs
from test_gateway_overrides import WRITE
from test_gateway_public_args import ARGS, _audit

pytestmark = needs_fs
READ = {"name": "read_text_file", "effect": "read-private", "args": ARGS}
ENTRY = {**WRITE, "overrides": ["annotations"]}


def _listed(client):
    return {t["name"] for t in client.request("tools/list")["result"]["tools"]} - {"rbb_approval"}


def _run(tmp_path, *manifests, by_hand=None):
    """One gateway run: what it lists, after an optional `owner manifest KIND EFFECT ...`."""
    client = _start(tmp_path, _fs(tmp_path, *manifests))
    try:
        if by_hand:
            owner(tmp_path / "state", "manifest", *by_hand)
            client.request("ping")
        return _listed(client)
    finally:
        client.close()


def test_a_deleted_entry_is_withdrawn_with_its_grants_and_can_be_declared_again(tmp_path):
    assert _run(tmp_path, READ, ENTRY) == {"fs__read_text_file", "fs__write_file"}
    owner(tmp_path / "state", "grant", "fs/write_file", "/data")
    client = _start(tmp_path, _fs(tmp_path, READ))
    try:
        assert _listed(client) == {"fs__read_text_file"}
        r = client.call("fs__write_file", {"path": "/data/x", "content": "x"})
        assert r["status"] == "error" and "unknown tool" in r["reason"]
    finally:
        client.close()
    assert [(d["kind"], d["overrides"]) for d in _audit(tmp_path, "manifest.withdrawn")] == [
        ("fs/write_file", ["annotations"])]

    client = _start(tmp_path, _fs(tmp_path, READ, ENTRY))
    try:  # the old grant does not come back with the entry
        assert client.call("fs__write_file", {"path": "/data/x", "content": "x"})["status"] == "held"
    finally:
        client.close()


def test_a_deleted_server_is_withdrawn_too(tmp_path):
    _run(tmp_path, ENTRY)
    _start(tmp_path, {"outbox": str(tmp_path / "o.jsonl")}).close()
    with sqlite3.connect(tmp_path / "state" / "gateway.db") as db:
        assert db.execute("SELECT DISTINCT tool FROM manifests").fetchall() == [("outbox/send",)]
    db.close()


def test_approvals_made_by_hand_survive_restarts(tmp_path):
    hand = ("fs/read_text_file", "send", *(f"{a}={r}" for a, r in ARGS.items()))
    assert _run(tmp_path, by_hand=hand) == {"fs__read_text_file"}
    assert _run(tmp_path) == {"fs__read_text_file"}
    # the config takes the tool over, and the owner re-classifies it by hand: the last word is the owner's
    _run(tmp_path, READ, by_hand=hand)
    assert _run(tmp_path) == {"fs__read_text_file"}
    # the config takes it over again: now the approval is the config's, and goes with its entry
    _run(tmp_path, READ)
    assert _run(tmp_path) == set()
