"""`public_args`: the owner lets what the model types to one public reader count as public, so the
result comes back as text. References keep their labels, and failures never quote private values."""

import json
import subprocess

import pytest

from test_gateway import REPO, _env, owner
from test_gateway_hardening import _argv, _fs, _start, needs_fs

pytestmark = needs_fs
ARGS = {"path": "destination", "head": "control", "tail": "control"}


def _reader(**extra):
    return {"name": "read_text_file", "effect": "read-public", "public_output": True, "args": ARGS, **extra}


def _cfg(tmp_path, *manifests):
    cfg = _fs(tmp_path, *manifests)
    notes = tmp_path / "notes"
    (notes / "a.txt").write_text("alpha\nbeta\n")
    return {**cfg, "outbox": str(tmp_path / "o.jsonl")}


def _audit(tmp_path, event):
    lines = owner(tmp_path / "state", "audit", "500").splitlines()
    return [json.loads(x.split("\t")[3]) for x in lines if x.split("\t")[2] == event]


def test_typed_args_return_text_only_for_the_tool_the_owner_opted_in(tmp_path):
    client = _start(tmp_path, _cfg(tmp_path, _reader(public_args=True),
                                   {"name": "list_directory", "effect": "read-public", "public_output": True,
                                    "args": {"path": "destination"}}))
    try:
        r = client.call("fs__read_text_file", {"path": "/data/a.txt", "head": "1"})
        assert r["status"] == "sent" and r["output"].strip() == "alpha"
        assert client.call("fs__list_directory", {"path": "/data"})["status"] == "held"
        assert client.call("outbox__send", {"to": "a@x.test", "body": "/data/a.txt"})["status"] == "held"
        assert [d["auth"] for d in _audit(tmp_path, "door.sent")] == ["public_read"]
        assert [d["kind"] for d in _audit(tmp_path, "manifest.public_args")] == ["fs/read_text_file"]
        told = {t["name"]: t["description"] for t in client.request("tools/list")["result"]["tools"]}
        assert "public" in told["fs__read_text_file"].split("args:")[1].split(". ")[1]
        assert told["fs__list_directory"].count("counts as public") == 0
    finally:
        client.close()


def test_a_private_reference_still_holds_and_its_output_stays_a_token(tmp_path):
    client = _start(tmp_path, _cfg(tmp_path, _reader(public_args=True),
                                   {"name": "read_file", "effect": "read-private", "args": ARGS}))
    (tmp_path / "notes" / "ptr.txt").write_text("/data/a.txt")
    state = tmp_path / "state"
    try:
        owner(state, "grant", "fs/read_file", "/data/ptr.txt")
        ref = client.call("fs__read_file", {"path": "/data/ptr.txt"})["output_ref"]
        r = client.call("fs__read_text_file", {"path": ref, "head": "1"})
        assert r["status"] == "held"
        owner(state, "approve", r["approval"])
        info = client.call("rbb_approval", {"id": r["approval"]})
        assert info["status"] == "sent" and "output" not in info and "public=no" in info["output_label"]
    finally:
        client.close()


def test_the_option_is_inert_once_the_owner_tightens_the_tool(tmp_path):
    client = _start(tmp_path, _cfg(tmp_path, _reader(public_args=True)))
    try:
        owner(tmp_path / "state", "manifest", "fs/read_text_file", "read-private", *(f"{a}={r}" for a, r in ARGS.items()))
        client.request("ping")
        assert client.call("fs__read_text_file", {"path": "/data/a.txt"})["status"] == "held"
    finally:
        client.close()


@pytest.mark.parametrize("manifest", [
    _reader(public_args="yes"),
    {**_reader(public_args=True), "public_output": False},
    {**_reader(public_args=True), "effect": "read-private"},
])
def test_a_misdeclared_option_stops_startup_with_a_message(tmp_path, manifest):
    r = subprocess.run(_argv(tmp_path, _cfg(tmp_path, manifest)), cwd=REPO, env=_env(), stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=30)
    assert r.returncode != 0 and "public_args" in r.stderr and "Traceback" not in r.stderr


def test_a_public_failure_is_shown_and_taints_what_the_model_types_next(tmp_path):
    cfg = _cfg(tmp_path, _reader(public_args=True))
    client = _start(tmp_path, cfg)
    try:
        r = client.call("fs__read_text_file", {"path": "/data/nope.txt"})
        assert r["status"] == "failed" and "ENOENT" in r["reason"]
    finally:
        client.close()
    client = _start(tmp_path, cfg)  # the taint outlives a restart, like a shown output does
    try:
        client.call("outbox__send", {"to": "a@x.test", "body": "hi"})
        assert "(untrusted)" in owner(tmp_path / "state", "pending")
    finally:
        client.close()


def test_a_failed_private_call_never_quotes_the_private_value(tmp_path):
    client = _start(tmp_path, _cfg(tmp_path, {"name": "read_text_file", "effect": "read-private", "args": ARGS}))
    (tmp_path / "notes" / "ptr.txt").write_text("/data/CODENAME-ORCHID.txt")
    state = tmp_path / "state"
    try:
        owner(state, "grant", "fs/read_text_file", "/data/ptr.txt")
        ref = client.call("fs__read_text_file", {"path": "/data/ptr.txt"})["output_ref"]
        held = client.call("fs__read_text_file", {"path": ref})
        owner(state, "approve", held["approval"])
        info = client.call("rbb_approval", {"id": held["approval"]})
        assert info["status"] == "not_sent" and info["owner_result"].startswith("failed")
        owner(state, "grant", "fs/read_text_file", "/data")
        assert client.call("fs__read_text_file", {"path": ref})["status"] == "failed"
        assert "ORCHID" not in client.transcript
        assert any("ORCHID" in d["error"] for d in _audit(tmp_path, "door.failed"))  # the owner still sees it
    finally:
        client.close()
