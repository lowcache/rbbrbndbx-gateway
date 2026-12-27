"""What a new user touches first: the version, the local clerk option and the shipped example."""

import json
import shutil
from pathlib import Path

import pytest

import rbbrbndbx_gateway
from rbbrbndbx_gateway.gateway import Gateway, handle, inbound_clerk
from rubberbandbox.clerks.llamacpp import DEFAULT_URL, LlamaCppClerk

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "gateway.json"
FS_BIN = shutil.which("mcp-server-filesystem")


def test_server_info_reports_the_package_version():
    info = handle(None, {"id": 1, "method": "initialize"})["result"]["serverInfo"]
    assert info == {"name": "rubberbandbox-gateway", "version": rbbrbndbx_gateway.__version__}
    assert "poc" not in info["version"]


@pytest.mark.parametrize("pack", ["messaging", "triage"])
def test_llamacpp_clerk_is_selectable(pack):
    clerk = inbound_clerk({"pack": pack, "clerk": "llamacpp"})
    assert isinstance(clerk, LlamaCppClerk)
    assert clerk._current_url() == DEFAULT_URL
    clerk = inbound_clerk({"pack": pack, "clerk": "llamacpp", "url": "http://127.0.0.1:9999"})
    assert clerk._current_url() == "http://127.0.0.1:9999"


def test_llamacpp_clerk_refuses_a_remote_url():
    with pytest.raises(SystemExit, match="loopback"):
        inbound_clerk({"clerk": "llamacpp", "url": "http://203.0.113.5:8088"})


@pytest.mark.skipif(FS_BIN is None, reason="mcp-server-filesystem not on PATH (nix develop provides it)")
def test_example_config_starts_and_serves_every_declared_tool(tmp_path):
    cfg = json.loads(EXAMPLE.read_text())
    (server,) = cfg["servers"]
    server["command"][0] = FS_BIN
    for name in ("notes", "stage"):
        (tmp_path / name).mkdir()
    server["folders"] = {box: str(tmp_path / "notes") for box in server["folders"]}
    server["stage"] = str(tmp_path / "stage")
    cfg["outbox"] = str(tmp_path / "outbox.jsonl")
    config = tmp_path / "gateway.json"
    config.write_text(json.dumps(cfg))
    gw = Gateway(str(tmp_path / "state"), str(config))
    try:
        served = {t["name"] for t in gw.tools_list()}
    finally:
        for client in gw.clients.values():
            client.close()
    assert served == {f"fs__{m['name']}" for m in server["manifests"]} | {"outbox__send", "rbb_approval"}
