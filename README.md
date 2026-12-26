# rbbrbndbx-gateway

An stdio MCP server a CLI spawns in place of its tools, routing every call through the
RubberBandBox door: effect manifests, grants, per-call approvals, provenance labels, an
inbound clerk/airlock, live tool-list sync, and a real SMTP send adapter.

The gateway lives here as its own package (`rbbrbndbx_gateway`) depending on the
`rubberbandbox` library. See [docs/gateway-poc.md](docs/gateway-poc.md) for the full guide,
configuration, deployment recipe and open limits.

## Development

Depends on `rubberbandbox>=0.2.1` (contains `Sandbox.act`, `Sandbox.add_kind`,
`Sandbox.receive_prepare/receive_finish` and `McpAdapter.add_tool`).

Local test run using the library's dev shell (bwrap, nsenter, mcp-server-filesystem), from this
directory with the library checked out beside it:

```sh
nix develop ../rubberbandbox -c env PYTHONPATH="$PWD:$PWD/../rubberbandbox" python -m pytest -q
```

Install and run (neither package is on PyPI):

```sh
pip install "rubberbandbox @ git+https://github.com/lowcache/rubberbandbox@v0.2.1" .
rbbrbndbx-gateway --state DIR --config gateway.json   # or: python -m rbbrbndbx_gateway
```
