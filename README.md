# rbbrbndbx-gateway

An stdio MCP server a CLI spawns in place of its tools, routing every call through the
RubberBandBox door: effect manifests, grants, per-call approvals, provenance labels, an
inbound clerk/airlock, live tool-list sync, and a real SMTP send adapter.

The gateway lives here as its own package (`rbbrbndbx_gateway`) depending on the
`rubberbandbox` library. See [docs/gateway-poc.md](docs/gateway-poc.md) for the full guide,
configuration, deployment recipe and open limits.

## Development

The upstream dependency is pinned to library commit `54b599a` (`gateway-poc`). That commit
must be pushed to `lowcache/rubberbandbox`, or the pin later replaced with a release containing
`Sandbox.act`, `Sandbox.add_kind`, `Sandbox.receive_prepare/receive_finish` and
`McpAdapter.add_tool`.

Local test run using the library's dev shell (bwrap, nsenter, mcp-server-filesystem):

```sh
cd ../rubberbandbox
PYTHONPATH="$PWD/../lowcache-git/rbbrbndbx-gateway:$PWD" \
  nix develop -c python -m pytest "$PWD/../lowcache-git/rbbrbndbx-gateway/tests" -q
```

Install and run:

```sh
pip install .
rbbrbndbx-gateway --state DIR --config gateway.json   # or: python -m rbbrbndbx_gateway
```
