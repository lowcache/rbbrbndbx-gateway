# rbbrbndbx-gateway

An stdio MCP server a CLI spawns in place of its tools, routing every call through the
RubberBandBox door: effect manifests, grants, per-call approvals, provenance labels, an
inbound clerk/airlock, live tool-list sync, and a real SMTP send adapter.

The owner declares each tool in `gateway.json`: its effect, the role of every argument, and two
per-tool options that are off by default. `public_args` lets a public reader return text for what the
model types; `overrides` waives a named library check. Removing a tool's entry withdraws its approval at
the next start. Writes by a boxed server are staged until the owner reviews and commits them.

The gateway lives here as its own package (`rbbrbndbx_gateway`) depending on the
`rubberbandbox` library. See [docs/gateway-poc.md](docs/gateway-poc.md) for the full guide,
configuration, deployment recipe and open limits.

## Requirements

- **Linux with Nix.** Every MCP server the gateway fronts must be a program in `/nix/store`: the box
  shows it only its Nix runtime closure, and anything else is refused at startup. A server installed
  with `npx`, `uvx` or `pip` will not start; package it with Nix first. `nix-store` must be on `PATH`.
- `bwrap` (bubblewrap) on `PATH`, with overlay support and unprivileged user namespaces allowed.
  Servers with `"network": true` also need `nsenter` (util-linux).
- Python 3.11 or newer.

A gateway with only an outbox or inbound mail, and no `servers`, needs just Python.

## Getting started

[examples/](examples/) has a complete `gateway.json` and the setup commands for Claude Code, Codex and agy.

## Development

Depends on `rubberbandbox>=0.2.1,<0.3` (the gateway reads the library's database tables directly, so a
new minor version needs checking first; 0.2.1 contains `Sandbox.act`, `Sandbox.add_kind`,
`Sandbox.receive_prepare/receive_finish`, `McpAdapter.add_tool/remove_tool` and the registry's
`OVERRIDABLE` checks).

Local test run using the library's dev shell (bwrap, nsenter, mcp-server-filesystem), from this
directory with the library checked out beside it:

```sh
nix develop ../rubberbandbox -c env PYTHONPATH="$PWD:$PWD/../rubberbandbox" python -m pytest -q
```

If your temp directory is under `/tmp`, add `--basetemp="$(mktemp -d "$HOME/.cache/rbb-pytest.XXXXXX")"`: the
box refuses read-only paths under `/tmp`, and a few tests put their fake server there. Use a new directory
each run; pytest cannot clear the overlay folders a previous run left.

Install and run (neither package is on PyPI):

```sh
pip install "rubberbandbox @ git+https://github.com/lowcache/rubberbandbox@v0.2.1" .
rbbrbndbx-gateway --state DIR --config gateway.json   # or: python -m rbbrbndbx_gateway
```
