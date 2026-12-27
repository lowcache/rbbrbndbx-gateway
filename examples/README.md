# Example setup

`gateway.json` puts the official filesystem MCP server behind the gateway, with three kinds of tool:

| Tool | Effect | What happens |
|---|---|---|
| `list_allowed_directories` | `read-public` | runs at once, returns text |
| `read_text_file` | `read-private` | held for you; the model gets a token, never the text |
| `write_file` | `write-staged` | held for you; lands in the stage, and on disk only after `owner commit` |

It also declares `outbox`, a local file that records sends instead of delivering them.

## 1. Fill in the config

Get the server's store path and put it in `command`:

```sh
nix build --no-link --print-out-paths nixpkgs#mcp-server-filesystem
```

Set `folders` to the folder to share, and `stage` and `outbox` to paths outside it. The shared folder
must already exist. Keep the config and the state directory where the model's own file tools cannot reach.

## 2. Register the gateway

With the package installed (see the [README](../README.md)), using absolute paths:

```sh
claude mcp add rbb -- rbbrbndbx-gateway --state /home/you/rbb/state --config /home/you/rbb/gateway.json
codex mcp add rbb -- rbbrbndbx-gateway --state /home/you/rbb/state --config /home/you/rbb/gateway.json
agy mcp add rbb rbbrbndbx-gateway --state /home/you/rbb/state --config /home/you/rbb/gateway.json
```

Registering adds the gateway beside the CLI's own tools; it does not remove them. To make the gateway the
only way out, use the [lockdown recipe](../docs/gateway-poc.md#deployment-locking-the-cli-to-the-gateway).

## 3. Approve calls

A held call returns an id such as `A1`. In another terminal:

```sh
rbbrbndbx-gateway --state /home/you/rbb/state owner pending
rbbrbndbx-gateway --state /home/you/rbb/state owner show A1
rbbrbndbx-gateway --state /home/you/rbb/state owner approve A1
```

Then tell the model to check `A1` with `rbb_approval`, or have it call that with `wait: 45` before you approve. For staged writes, `owner review fs` prints the diff
and a digest, and `owner commit fs DIGEST` applies it.
