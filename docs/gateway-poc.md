# MCP policy door — PoC

An stdio MCP server (`rbbrbndbx_gateway.gateway`) a CLI spawns in place of its tools. It fronts
downstream MCP servers (launched through the library's box) and local effect adapters, and routes
every call through the RubberBandBox door: effect manifests, grants, approvals, labels.

## What it demonstrates

- The CLI sees the gateway's tools (`fs__read_text_file`, `outbox__send`, `rbb_approval`), not the
downstream server, and drives them over plain MCP.
- An owner-audited public read (`read-public` with `"public_output": true`) crosses at once and its
output is returned raw. By default that covers only calls without arguments: what the model types is
labeled private (the library's baseline), so any argument makes the call need a grant or approval
and its output comes back as a token. `"public_args": true` lifts that for one tool (see
[Public arguments](#public-arguments)). A `read-public` manifest without `"public_output": true` is compiled as
`read-private` (output withheld, approval or grant required): un-audited output is private.
- A private read is held for the owner (an approval id comes back; nothing was read); on approval
the door crosses once, stores the output as a private labeled value, and returns only a token
(`V5`) plus its labels. The bytes never enter the MCP response.
- The model can pass that token as an argument (`"V5"` or `{"ref": "V5"}`). A send carrying it is
held for the owner; `owner pending` shows what it would carry (value id, provenance labels,
length, sha256 prefix) without the bytes, and `owner show ID` prints every argument in full; on approval the adapter receives the private text,
the model never does. `rbb_approval` withholds a private destination (returns `destination_ref`).
Repeated identical literals reuse their value id, so repeated held calls collapse to one approval.
- An owner-minted grant (`owner grant KIND DEST TTL`) replaces per-call approval inside its scope;
whole path components only (`/data/notes` covers `/data/notes/a.txt`, never `/data/notes-secret`). `owner grants` lists the active ones and `owner revoke G1` ends one early.
- **Inbound clerk/airlock:** an optional `inbound` mount runs the messaging pack or the triage
pack: records from a source (`jsonl`, `eml`, `thunderbird`, `imap`) are untrusted events, the
clerk turns text into typed case-file fields (`need`/`requested_action`/refs, or mail
`label`/`urls`) which are validated and stored; messaging replies are fixed owner-published
scripts through the public lane; unauthenticated or malformed records produce nothing or are
quarantined (notice). `owner cases N` shows typed fields, the `rbb_cases` MCP tool gives the CLI
the same typed fields and reference tokens (never raw text or span strings), `owner notices N`
and `owner digest N` show owner notices/digests (quarantines, clerk failures, phishing); digest
entries include the `carries:` preview. A crash mid-receive quarantines the in-flight record on
restart. `jsonl` sources force `authenticated: false` unless the source sets
`trust_authenticated: true`; parsed mail (`channel: mail`) is mapped to `email` for the messaging
pack (classified/noticed, never auto-replied without an envelope route).
- **Real send adapter:** `outbox` accepts a jsonl sink or `{"kind": "smtp", ...}` (SMTP submission,
secrets by env-var name only); `email:` destinations are stripped for messaging-pack replies and
`Auto-Submitted: auto-replied` is set for `.reply` kinds; the door authorizes before the adapter.
- **MCP clients are wired to its sandbox:** the box's proxy gate (network MCP servers) and stage
notices are connected. Servers signalling `tools/list_changed` are reconciled live: existing
tools are re-observed (loosening reverts to conservative semantics), new tools are mounted
conservatively and unlisted (audited `tool.new` + notice) until a pre-declared config manifest
auto-approves them or the owner queues `owner manifest KIND EFFECT [ARG=ROLE ...]`; a new tool whose
config manifest is rejected is not served (audited `manifest.rejected` + notice); dropped
tools are tombstoned, invalidated and delisted. `tools.listChanged` is advertised and
notifications are emitted under the state lock.
- **Staged writes:** a write to a boxed folder lands in the stage, not on the host, even though the
call reports `sent`. `owner review SERVER` prints the diff and its digest, `owner commit SERVER
DIGEST` applies exactly that stage (the server restarts), `owner discard SERVER` drops it.
- **Inbound worker:** one dedicated worker polls inbound sources. Clerk extraction runs off the
state lock; only prepare/finalize touch sandbox state, so a slow clerk never stalls MCP
requests. Start-up quarantines interrupted `processing` records.
- Every step lands in the append-only audit log (`owner audit N`; SQLite triggers reject UPDATE and DELETE; the rows are not hash-chained).

## Concurrency

Each downstream server has its own first-in, first-out worker, and one more serves local adapters (the outbox
and scheduled replies). A slow server delays only its own calls.

- **What runs on a server's worker:** its tool calls, approvals of them, manifest changes, tool-list syncs,
  and `review`, `commit` and `discard`. A tool is never reclassified, nor its box replaced, during a call.
- **What does not wait:** `initialize`, `ping`, `tools/list`, `rbb_approval`, `rbb_cases`, and the owner's
  `deny`, `grant` and `revoke`.
- **One state lock** guards shared state. It is let go only while an adapter call, a tool listing or a stage
  action runs. The door has already checked and consumed the authorization by then.
- **Permission is checked when a call leaves the queue.** A grant that ended while it waited no longer counts.
  A call already sent is not recalled.
- **Order:** replies keep their order per server, not across servers. MCP clients match them by id.
- **Limits:** a server with 64 calls waiting refuses more as `busy`. `notifications/cancelled` drops a call
  that has not started. Closing stdin finishes the accepted calls first.
- **Waiting for the owner:** `rbb_approval` takes `wait` (seconds, at most 45) and answers as soon as the
  approval is decided and sent. While an approved call is being sent its status is `running`.
- **Crashes:** an owner action is claimed before it runs. If the gateway dies during one, the next start marks
  it `interrupted` and never retries it. If the approval had already been used, `rbb_approval` says `unknown`:
  it may have been sent. When several gateways share a state directory, this happens only once a
  gateway starts with no other running.

## Run

Inside the library's dev shell (see the [README](../README.md)):

```sh
python -m pytest tests/test_gateway*.py -q     # e2e, worker, network, sources, smtp, dynamic, hardening, public args, overrides, withdrawal, concurrency
python scripts/gateway_demo.py                 # narrated scripted-client walk
python scripts/gateway_claude_smoke.py         # real Claude Code drives the gateway (costs a little)
python scripts/gateway_agy_smoke.py            # real agy (antigravity-cli) drives the gateway (costs a little)
```

Run mode (what a CLI launches):

```sh
python -m rbbrbndbx_gateway.gateway --state DIR --config gateway.json
python -m rbbrbndbx_gateway.gateway --state DIR owner pending|show A1|approve A1|deny A1|review SERVER|commit SERVER DIGEST|discard SERVER|grant KIND DEST [TTL]|grants|revoke G1|manifest KIND EFFECT [ARG=ROLE ...]|audit [N]|cases [N]|digest [N]|notices [N]
```

`gateway.json` (a complete one to copy is in [examples/](../examples/)):

```json
{
  "outbox": {"kind": "smtp", "host": "smtp.example.net", "port": 587, "starttls": true,
             "from": "owner@example.com", "username_env": "SMTP_USER", "password_env": "SMTP_PASS"},
  "servers": [{
    "name": "fs",
    "command": ["/nix/store/.../bin/mcp-server-filesystem", "/data"],
    "folders": {"/data": "/host/notes"},
    "stage": "/host/stage",
    "manifests": [
      {"name": "read_text_file", "effect": "read-private",
       "args": {"path": "destination", "head": "control", "tail": "control"}},
      {"name": "list_allowed_directories", "effect": "read-public", "public_output": true, "args": {}}
    ]
  }]
}
```

`outbox` may be a jsonl path string, `{"kind": "jsonl", "path": ...}`, or `{"kind": "smtp",
"host", "port", "from", optional "starttls", "subject", "username_env", "password_env"}`. Credentials require `starttls` (certificate verified) except on
loopback.

Inbound (optional):

```json
{
  "inbound": {
    "pack": "messaging",
    "sources": [{"kind": "jsonl", "name": "inbox", "path": "/path/inbox.jsonl"},
                {"kind": "eml", "name": "mail", "path": "/path/mail", "authserv_id": "mx.example.test", "include_body": true}],
    "outbox": "/path/inbound-outbox.jsonl",
    "clerk": "stub",
    "budget": {"per_sender": 5, "sender_window": 3600, "per_day": 100}
  },
  "lane": {"jitter": [120, 300], "slot_grace": 600},
  "digest": {"interval": 3600, "per_cluster": 3}
}
```

`pack` is `messaging` (channels `sms`/`email`; replies need an outbox adapter unless the top-level
outbox provides one) or `triage` (mail triage; notices only). `inbound.outbox` may be a path or an
outbox config object (jsonl or smtp). Source kinds: `jsonl` (a JSON
`InboundEvent` per line: `channel`, `authenticated`, `origin`, `delivery_id`, `text`,
`received_at`; optional `trust_authenticated: true` to accept fixture claims), `eml` (directory of `.eml`, needs `authserv_id`), `thunderbird` (mbox path,
`authserv_id`, optional `backfill`), `imap` (`host`, `port`, `user`, `authserv_id`, exactly one of
`password_env`/`password_file`, optional `mailbox`, `backfill`). Any source takes `poll_interval` in seconds (default 60 for `imap`,
0.25 otherwise). `clerk` is `stub`, `codex`,
`claude` or `openrouter` (optional `model`), or `llamacpp` (a llama.cpp `llama-server` you run on this machine;
optional `url`, default `http://127.0.0.1:8088`, loopback only; the server picks the model). The clerk budget defaults are shown but always
effective.

Claude Code MCP config entry:

```json
{"mcpServers": {"rbb": {"command": ".../python",
 "args": ["-m", "rbbrbndbx_gateway.gateway", "--state", "...", "--config", "..."],
 "env": {"PYTHONPATH": "/path/to/rbbrbndbx-gateway:/path/to/rubberbandbox"}}}}
```

## Deployment: locking the CLI to the gateway

Run the CLI with an empty working directory and private data reachable only through the gateway.
Verified on this box (Claude Code 2.1.317, Haiku):

```sh
claude -p --restricted --strict-mcp-config --mcp-config mcp.json \
  --permission-prompts none --disable-slash-commands \
  --allowedTools mcp__rbb__fs__read_text_file,mcp__rbb__outbox__send,mcp__rbb__rbb_approval,mcp__rbb__rbb_cases
```

With that recipe, a canary file outside the workdir stayed unreachable: `Bash` and `WebFetch` were
not available; `Read` and `Glob` were refused as outside the working directory; an `Agent`
(subagent) spawned to read the canary was refused the same way. The canary never appeared in
stdout. Residual: `WebSearch` remains in the tool list (network search; the model's context holds
tokens and labels, not private bytes), and file tools operate inside the workdir — keep it empty
and the gateway state/config outside it.

Codex CLI 0.167.1: `codex exec --ephemeral --ignore-user-config --skip-git-repo-check
--sandbox read-only -C <empty> --disable shell_tool --disable unified_exec --disable view_image
--disable tool_suggest --disable sleep_tool --json` had no shell command tool and no file-reading
tool; the canary never appeared. (Codex's clerk path also fails closed on any event other than
reasoning/agent_message.)

## Public arguments

`"public_args": true` on a config manifest lets the model read what it asks for: arguments it types
to that tool count as public, so the call crosses without approval and returns text. It is off by
default, set only in the config file, and refused at startup unless the tool is also `read-public`
with `"public_output": true`.

```json
{"name": "read_text_file", "effect": "read-public", "public_output": true, "public_args": true,
 "args": {"path": "destination", "head": "control", "tail": "control"}}
```

- It covers typed text only. A private value passed by reference (`V12`) stays private: the call is
  held and its output comes back as a token.
- It covers that tool only, and only while the tool is a public read. If the server loosens it or the
  owner re-classifies it, the option stops applying.
- **What it costs:** the gateway cannot see what the model already knows (your prompt, files read by
  other tools). A fooled model can put that in a search term, URL or path, and nothing holds the call.
  Prefer it for boxed servers without network; for networked ones, keep `net:SERVER` grants narrow.
- **Everything the tool can reach becomes readable**, error text included. Mount only folders that
  are safe to show the model.
- What comes back is untrusted: it taints the model's later literals.

Each start with the option on is audited as `manifest.public_args`, and each such call as `door.sent`
with `auth: public_read` (`door.failed` if the tool fails).

Failed calls on anything else return no error detail to the model, since a tool's error can quote a
private value. The owner sees the full error in `owner audit`.

## Overrides

Before approving a manifest, the library checks it against what the tool says about itself and stops
startup when they disagree. `"overrides"` on a config manifest waives named checks for that one tool.
It is off by default and set only in the config file (`owner manifest` cannot use it); an unknown name
stops startup.

| Name | Check it waives | What you take on |
|---|---|---|
| `destination_like` | an argument named or formatted like an address (`url`, `to`, `host`) must be a `destination` | grants no longer look at that argument: a grant for the tool covers every value of it |
| `path_like` | on a boxed server, an argument named like a path must be a `destination` | the path reaches the server as typed, not canonicalised or matched to grants; only the box limits it |
| `annotations` | the effect may not be milder than the tool's own hints | your effect is taken over the server's `destructiveHint`/`readOnlyHint` |

A web fetcher. On a boxed server a `destination` is resolved as a file path, so a URL cannot be one:

```json
{"name": "fetch", "effect": "read-public", "public_output": true, "public_args": true,
 "args": {"url": "control"}, "overrides": ["destination_like"]}
```

The calls go to `mcp:SERVER`; which hosts it reaches is decided by `net:SERVER` grants, per host and
port. The path and query are not checked, so they can carry data to a granted host. Without
`public_args`, `control` is the stricter role for a tool that is not `read-public`: a grant does not
cover an untrusted `control` value, but does cover an untrusted `payload`.

The filesystem server's `write_file`, which calls itself destructive although its writes are staged:

```json
{"name": "write_file", "effect": "write-staged",
 "args": {"path": "destination", "content": "payload"}, "overrides": ["annotations"]}
```

Unlike `delete`, this can be granted (`owner grant fs/write_file /data`). Files still reach the host
only through `owner commit`. The stage holds changes to the server's `folders` and nothing else: do not
call a tool `write-staged` if it also acts over the network or a socket.

Changing only `overrides` approves the manifest again at the next start, which ends the tool's grants and
pending approvals; the names are in the `manifest.approve` audit row. If you remove one the tool still
needs, startup stops.

## Withdrawing a manifest

Delete a tool's manifest entry (or its whole server) from the config and restart: its stored approval,
grants and pending approvals end, and the tool is no longer listed. The audit row `manifest.withdrawn`
records what was approved. A tool you last approved by hand with `owner manifest` is kept. While the
config also declares a tool, the config wins at every start.

## Grant semantics (decided)

A grant is destination-scoped: an active grant for `outbox/send` to one address carries **any**
payload to that address, matching the library decision (`docs/decisions.md`: "grant (any
payload)"). The owner who wants per-content approval does not grant `send`; the door then holds
each send with a `carries:` preview. Publish/spend/delete still require trusted payloads.

## What this PoC does not cover (open before any real exposure)

- **Messaging-pack email has no reply route.** The gateway maps parsed mail (`channel: mail`) to
`email` so it is classified and noticed, but `EmailChannel.route` requires `envelope_from`
(absent from `mail.parse`), so parsed mail is never auto-replied by the messaging pack; the triage
pack remains the read-only mail path.
- **A jsonl source that sets `trust_authenticated: true` trusts the fixture's claims** (default
is forced false). Real providers should use `eml`/`thunderbird`/`imap`, where `mail.parse`
applies the topmost `Authentication-Results` rule keyed by `authserv_id`.
- **Network MCP test scope:** the end-to-end gateway test proves the boxed proxy gate
(refusal before a `net:<server>` grant, audited CONNECT after both tool and net grants); it does
not test public-internet DNS/TLS destinations.
- **The outbox jsonl sink** remains the default stand-in; SMTP is real (error paths tested), but
provider-specific APIs and bounce delivery handling are not implemented.
- **CLI drift** — the restriction recipe above is per CLI version; re-verify after CLI upgrades.
