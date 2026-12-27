# Assess rubberbandboc gateway versatility and viability

- Session: `s-BZVXJPU5` · /home/lowcache/Code/ORGs/cacheflow/lowcache/rbbrbndbx-gateway
- Started 2026-12-27 12:07 · 6 turns

**You** · 2026-12-27 12:07

do an assessmemt of the current codebase for the rubberbandboc gateway. Three things need to be looked at: versatility, ease of use/install, and viability. Can it be connected to any ai model? Can it be installed easily, and be configured and used without a large knowledge gap, and does it actually work? Also, with relase in mind, is it possible to encapsulated into a form that is expected for other apps that occupy the same space? And does it axtually do what it says it does? How does it differ/excell from other mcp-gateways, how can it do what makes it unique better?

**Nodecode**

- `eval` Listed the folder, Ran git log --oneline | head -20, Searched './.git/*', Recalled 2 entries
- `eval` Recalled 'rbbrbndbx', Listed the folder
- `eval` Searched './.git/*', Read 3 files, Ran 2 commands
- `eval` Read 5 files
- `eval` Read rbbrbndbx_gateway/gateway.py (1-400)
- `eval` Read rbbrbndbx_gateway/gateway.py (400-820)
- `eval` Read rbbrbndbx_gateway/gateway.py (820-1192)
- `eval` Listed 4 directories, Ran 3 commands
- `eval` Ran 4 commands
- `eval` Ran nix develop ../rubberbandbox -c env PYTHONPATH="$PWD:$PWD/.…
- `eval` Searched '^def test_', Read 2 files
- `eval` Listed rubberbandbox, Read 2 files, Searched 'busy_timeout\|WAL\|journal\|CREATE TABLE\|sqlite', Ran 2 commands
- `eval` Read 2 files, Listed /home/lowcache/Code/ORGs/cacheflow/lowcache/rbbrbndbx-gatew…, Ran curl -s -o /dev/null -w '%{http_code}\n' https://pypi.org/p…
- `eval` Ran nix develop ../rubberbandbox -c env PYTHONPATH="$PWD:$PWD/.…
- `eval` Searched 2 patterns, Ran git ls-remote --heads --tags origin 2>&1 | head
- `eval` Searched '_store_root\|def check_host\|def closure'
- `eval` Ran python3 - <<'EOF'nimport rensrc=open('rubberbandbox/core/__…, Searched '^EFFECTS\|^ROLES\|^OVERRIDABLE'
- `eval` Searched '^EFFECTS\|^ROLES\|^OVERRIDABLE\|^PATH_MOVED', Listed rubberbandbox/clerks

## Assessment: rbbrbndbx-gateway

Verified in this session: read `gateway.py` (1192 lines), `docs/gateway-poc.md`, tests, `scripts/`, the `rubberbandbox` library's `mcp.py`/`box.py`/`store.py`; ran the full suite (**64 passed, 41.8s**) and `scripts/gateway_demo.py` (**works, transcript matches the claims**); checked PyPI ([rubberbandbox is 404](https://pypi.org/pypi/rubberbandbox/json)) and git/GitHub state (only `origin/main`, no tags, no releases).

### 1. Versatility — can it connect to any AI model?

**Model layer: yes, by construction.** It is a plain stdio MCP server (protocols `2024-11-05` … `2025-06-18`) implementing `initialize`, `ping`, `tools/list`, `tools/call`, plus `notifications/tools/list_changed`. Any MCP-capable client that supports stdio servers can spawn it; nothing in the protocol path is Claude-specific. Claude Code's config is documented; Codex CLI's lockdown recipe is documented and was verified on-box. Per project memory, basic live runs also passed with two non-Anthropic models via opencode/OpenRouter, and the tool descriptions teach the token/approval protocol to any model.

**Real limits on "any model":**
- Tested clients in-repo: only Claude Code and Codex. `gemini` isn't installed here; Cursor/Cline/Claude Desktop/opencode config snippets aren't documented.
- The inbound LLM `clerk` exposes `stub | codex | claude | openrouter`; the library also ships a `llamacpp` clerk that the gateway does not wire up, so local models are only reachable via OpenRouter or a local server fronting it.
- **Downstream/upstream connectivity is narrow.** It cannot front remote MCP servers: `McpClient` launches local stdio processes only, no HTTP/SSE/streamable-HTTP upstream, no OAuth. In today's MCP ecosystem, hosted remote servers are a large share of what people want to put behind a gateway.
- It proxies `tools` only. Resources, prompts, sampling, elicitation, and images are not supported (server-initiated requests are refused; non-text content blocks are JSON-stringified).
- **Schema fidelity is degraded:** every exposed tool argument is advertised to the model as `{"type": "string"}`, and the downstream server's own description/parameter docs are discarded, replaced by a generated blurb. Non-string args are JSON-parsed server-side via `_coerce`, so it works, but it invites model formatting errors and loses argument hints.
- One stdio client per process; no HTTP server mode for sharing one gateway across clients.

### 2. Ease of use / install

**Install is not viable outside Nix/Linux today.**
- Neither package is on PyPI (`rubberbandbox` returns 404). `pip install .` alone **cannot resolve** `rubberbandbox>=0.2.1`; the README's two-step git-tag install is the only path.
- No `flake.nix`, no OCI image, no CI, no release tags, no CHANGELOG; version is `0.1.0`, `serverInfo.version` is `0.1.0-poc`. (The earlier stuck note about missing `.gitignore` is stale — it exists now; flake/CI are still absent.)
- **Undocumented hard runtime requirement:** `box.py` refuses any server command not under `/nix/store` (`launch_args`, line 133) and computes its runtime closure with `nix-store -qR`. So every downstream MCP server must be a Nix store path, plus Linux, `bwrap`, and (for networked servers) `nsenter`. The README only says "bwrap on PATH, and networked ones also nsenter". A `npx`/`uvx`-installed MCP server on Debian/macOS fails at launch.
- The documented test command depends on checking out `rubberbandbox` as a sibling directory.

**Use has a genuinely large knowledge gap.**
- No example `gateway.json` in the repo, no config schema, no `init`/scaffold, no `--check`/dry-run. The doc's snippets are the only references.
- Everything is fail-closed conservative: nothing is served until the owner writes a manifest per tool naming the `effect` (one of 7: `read-public`, `read-private`, `write-staged`, `send`, `publish`, `spend`, `delete`) and a `role` (of 3: `destination`, `payload`, `control`) for **every** argument, and understands the `public_output`/`public_args`/`overrides` semantics. That is a lot of vocabulary before first success.
- The owner workflow is out-of-band polling: model call returns `held` + `A#`; the owner must separately run `owner pending`/`show`/`approve`; the model must then call `rbb_approval` with the id. No push notification, no watch/TUI, no blocking wait. Many agent turns will simply stop at "held".
- Positives: startup errors are explicit `SystemExit` messages (unknown override, misdeclared `public_args`, rejected manifest); the model-facing tool description does explain tokens and approvals; `owner cases/digest/notices/audit` are readable.

### 3. Viability — does it work, and does it do what it says?

**It works and the claims check out.** All 64 tests pass; the scripted demo reproduces advertised behavior end-to-end; the Claude Code smoke script exists (not run here — costs tokens). Claims verified against code/tests: private output withheld as `V<n>` tokens, tokens passable by reference, grants destination-scoped with component boundaries, per-call approval queue, staged writes committed only via digest-checked `owner commit`, SMTP adapter with starttls/credential rules, real inbound sources (jsonl/eml/thunderbird/imap), clerk extraction and quarantine, live `tools/list_changed` reconciliation with fail-closed new-tool policy, audit triggers blocking UPDATE/DELETE, error text withheld from the model except on fully public reads, control-character sanitization in owner-facing renderers.

**Weaknesses to weigh:**
- Largest file is a single 1192-line module, and it reaches into library privates (`mcp._args`, `sb.store.db`, `store.db._conn`). Upgrade fragility.
- Audit log is append-protected by SQLite triggers but **not hash-chained or tamper-evident** (documented).
- Known security trade-offs are documented, and honestly so: grants carry any payload to a destination; `public_args` exposes anything the model already knows; parsed mail has no reply route; jsonl sources force `authenticated:false` by default.
- Adversarial evidence is thin: per memory, 18 injection runs with one easy wording produced 0 leak attempts, and that harness lives in session scratch, not the repo. There is no committed adversarial eval.
- No CI to keep the 64-test suite green as the library moves.
- No crash/performance data; per-call cost is bounded (`test_call_cost_does_not_grow_with_the_audit_log`).

### 4. Release encapsulation — is it in a form expected in this space?

**Not yet.** The expected release forms for MCP tooling are: PyPI (`uvx`/`pipx`), npm (`npx`), an OCI image, a registry/`server.json` listing, and copy-paste client config snippets. What exists is: two unpublished Python packages, git-tag install, Nix-dev-shell instructions, Nix-only runtime confinement, stdio-only single-client transport, no flake, no image, no CI, no tags. The confinement design (`bwrap` + Nix-store closure + user namespaces) is the main packaging blocker: it's a natural fit for a Nix flake package, a NixOS module, and a Nix-built OCI image; it is hostile to a naive `pipx`/`docker run` audience, and nested `bwrap` in containers is often restricted.

Minimum viable release path: publish `rubberbandbox` then `rbbrbndbx-gateway` to PyPI; add `flake.nix` exposing both packages plus a NixOS module; build an OCI image from the flake; GitHub Actions running the existing suite in the dev shell; tag and cut a release; ship an `examples/` directory with at least one full `gateway.json` and client configs for Claude Code, Claude Desktop, Cursor, Codex, Gemini CLI, and opencode.

### 5. How it differs from other MCP gateways, and how to make the unique parts better

**What most MCP gateways are:** multiplexers/proxies — aggregate many MCP servers behind one endpoint, bridge stdio↔HTTP/SSE, add auth/OAuth, tool allow/deny filtering, secrets injection, containers, logging/observability. (I'm characterizing the category, not auditing specific products.)

**What this gateway uniquely does:**
1. **Provenance/taint tracking with token-by-reference:** tool outputs are never merely filtered — private bytes stay in the store and the model manipulates `V<n>` references. This is a stronger primitive than allow/deny lists.
2. **Effect manifests + per-call approval door + grants** with declared arg roles, conservative defaults, and config-only risk opt-ins (`public_args`, `overrides`) that fail startup on misuse.
3. **Real OS confinement** of downstream servers (bwrap allowlist box, staged overlay writes, digest-verified `owner commit`), and **network egress via proxy gate** with per-target grants.
4. **Untrusted inbound airlock:** email/IMAP/Thunderbird/jsonl → clerk-typed case files with typed-field schemas, credential-free reply scripts, quarantine on crash/malformed input, rate budgets.
5. **Fail-closed live tool reconciliation:** new tools mount conservatively and stay unlisted until a manifest is approved; loosening reverts; dropped tools are tombstoned.

Its weak axes are the inverse: distribution, transport breadth, and schema/prompt fidelity — the things aggregator gateways tend to get right.

**Improvements, ranked by leverage on the unique value:**
1. **Distribution + CI** (PyPI, flake, image, tests): nothing else matters if evaluating it requires a Nix checkout. This is the top release blocker.
2. **`rbbrbndbx-gateway init` + `--check`:** connect to declared servers, read `tools/list`, emit draft manifests (guessed roles, approval-required warnings), validate existing configs. Converts a multi-hour semantics lesson into a review pass — the single biggest ease win.
3. **Preserve downstream schema and descriptions** in `tools/list` (real types/enums with a "non-strings are JSON text" note, plus the original description alongside the door blurb). Directly improves model tool-call accuracy and removes most of the stringified-schema penalty.
4. **Owner approval UX:** `owner watch` (live inbox/TUI/terminal bell), optional desktop/webhook notices, and a bounded wait mode in `rbb_approval` so an agent can sit on a held call long enough for the owner to approve instead of stranding the turn.
5. **Transport breadth while keeping the door:** streamable-HTTP/SSE server mode (multi-client sharing) and HTTP/SSE upstream servers (so hosted MCP servers can sit behind the manifest/approval policy — you retain the door even if you cannot bwrap them).
6. **Pluggable confinement backend:** keep bwrap+Nix closure as the strong mode, add an OCI/rootfs backend for non-Nix hosts, and front that in one "confinement" config key.
7. **Committed adversarial eval** (prompt-injection, exfiltration attempts, `public_args` abuse) with real leak-attempt wording — the current 18-run result isn't evidence of much, and this is the exact claim buyers of a policy door will probe.
8. **Hygiene:** split `gateway.py`, replace `mcp._args`/`_conn` private access with public surfaces, hash-chain the audit log if you want tamper-evidence as a claim, drop `-poc` from `serverInfo`.

**Recorded by reflection** · 2026-12-27 12:09

[experience] recap of the turn above, by a reflection of this session

**Nodecode**

Assessed rbbrbndbx-gateway: 64 tests and demo pass, claims verified; flagged PyPI 404 (install broken), hidden /nix/store+bwrap+nsenter runtime requirement, stdio-only upstream, stringified tool schemas, manual manifest/approval UX, missing flake/CI/tags; updated stale release-blockers and test-run cells (64 pass, .gitignore present).

**You** · 2026-12-27 12:10

gemini IS installed here as antigravity-cli the binary is agy

**Nodecode**

- `eval` Ran 2 commands
- `eval` Ran agy mcp add --help 2>&1 | head -40
- `eval` Searched 'gemini'

Correction accepted — my "gemini isn't installed here" check was wrong because I probed the wrong binary name.

Verified now:
- `agy` is at `/home/lowcache/.local/bin/agy`, version 1.6.4 (antigravity-cli).
- It has native stdio MCP support with env vars: `agy mcp add -e PYTHONPATH=<gateway>:<rubberbandbox> rbb <python> -m rbbrbndbx_gateway.gateway --state <dir> --config <gateway.json>` (also `agy mcp list|enable|disable|remove`).

So the revised assessment point: **three CLI clients are installed here and configurable against the gateway — Claude Code, Codex CLI, and Gemini CLI (`agy`)**. The repo still has no smoke test for agy (only `scripts/gateway_claude_smoke.py`); adding an `agy` equivalent is a small, concrete gap to close, and it would also test a third model family against the token/approval protocol. Everything else in the assessment stands: the `agy` client connecting does not change the gateway's Nix-store/bwrap runtime requirement for downstream servers or its stdio-only upstream.

**Recorded by reflection** · 2026-12-27 12:10

[experience] recap of the turn above, by a reflection of this session

**Nodecode**

Recap: corrected the gateway assessment's client caveat — Gemini CLI is installed as `agy` (antigravity-cli 1.6.4) with `agy mcp add -e KEY=value` stdio support, so three CLI clients (Claude Code, Codex, agy) can configure the gateway; still open: no agy smoke test in the repo, Nix-store/bwrap runtime and stdio-only upstream limits unchanged.

**You** · 2026-12-27 12:10

close the agy gap

**Nodecode**

- `eval` Ran 2 commands, Listed 2 directories
- `eval` Listed 2 directories, Searched '*antigravity*', Ran 2 commands
- `eval` Listed 2 directories, Searched '*antigravity*', Ran readlink -f $(which agy)
- `eval` Listed ~/.gemini/antigravity-cli, Searched '~/.gemini/antigravity-cli', Read ~/.gemini/antigravity-cli/mcp_config.json
- `eval` Read ~/.gemini/antigravity-cli/settings.json, Ran 2 commands, Listed ~/.gemini/antigravity-cli/mcp
- `eval` Listed ~/.local/bin/agy, Read ~/.local/bin/agy, Ran 2 commands
- `eval` Ran B=$(readlink -f ~/.local/bin/agy), Searched 3 patterns
- `eval` Ran B=$(readlink -f ~/.local/bin/agy), Searched 3 patterns
- `eval` Ran agy --settings '{"mcp_config_json":"{\"mcpServers\":{\"zz\"…
- `eval` Ran 4 commands, Listed $T, Searched 'AGY_CLI_[A-Z_]+'
- `eval` Ran strace -f -e trace=openat -o /tmp/agy.trace agy mcp list >/…, Searched 2 patterns
- `eval` Searched '"/home/lowcache/.gemini/[^"]*"', Listed ~/.gemini/config, Ran 4 commands, Wrote $T/.gemini/config/mcp_config.json
- `eval` Read 2 files, Listed ~/.gemini/antigravity-cli, Searched '*token*'
- `eval` Ran timeout 120 agy -p --output-format stream-json --disable-sl…
- `eval` Ran timeout 120 agy --output-format stream-json --disable-slash…

**Recorded by reflection** · 2026-12-27 12:13

[experience] recap of the turn above, by a reflection of this session

**Nodecode**

Task: close the agy gap by adding a Gemini CLI smoke test for the gateway; so far mapped agy 1.6.4 (`~/.local/bin/agy`): MCP config at `~/.gemini/config/mcp_config.json` (temp-HOME isolatable, `--settings` rejects mcp_config_json), `agy mcp add -e KEY=value name cmd args...`, prompt must be `-p='...'`; unverified: agy print-mode turn (interrupted) and oauth creds path for temp HOME — next: write `scripts/gateway_agy_smoke.py` and run it.
