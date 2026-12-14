# ctx

Append-only context store for coding agents. One sentence goes into sharded JSONL files; SQLite FTS5 answers keyword queries, ticket briefs, and live-host touch hooks.

Zero third-party dependencies. Runs on Python 3.9+ across macOS, Linux, and Windows.

## Install

Using `uv`:

```sh
uv tool install git+https://github.com/lansmurf/ctx.git
```

Or clone and symlink into `~/.local/bin/ctx`:

```sh
git clone https://github.com/lansmurf/ctx.git
cd ctx
./install.sh
```

You can also install with `pipx install .` or `pip install --user .`.

## Quickstart

Initialize your store directory (defaults to `~/.local/share/ctx`):

```sh
ctx init
```

To restrict branch/directory ticket detection to specific issue prefixes:

```sh
ctx init --ticket-prefix ENG,OPS
```

Record findings as you work:

```sh
ctx add -r -t ENG-42 "MTU mismatch ruled out on gpu-03: ping -M do -s 8972 succeeded to both peers."
ctx add -c -t ENG-42 "Confirmed stale ARP entry on eth0 caused the drops; ip neigh flush restored traffic."
ctx add -d -t ENG-42 "Keep the old endpoint until mobile clients ship v3."
ctx add -m -t ENG-42 "Cordoned node gpu-03 in prod while replacing the transceiver."
ctx add -f -g "Staging DB proxy runs in namespace platform-staging as deployment cloud-sql-proxy."
```

Query and brief later sessions:

```sh
ctx brief ENG-42
ctx brief gpu-03
ctx q arp eth0
ctx q -k decision -n 20
ctx show <id-prefix>
ctx retract <id-prefix> "superseded after firmware upgrade"
ctx stats
```

## Sync across machines with Git

`ctx` writes one append-only shard per machine per month (`log/<hostname>-<yyyy-mm>.jsonl`). With Git's `merge=union` attribute on `log/*.jsonl`, concurrent writes from multiple machines or teammates merge without conflicts.

Point `ctx` at a private Git repository for your store:

```sh
ctx init ~/ctx-store --remote git@github.com:<you>/<your-ctx-store>.git
cd ~/ctx-store
git add .gitattributes
git commit -m "init ctx store"
git push -u origin main
```

Every `ctx add`, `ctx amend`, and `ctx retract` commits the touched shard and pulls/pushes in the background. Run `ctx sync` to sync in the foreground, or set `CTX_NO_SYNC=1` to disable auto-push.

## Wire into coding agents

1. Copy `examples/AGENTS-snippet.md` into your global `CLAUDE.md` or `AGENTS.md` so sessions write findings as they land and read `ctx brief` before touching live systems.
2. Add hooks so sessions automatically receive context on startup and on first touch of a live host:
   - Claude Code: merge `examples/claude-hooks.json` into `~/.claude/settings.json`
   - Codex: merge `examples/codex-hooks.json` into `~/.codex/hooks.json`
   - Antigravity CLI: merge `examples/agy-hooks.json` into `~/.gemini/config/hooks.json`

`ctx hook session` injects the brief for the ticket detected in the current git branch or directory. `ctx hook touch` watches live infrastructure commands (`ssh`, `kubectl`, `scp`, `rsync`, `helm`, `terraform`, `docker` by default) and injects prior ruled-out items and live-system changes the first time a session touches a host.

## Configuration

Settings live in `~/.config/ctx/config.json` (written by `ctx init`) and can be overridden with environment variables:

- `CTX_DIR` (`store_dir`): root directory of the store (default `~/.local/share/ctx`)
- `CTX_LOG_DIR`: override the `log/` directory directly (disables git sync)
- `CTX_FINDINGS_DIR` (`findings_dir`): optional directory of dated Markdown findings indexed alongside JSONL logs
- `CTX_MEMORY_DIR` (`memory_dir`): optional directory of Markdown memory files with YAML frontmatter indexed alongside JSONL logs
- `CTX_TICKET_PREFIX` (`ticket_prefix`): comma-separated issue prefixes to auto-detect from branch and directory names
- `CTX_LIVE_CMDS` (`live_commands`): comma-separated commands watched by `ctx hook touch`
- `CTX_TICKET`: force a ticket ID for the current shell
- `CTX_NO_SYNC`: set to `1` to skip background git push
- `CTX_CONFIG`: override the config file path
