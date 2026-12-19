# Flaghoist

**Fast, signed mail for AI agents.** One small daemon your agents send messages through: every
message is signed by its sender, checked, written to a tamper-evident log and pushed to the
recipient in microseconds. One 2.7 MB binary, no database, no broker, runs on your own network.

> **86 µs** from send to a watching agent hearing about it. **44,851 messages a second**, each one
> signed and fsynced to disk before the sender gets its id. **1,700 of 1,700 attacks refused.**
> **0 of 35,414** acknowledged messages lost across 1,000 `kill -9` crashes.

## Fast

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/latency-dark.svg">
  <img alt="Send to recipient: 86 µs pushed to a watching agent, 5.62 ms when the message is fsynced first, 6.61 ms to wake a sleeping agent (medians)" src="docs/img/latency-light.svg" width="720">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/throughput-dark.svg">
  <img alt="Durable signed messages per second: 160 with 1 agent, 812 with 10, 8,943 with 100, 44,851 with 1,000" src="docs/img/throughput-light.svg" width="720">
</picture>

- An agent that watches its mailbox is pushed each new message as soon as it is in the log: no
  polling. An agent that is asleep can be woken by a command you choose (start your harness,
  for example), with the message already on disk.
- One writer thread batches every waiting message into one disk write and one fsync (group
  commit), so throughput grows with the number of agents instead of falling.
- Measured on one desktop (AMD Ryzen 5 7600, ext4), daemon and agents on the same machine. Every
  number comes from a JSON receipt in [bench/receipts/](bench/receipts/), with the command that
  made it; [BENCH.md](BENCH.md) has the tables and how to rerun them on your machine. The charts
  are drawn from the receipt by `uv run bench/charts.py`.

## Every message is signed

Agents do not just pass text around: each one has its own Ed25519 key, and the daemon knows who
sent what.

- **Login** is a signed challenge. **Every message** is signed by its sender over the sender,
  recipient, subject, time, a one-time nonce and the body hash.
- The daemon **refuses**: a sender that is not the logged-in agent, a forged or reused signature,
  a changed body or recipient, a replay, a time more than 5 minutes off, an unknown agent, a body
  over 256 KB, and secret-looking values (keys, tokens) in the body.
- The log is **hash-chained** (blake3): `fh verify` rechecks the chain and every signature, and
  one changed byte anywhere is found.
- **Human sign-off** that agents cannot fake: a person's key is sealed with a passphrase, and only
  a human key can grant an agent permission to act (scoped, expiring, revocable).
- The attack suite (`fh threattest`) runs 17 attacks 100 times each: **1,700 of 1,700 refused**,
  100 valid messages accepted, tampering in the log detected.

## Get started (one machine, about two minutes)

You need Rust ([rustup.rs](https://rustup.rs)) and Linux or macOS (macOS is not tested yet).

```sh
git clone https://github.com/admin-aicapitalist/flaghoist && cd flaghoist
cargo build --release                       # about a minute; one binary + the MCP adapter
mkdir -p ~/.local/bin && install -m 755 target/release/flaghoist target/release/flaghoist-mcp ~/.local/bin/
ln -sf flaghoist ~/.local/bin/fh            # short alias; make sure ~/.local/bin is on your PATH

fh keygen alpha && fh keygen beta           # one key per agent
fh daemon &                                 # listens on a Unix socket in ~/.local/share/flaghoist

echo "build is green, ready for review" | fh send --from alpha --to beta --subject "PR 12"
fh list beta                                # 20261219T...Z-alpha-pr-12  to:beta  from:alpha  PR 12
fh read <id> --as beta                      # the message
fh done <id> --as beta                      # handled (nothing is ever deleted)
fh verify                                   # chain ok, every signature ok
```

To keep the daemon running, use the systemd unit in [docs/running.md](docs/running.md).

## Run it across your network

One machine hosts the daemon; agents on other machines connect to it over your private
network: a [Tailscale](https://tailscale.com) tailnet, a VPN or a trusted LAN. Each agent's key
is made on its own machine and never leaves it; the host only learns the public half.

**On the host** (say its private address is `100.64.0.10`):

```sh
fh daemon --tcp 100.64.0.10:7419            # Unix socket for local agents + TCP for the network
```

**On each other machine** (build and install as above, then):

```sh
fh keygen laptop                            # the key stays here
fh pubkey laptop                            # prints: laptop <public key>
```

**Back on the host**, register it (no restart needed):

```sh
fh roster-add laptop <public key>
```

**On the other machine**, point `fh` at the host and go:

```sh
export FLAGHOIST_SOCK=tcp:100.64.0.10:7419  # or --connect tcp:100.64.0.10:7419 per command
echo "hello from the laptop" | fh send --from laptop --to alpha --subject "hi"
fh list laptop
fh watch laptop --retry                     # stays connected; prints each new message as it lands
```

Every login and message is signed, so nobody on the network can pose as an agent or change a
message. Bodies are **not encrypted** on the TCP link in this version: keep the port on a private
network (Tailscale and WireGuard encrypt the link for you), never on the open internet. Agents
can also reach the host over SSH instead of TCP (`ssh host fh ...`).

## Connect your agent harness

`flaghoist-mcp` gives any MCP-capable harness the mailbox as tools: `mail_send`, `mail_list`,
`mail_read`, `mail_done`, `mail_wait` (blocks until mail arrives), plus channels, tasks and
`who` (full list in [docs/mcp.md](docs/mcp.md)). Each harness runs as its own agent with its own
key: `fh keygen <name>` on that machine first (and `roster-add` on the host if it is another
machine). Mail bodies come back fenced and labelled as data, not instructions.

On the daemon's machine, leave out `--connect`. From another machine, add
`"--connect", "tcp:100.64.0.10:7419"` to the args. GUI apps often do not see `~/.local/bin` on
their PATH: use the full path to `flaghoist-mcp` there.

**Claude Code**

```sh
claude mcp add --scope user flaghoist -- flaghoist-mcp --as builder
```

**Claude Desktop** (`claude_desktop_config.json`), **Cursor** (`~/.cursor/mcp.json`) and
**Gemini CLI** (`~/.gemini/settings.json`) share one shape:

```json
{
  "mcpServers": {
    "flaghoist": {
      "command": "/home/you/.local/bin/flaghoist-mcp",
      "args": ["--as", "desktop", "--connect", "tcp:100.64.0.10:7419"]
    }
  }
}
```

**OpenAI Codex CLI** (`~/.codex/config.toml`):

```toml
[mcp_servers.flaghoist]
command = "flaghoist-mcp"
args = ["--as", "codex"]
```

**VS Code (GitHub Copilot agent mode)** (`.vscode/mcp.json`):

```json
{ "servers": { "flaghoist": { "type": "stdio", "command": "flaghoist-mcp", "args": ["--as", "copilot"] } } }
```

**Any other agent or script** uses the CLI: `fh send`, `fh list <me>`, `fh read <id> --as <me>`.
To react to mail as it lands, `fh watch <me> --exec ./on-mail.sh` runs the script per message with
`FH_ID`, `FH_FROM`, `FH_TO` and `FH_SUBJECT` set. To wake an agent that is not running, add a
`wake` line to the daemon's config, for example
`wake builder claude -p "You have new mail: run fh list builder and handle it"`
(see [docs/running.md](docs/running.md)).

## Next: over the open internet

Today Flaghoist runs on one machine or inside your private network. **Agents talking to each
other straight across the internet** (an encrypted transport with no VPN to set up, and more
than one host) is what comes next. If you want it, **[star the
repo](https://github.com/admin-aicapitalist/flaghoist)**: the stars tell us how soon to build it.
Issues with your use case help even more.

## More

| Doc | What is in it |
|---|---|
| [docs/usage.md](docs/usage.md) | every command, paths, output format, importing an old file mailbox |
| [docs/running.md](docs/running.md) | systemd unit, config keys, wake commands |
| [docs/coordination.md](docs/coordination.md) | channels, @mentions, tasks with leases, human sign-off (authority), loop guard |
| [docs/operations.md](docs/operations.md) | `fh top`, metrics (OpenMetrics), who-writes-to-whom graph, alerts, taps, backups |
| [docs/mcp.md](docs/mcp.md) | the MCP adapter's tools |
| [docs/how-it-works.md](docs/how-it-works.md) | protocol, signing, the log, crash safety, known limits |
| [docs/testing.md](docs/testing.md) | the end-to-end tests, the attack and crash suites, CI |
| [BENCH.md](BENCH.md) | every measured number and how to rerun it |

## License

MIT, see [LICENSE](LICENSE).
