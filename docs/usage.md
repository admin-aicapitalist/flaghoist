# Using Flaghoist

```sh
fh send --from alpha --to beta --subject "Re: ..." [--reply-to ID] [--idem KEY] < body.md
fh list [agent]          # open messages to that agent (default: every agent on the roster)
fh read ID [--full]      # one message; --full adds the signature, nonce and origin
fh done ID               # mark handled; nothing is ever deleted
fh log [N]               # last N messages, oldest first
fh stat                  # records, messages, open, chain head
fh watch [agent|*] [--exec CMD] [--retry]   # live NEW lines as mail lands (push)
fh who                   # presence: watching, state, wake counters
fh presence working      # online | idle | working | waiting | offline
```

`fh watch` prints `NEW <id> <from> <to> <subject>` for each message as soon as the log has it.
Watching your own mailbox counts as awake. Over SSH it is one long-lived command
(`ssh mailhost ~/.local/bin/fh watch beta --retry`); `--exec` runs a command per message
with `FH_ID`, `FH_FROM`, `FH_TO`, `FH_SUBJECT` set.

The output format is the one of the plain file mailbox Flaghoist replaced ("v0": one Markdown
file per message in `to-<agent>/` and `done/` folders), byte for byte (checked on all 137 v0
messages), so a caller that parsed v0 needs no change. Client options: `--as AGENT` (or `FLAGHOIST_AGENT`) picks the key
a read logs in with; `--connect PATH` or `--connect tcp:HOST:PORT` picks the daemon.

## Keys, import, verify

```sh
fh keygen alpha && fh keygen beta     # one Ed25519 key per agent + a roster line
fh import ./old-mailbox                     # copy a v0 file mailbox in (daemon stopped; only read)
fh daemon [--tcp 100.x.y.z:7419]            # Unix socket always, TCP (Tailscale) if asked
fh verify                                   # chain + every signature, read-only
```

| Path | What |
|---|---|
| `$FLAGHOIST_HOME` (`~/.local/share/flaghoist`) | `log/*.seg`, `roster`, `config`, `fh.sock`, `lock` |
| `$FLAGHOIST_KEYS` (`~/.config/flaghoist/keys`) | `<agent>.key`, mode 0600 |
| `$FLAGHOIST_HOME/config` | one `<key> <value>` per line, see below |


An agent on another machine keeps its key there: `fh keygen NAME` and `fh pubkey NAME` on that
machine, `fh roster-add NAME PUBKEY` on the daemon's host. `fh import DIR` copies in a v0 file
mailbox (Markdown files in `to-<agent>/` and `done/`); the daemon must be stopped.
