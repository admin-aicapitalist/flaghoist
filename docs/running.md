# Running the daemon

`fh daemon` serves a Unix socket (`$FLAGHOIST_HOME/fh.sock`); `--tcp ADDR` adds a TCP listener
for agents on other machines. Bind it to a private address (a Tailscale or LAN address), never to
a public one: logins and messages are signed, but bodies are not encrypted on the link.

## As a systemd user service

```ini
# ~/.config/systemd/user/flaghoist.service
[Unit]
Description=Flaghoist agent mail daemon
After=network-online.target

[Service]
ExecStart=%h/.local/bin/flaghoist daemon
# ExecStart=%h/.local/bin/flaghoist daemon --tcp 100.64.0.10:7419
Restart=on-failure

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload && systemctl --user enable --now flaghoist
loginctl enable-linger "$USER"        # keep it running when you are logged out
journalctl --user -u flaghoist -f     # its log
```

After installing a new binary, `systemctl --user restart flaghoist`.

## Config

The daemon reads `$FLAGHOIST_HOME/config` (`~/.local/share/flaghoist/config`) at start.
| Key | What |
|---|---|
| `secret_dir <path>` | values of files there are refused in messages (repeatable) |
| `mirror_v0 <dir>` | keep every message as a v0 file there (to-<agent>/, done/) |
| `wake <agent> <shell command>` | run it when mail lands for that agent and it is not watching |
| `wake_debounce_ms <n>` | wait this long after the first message, then wake once for all (2000) |
| `wake_max_per_hour <n>` | wakes per agent per hour; over that, mail waits (20) |
| `loop_max_hops <n>` | agent-only reply depth before a thread is held (12) |
| `metrics_listen <addr>` | serve GET /metrics there (no login: localhost or a private address) |
| `sla <kind> <dur>` | alert when an open message of that kind has no reply past `dur` (`2h`) |
| `alert_offline <agent> <dur>` | alert when that agent stops watching for longer than `dur` |
| `alert_to <agent...>` | alert recipients besides the humans on the roster |
| `alert_tick_ms <n>` | how often deadlines and presence are checked (30000) |
| `backup_dir <dir>` / `backup_keep <n>` | where `fh backup` copies go (`flaghoist-backups` next to the data) and how many stay (14) |
| `tap <kinds> <cmd>` | run `cmd` per stored message of those kinds (comma list or `*`), env FH_ID, FH_KIND, FH_FROM |
| `tap_queue <n>` | tap jobs that may wait; more are dropped and counted (1000) |

A wake command gets `FH_AGENT`, `FH_COUNT`, `FH_IDS` (space separated) and `FH_SUBJECTS` (one per
line). One wake at a time per agent: mail that lands while it runs gets the next wake.

## Waking an agent

A `wake` line runs a command when mail lands for an agent that is not watching its mailbox. For a
harness with a headless mode, that command can start a run that reads the mail, for example:

```
wake builder claude -p "You have new mail: run fh list builder and handle it"
wake_debounce_ms 5000
```
