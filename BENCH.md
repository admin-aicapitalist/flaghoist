# Flaghoist: measured numbers

Every number below comes from a JSON receipt in [bench/receipts/](bench/receipts/), release
build, clean tree, one machine: AMD Ryzen 5 7600 (6 cores, 12 threads), 32 GB, Linux
7.0.0-28-generic, ext4 on LVM, rustc 1.100.1, clients and daemon on the same machine over the
Unix socket. Rerun any of them with the command shown.

The commits named below are in the private development history this repository was cut from
(it starts from a single commit); each receipt's `git_commit` field points there too. Paths in
the receipts are shortened to `~`. v0 is the earlier private Python file mailbox Flaghoist
replaced; its bench rows are kept as measured, but its script is not part of this repo.

## P2 (commit `bba6914`): watching it, and a tap that stays off the send path

A tap (a policy check that reads every message, say) runs after a message is stored and acknowledged, from a
bounded queue. The test: the same load, 100 agents, fsync on, 20,000 messages, with no tap and
with a tap that takes 300 ms on every message (a slow policy-check stand-in; the queue fills and
drops, as designed). Four pairs, all on `bba6914`:

| Pair (receipt) | No tap | 300 ms tap on every message |
|---|---:|---:|
| `bench-p2.json` | 8,835 msg/s, p99 13.5 ms | 7,748 msg/s, p99 17.3 ms |
| `bench-p2-tap-repeat-1.json` | 9,122, p99 12.2 ms | 9,070, p99 12.7 ms |
| `bench-p2-tap-repeat-2.json` | 8,516, p99 15.7 ms | 8,989, p99 13.0 ms |
| `bench-p2-tap-repeat-3.json` | 8,952, p99 14.1 ms | 8,315, p99 15.9 ms |

Means: 8,856 msg/s without, 8,531 with (3.7% lower). The no-tap runs alone range 8,516 to 9,122
(7%), and one pair of four favours the tap: no slowdown we can measure, and four pairs cannot
rule out a small one. The design point stands either way: the writer never waits for a tap.

The rest of `bench-p2.json` matches P1 within the same spread: 44,851 durable msgs/s from 1,000
agents, push 86 us p50 (5.62 ms with fsync), a mention wakes a hook in 6.61 ms p50.

## P1 (commit `b7a484a`): push, wake-ups, coordination

> **An agent hears about new mail 87 us after it is sent (5.55 ms when every message is fsynced
> first), and a mention wakes a sleeping agent in 6.93 ms with the message already on disk.
> 43,979 signed, durable messages a second from 1,000 agents; 0 of 35,414 acknowledged messages lost across 1,000 kill -9 crashes; 1,700 of
> 1,700 attacks refused, forged authority included. Two binaries: 2.4 MB, 7 MB of memory idle.**

| Measure (receipt) | p50 | p99 |
|---|---:|---:|
| Push: send start to the watcher's NEW line, no fsync (`bench-p1.json`) | 87 us | 122 us |
| Push: same, fsync on | 5.55 ms | 6.42 ms |
| Push after the sender's OK (no fsync / fsync) | 1.5 us / 9.9 us | |
| Wake: send start to the wake hook running, mention, fsync on (200 wakes) | 6.93 ms | 7.59 ms |

Throughput and send latency, 20,000 messages per row (`bench-p1.json`):

| Agents | Durable | msgs/s | p50 | p99 |
|---:|---|---:|---:|---:|
| 1 | yes | 179 | 5.70 ms | 8.51 ms |
| 10 | yes | 953 | 10.4 ms | 11.9 ms |
| 100 | yes | 8,974 | 11.1 ms | 12.5 ms |
| 1,000 | yes | **43,979** | 21.7 ms | 26.8 ms |
| 1 | no | 13,016 | 76 us | 92 us |
| 10 | no | 81,584 | 115 us | 219 us |
| 100 | no | **94,219** | 956 us | 2.61 ms |
| 1,000 | no | 86,007 | 9.82 ms | 20.0 ms |

Against P0: durable throughput at 1,000 agents is 5% lower (43,979 vs 46,160) and idle memory
went from 4.6 to 7.0 MB: the P1 envelope carries seven more signed fields and every send runs the
authority, channel and loop checks. CLI call against v0: 5.61 ms vs 18.5 ms p50.

Crashes (`crashtest-p1.json`, 1,000 kill -9 runs, 4 writers): 35,414 acknowledged, **0 lost**;
verify afterwards: chain ok, 37,490 signatures ok. Recovery p50 46 ms, p99 84 ms.

Attacks (`threattest-p1.json`, 100 tries each): the 14 P0 attacks plus an agent minting a root
authority (refused: not_human), acting under someone else's authority (bad_authority) and a
delegation that widens its scope (widening). **1,700 of 1,700 refused**; 100 valid messages
accepted; one changed byte in the log detected.

Not measured yet: cross-machine latency (no second node, by decision), power loss, Redis and
NATS baselines, the MCP adapter's own overhead.

## P0 (commit `aa76789`)


### The card

> **46,160 messages a second from 1,000 agents, every message signed and on disk (fsync) before
> its OK, on one desktop CPU. 0 of 36,409 acknowledged messages lost across 1,000 kill -9
> crashes. 1,400 of 1,400 forged, replayed, impersonated or tampered messages refused.
> One 2.0 MB binary, 4.6 MB of memory idle.**

### Machine

AMD Ryzen 5 7600 (6 cores, 12 threads), 32 GB, Linux 7.0.0-28-generic, ext4 on LVM, rustc 1.100.1.
Clients and daemon on the same machine, Unix socket. Message body 160 bytes; about 630 bytes per
message in the log with envelope, signature and chain hash.

### Throughput and send latency

`flaghoist bench --v0 ~/agent-mail/bin/agent-mail` (receipt `bench-p0.json`). Each agent has its
own connection and sends to one shared inbox as fast as it gets answers; 20,000 messages per
row. Latency is one send as the agent sees it: sign, send, wait for the OK.

| Agents | Durable (fsync before OK) | msgs/s | p50 | p99 | p99.9 |
|---:|---|---:|---:|---:|---:|
| 1 | yes | 181 | 5.68 ms | 8.07 ms | 14.2 ms |
| 10 | yes | 804 | 11.4 ms | 16.3 ms | 21.6 ms |
| 100 | yes | 8,838 | 11.2 ms | 13.9 ms | 16.1 ms |
| 1,000 | yes | **46,160** | 20.7 ms | 25.8 ms | 29.2 ms |
| 1 | no | 14,327 | **69 us** | 83 us | 105 us |
| 10 | no | 90,237 | 105 us | 192 us | 528 us |
| 100 | no | **101,646** | 917 us | 2.29 ms | 3.09 ms |
| 1,000 | no | 98,844 | 8.07 ms | 18.2 ms | 21.1 ms |

All 160,000 messages were stored (daemon count = messages sent, every row). Daemon memory: 4.5 to
4.7 MB idle, 33 to 47 MB peak (1,000 connections). Daemon start: 6 to 7.5 ms.

How to read it: with fsync on, one agent waits for the disk (about 5.7 ms per fsync here). With
more agents, one fsync covers everyone queued (group commit), so durable throughput grows with
load: 255 times more messages a second at 1,000 agents than at 1.

### Against v0 (the Python file mailbox it replaces)

Same machine, one CLI process per message, as agents call it today (200 calls each):

| | p50 | p99 | Durable |
|---|---:|---:|---|
| v0 `agent-mail send` | 18.5 ms | 22.8 ms | no (no fsync) |
| `flaghoist send` | **5.67 ms** | 7.05 ms | yes (fsync before OK) |

3.3 times faster per call while also signing and fsyncing; most of the 5.67 ms is the fsync.
An agent that keeps its connection open and does not need fsync per message: 69 us, 266 times
faster than a v0 call. Both are measured on this machine without SSH; over SSH (how a remote agent
calls it) both pay the same SSH cost on top.

### Crashes

`flaghoist crashtest --runs 1000` (receipt `crashtest-p0.json`): 4 agents write continuously,
the daemon is killed with SIGKILL at a random moment (5 to 205 ms in), restarted, and every
message that got an OK is looked up.

- Acknowledged: 36,409. **Lost: 0.**
- Records in the log afterwards: 38,441 (written but killed before the OK went out: fine, never
  promised). `verify` after the 1,000 runs: chain ok, 38,441 signatures ok, 0 bad.
- Recovery (restart to socket open, including the full log scan): p50 43 ms, p99 82 ms, at up to
  38k records. It grows with the log; index files come later.
- Limit: kill -9 tests a process crash; the page cache survives it. Power loss is covered by
  fsync before every OK but is not exercised by this test.

### Attacks

`flaghoist threattest --reps 100` (receipt `threattest-p0.json`): 14 attacks, 100 tries each,
plus 100 valid messages as a control (all 100 accepted).

| Attack | Refused | As |
|---|---:|---|
| forged signature | 100/100 | bad_signature |
| mallory sends as alice, signed with mallory's key | 100/100 | impersonation |
| mallory relays a real message signed by alice | 100/100 | impersonation |
| log in as alice with mallory's key | 100/100 | auth refused |
| log in as an agent not on the roster | 100/100 | auth refused |
| replay of an accepted message | 100/100 | replay |
| body changed, signature kept | 100/100 | bad_body_hash |
| recipient changed, signature kept | 100/100 | bad_signature |
| signed an hour ago | 100/100 | stale |
| dated an hour ahead | 100/100 | stale |
| key shape in the body | 100/100 | secret |
| known secret value in the body | 100/100 | secret |
| recipient not on the roster | 100/100 | no_agent |
| send before login | 100/100 | auth |

**1,400 of 1,400 refused.** One byte changed in the stored log: detected (the log refuses to open).

### Against the plan's P0/P3 targets

| Target | Measured | |
|---|---|---|
| >= 20k msgs/s on one node | 46,160 durable, 101,646 not durable | met |
| 1k connected agents | 1,000 | met |
| p50 < 2 ms same node | 69 us without fsync; 5.7 ms with fsync (one disk flush) | met without fsync |
| p99 < 20 ms at 1k agents | 18.2 ms without fsync; 25.8 ms with fsync | met without fsync |
| binary < 5 MB, idle < 30 MB | 2.0 MB, 4.6 MB | met |
| 0 lost acked in 1,000 kill -9 | 0 of 36,409 | met |
| 100% forged/replayed/impersonated refused | 1,400 of 1,400 | met |

### Not measured yet

- Redis Streams and NATS JetStream on the same box with matched durability (optional baselines).
- Cross-machine latency over Tailscale (P2, needs the second node).
- Power-loss durability.
