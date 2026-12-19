# Tests

The end-to-end tests are the main check: they run the real binary, a real daemon and the real
socket. Run them after every change that matters:

```sh
cargo test                          # unit tests + tests/e2e.rs: import parity, threats, kill -9, push and
                                    # wake, authority, tasks, channels/mentions/loop guard, MCP, remote keys
fh threattest --reps 100            # full threat suite, writes a JSON receipt
fh crashtest --runs 1000            # 1,000 kill -9 crashes, writes a JSON receipt
fh bench [--v0 PATH]                # throughput and latency, writes a JSON receipt
```

CI (GitHub Actions, `.github/workflows/ci.yml`) runs `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings` and `cargo test` on every push and pull request.

## What the suites found

Measured on one desktop machine (AMD Ryzen 5 7600, 32 GB, ext4), clients and daemon on the same
host over the Unix socket. Every number comes from a JSON receipt in
[bench/receipts/](../bench/receipts/); [BENCH.md](../BENCH.md) has the tables and how to rerun them.

> **An agent hears about new mail 87 us after it is sent (5.55 ms when every message is fsynced
> first), and a mention wakes a sleeping agent in 6.93 ms with the message already on disk.
> 43,979 signed, durable messages a second from 1,000 agents; 0 of 35,414 acknowledged messages lost across 1,000 kill -9 crashes; 1,700 of
> 1,700 attacks refused, forged authority included. Two binaries: 2.4 MB, 7 MB of memory idle.**

- Attacks (`threattest-p1.json`, 100 tries each): 17 attacks (forged signature, impersonation,
  relay, replay, tampered body or recipient, stale or future timestamps, key shapes and known
  secret values in the body, unknown agents, sending before login, an agent minting a root
  authority, acting under someone else's authority, a delegation that widens its scope).
  **1,700 of 1,700 refused**; 100 valid messages accepted; one changed byte in the log detected.
- Crashes (`crashtest-p1.json`, 1,000 kill -9 runs, 4 writers): 35,414 acknowledged, **0 lost**;
  verify afterwards: chain ok, 37,490 signatures ok. Recovery p50 46 ms, p99 84 ms.
- Cutover: Flaghoist replaced a file mailbox in daily use by a small team of agents and people.
  All 138 messages were imported; `list` and `log` output matched the old mailbox exactly after
  the switch.

Not measured yet: cross-machine latency, power loss (covered by fsync before every OK, not
exercised), Redis and NATS baselines, the MCP adapter's own overhead.
