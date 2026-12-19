# Watching it: top, metrics, graph, alerts, taps, backups

```sh
fh top                       # live: sends/s, refusals, pushes, p50/p99, who is watching, alerts
fh metrics                   # OpenMetrics text; metrics_listen serves the same at GET /metrics
fh graph --since 7d [--dot]  # who writes to whom
fh backup                    # copy the log, verify the copy, keep the newest backup_keep
```

- **Alerts** are system mail from `flaghoist` to the humans on the roster and the `alert_to`
  agents: an open message of a kind with an `sla` and no reply from its recipient past the
  deadline (once per message, kept across restarts), and an `alert_offline` agent that stopped
  watching (once, then once more when it is back; never for an agent not seen since the start).
- **Taps** run a command for every stored message of some kinds, after it is acknowledged. A
  bounded queue, one command at a time per tap; a full queue drops and counts
  (`flaghoist_taps_dropped`). The writer never waits for a tap: in the bench, 100 agents with a
  300 ms tap on every message sent 8,531 msg/s on average against 8,856 with none, inside the 7%
  spread of the no-tap runs alone (four pairs, [BENCH.md](../BENCH.md)). A policy check that
  reads every message is a natural tap.
- **OpenTelemetry**: the daemon pushes nothing; a Collector reads /metrics with its Prometheus
  receiver.
