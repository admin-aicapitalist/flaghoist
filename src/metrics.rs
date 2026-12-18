//! Counters and histograms, rendered as OpenMetrics text (`fh metrics`, `fh top`, and an HTTP
//! /metrics endpoint when `metrics_listen` is set). An OpenTelemetry Collector reads it with its
//! Prometheus receiver; the daemon itself pushes nothing anywhere.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// Histogram bucket bounds, in microseconds (the last bucket is +Inf).
pub const BUCKETS_US: [u64; 12] =
    [50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 1_000_000];

pub struct Hist {
    counts: [AtomicU64; 13],
    sum_us: AtomicU64,
}

impl Hist {
    fn new() -> Hist {
        Hist { counts: std::array::from_fn(|_| AtomicU64::new(0)), sum_us: AtomicU64::new(0) }
    }

    pub fn observe(&self, d: Duration) {
        let us = d.as_micros() as u64;
        let i = BUCKETS_US.iter().position(|&b| us <= b).unwrap_or(BUCKETS_US.len());
        self.counts[i].fetch_add(1, Relaxed);
        self.sum_us.fetch_add(us, Relaxed);
    }

    fn render(&self, out: &mut String, name: &str, help: &str) {
        let _ = writeln!(out, "# TYPE {name} histogram\n# UNIT {name} seconds\n# HELP {name} {help}");
        let mut cum = 0;
        for (i, c) in self.counts.iter().enumerate() {
            cum += c.load(Relaxed);
            let le = BUCKETS_US.get(i).map_or("+Inf".to_string(), |b| format!("{}", *b as f64 / 1e6));
            let _ = writeln!(out, "{name}_bucket{{le=\"{le}\"}} {cum}");
        }
        let _ = writeln!(out, "{name}_count {cum}\n{name}_sum {}", self.sum_us.load(Relaxed) as f64 / 1e6);
    }
}

pub struct Metrics {
    pub started: i64,
    pub logins: AtomicU64,
    pub logins_failed: AtomicU64,
    pub sessions: AtomicU64,
    pub alerts: AtomicU64,
    pub records_written: AtomicU64,
    pub backups_ok: AtomicU64,
    pub backups_failed: AtomicU64,
    pub last_backup: AtomicU64,
    pub accepted: Mutex<BTreeMap<String, u64>>,
    pub refused: Mutex<BTreeMap<String, u64>>,
    /// A SEND, from its bytes read to the answer ready (includes the fsync).
    pub send: Hist,
    /// One batch written to the log (and fsynced).
    pub commit: Hist,
    /// From the log having a message to its NEW line written to a watcher.
    pub push: Hist,
}

impl Metrics {
    pub fn new() -> Metrics {
        Metrics {
            started: crate::util::now_unix(),
            logins: AtomicU64::new(0),
            logins_failed: AtomicU64::new(0),
            sessions: AtomicU64::new(0),
            alerts: AtomicU64::new(0),
            records_written: AtomicU64::new(0),
            backups_ok: AtomicU64::new(0),
            backups_failed: AtomicU64::new(0),
            last_backup: AtomicU64::new(0),
            accepted: Mutex::new(BTreeMap::new()),
            refused: Mutex::new(BTreeMap::new()),
            send: Hist::new(),
            commit: Hist::new(),
            push: Hist::new(),
        }
    }

    /// Count a SEND's answer: `OK ...` under its kind, `ERR <code> ...` under its code.
    pub fn count_send(&self, kind: &str, answer: &[u8]) {
        let text = String::from_utf8_lossy(&answer[..answer.len().min(64)]);
        if text.starts_with("OK") {
            *self.accepted.lock().unwrap().entry(kind.to_string()).or_default() += 1;
        } else {
            let code = text.split_whitespace().nth(1).unwrap_or("unknown").to_string();
            *self.refused.lock().unwrap().entry(code).or_default() += 1;
        }
    }

    /// The whole page. `gauges`: (name, help, value) the writer knows; `watching`: per agent.
    pub fn render(
        &self,
        gauges: &[(&str, &str, u64)],
        watching: &[(String, u32)],
        wakes: (u64, u64),
    ) -> String {
        let mut o = String::new();
        let counter = |o: &mut String, name: &str, help: &str, v: u64| {
            let _ = writeln!(o, "# TYPE {name} counter\n# HELP {name} {help}\n{name}_total {v}");
        };
        let gauge = |o: &mut String, name: &str, help: &str, v: u64| {
            let _ = writeln!(o, "# TYPE {name} gauge\n# HELP {name} {help}\n{name} {v}");
        };
        gauge(&mut o, "flaghoist_start_time_seconds", "when the daemon started (unix)", self.started as u64);
        for (n, h, v) in gauges {
            gauge(&mut o, n, h, *v);
        }
        let _ = writeln!(
            o,
            "# TYPE flaghoist_messages_accepted counter\n# HELP flaghoist_messages_accepted sends stored, by kind"
        );
        for (k, v) in self.accepted.lock().unwrap().iter() {
            let _ = writeln!(o, "flaghoist_messages_accepted_total{{kind=\"{k}\"}} {v}");
        }
        let _ = writeln!(
            o,
            "# TYPE flaghoist_messages_refused counter\n# HELP flaghoist_messages_refused sends refused, by code"
        );
        for (k, v) in self.refused.lock().unwrap().iter() {
            let _ = writeln!(o, "flaghoist_messages_refused_total{{code=\"{k}\"}} {v}");
        }
        counter(
            &mut o,
            "flaghoist_records_written",
            "log records written",
            self.records_written.load(Relaxed),
        );
        counter(&mut o, "flaghoist_logins", "logins that passed", self.logins.load(Relaxed));
        counter(&mut o, "flaghoist_logins_failed", "logins refused", self.logins_failed.load(Relaxed));
        gauge(&mut o, "flaghoist_sessions", "connections open now", self.sessions.load(Relaxed));
        counter(&mut o, "flaghoist_wakes", "wake hooks run", wakes.0);
        counter(&mut o, "flaghoist_wakes_held", "wakes held by the hourly cap", wakes.1);
        counter(&mut o, "flaghoist_alerts", "alert messages sent", self.alerts.load(Relaxed));
        counter(&mut o, "flaghoist_backups", "backups copied and verified", self.backups_ok.load(Relaxed));
        counter(&mut o, "flaghoist_backups_failed", "backups that failed", self.backups_failed.load(Relaxed));
        gauge(
            &mut o,
            "flaghoist_last_backup_time_seconds",
            "last good backup (unix, 0: none)",
            self.last_backup.load(Relaxed),
        );
        let _ = writeln!(
            o,
            "# TYPE flaghoist_agent_watching gauge\n# HELP flaghoist_agent_watching open WATCH streams per agent"
        );
        for (a, n) in watching {
            let _ = writeln!(o, "flaghoist_agent_watching{{agent=\"{a}\"}} {n}");
        }
        self.send.render(&mut o, "flaghoist_send_latency_seconds", "SEND read to answer ready");
        self.commit.render(&mut o, "flaghoist_commit_seconds", "one batch written and fsynced");
        self.push.render(&mut o, "flaghoist_push_latency_seconds", "stored to NEW line written");
        o.push_str("# EOF\n");
        o
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Metrics::new()
    }
}

/// Parse a page back: `name{labels}` -> value. For `fh top` and tests.
pub fn parse(text: &str) -> BTreeMap<String, f64> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let (k, v) = l.rsplit_once(' ')?;
            Some((k.to_string(), v.parse().ok()?))
        })
        .collect()
}

/// The bucket bound under which a fraction `q` of a histogram's samples fall, in microseconds.
pub fn quantile(m: &BTreeMap<String, f64>, name: &str, q: f64) -> Option<u64> {
    let total = *m.get(&format!("{name}_count"))?;
    if total == 0.0 {
        return None;
    }
    for b in BUCKETS_US {
        let le = format!("{name}_bucket{{le=\"{}\"}}", b as f64 / 1e6);
        if m.get(&le).copied().unwrap_or(0.0) >= q * total {
            return Some(b);
        }
    }
    Some(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_renders_cumulative_buckets_and_parses_back() {
        let m = Metrics::new();
        for us in [40, 80, 3_000, 3_000, 2_000_000] {
            m.send.observe(Duration::from_micros(us));
        }
        m.count_send("note", b"OK abc\n");
        m.count_send("note", b"ERR secret looks like a secret\n");
        let page = m.render(&[("flaghoist_messages", "messages", 7)], &[("a".into(), 1)], (2, 0));
        assert!(page.ends_with("# EOF\n"));
        let p = parse(&page);
        assert_eq!(p["flaghoist_send_latency_seconds_count"], 5.0);
        assert_eq!(p["flaghoist_send_latency_seconds_bucket{le=\"0.0001\"}"], 2.0);
        assert_eq!(p["flaghoist_messages_refused_total{code=\"secret\"}"], 1.0);
        assert_eq!(p["flaghoist_messages"], 7.0);
        assert_eq!(quantile(&p, "flaghoist_send_latency_seconds", 0.5), Some(5_000));
        assert_eq!(quantile(&p, "flaghoist_send_latency_seconds", 0.99), Some(u64::MAX));
    }
}
