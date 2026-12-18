//! Push: new-mail events, presence, and wake hooks.
//!
//! - WATCH: a connection asks for a live stream of `NEW <id> <from> <to> <subject>` lines for one
//!   mailbox (or `*`). An agent watching its own mailbox counts as awake.
//! - Presence: who is watching, and the state an agent set (idle, working, waiting, offline).
//! - Wake hooks: `wake <agent> <shell command>` in the config. Mail for an agent that is not
//!   watching starts a debounce window (`wake_debounce_ms`, default 2000); when it closes the
//!   command runs once for everything that came in (env FH_AGENT, FH_COUNT, FH_IDS, FH_SUBJECTS).
//!   One wake at a time per agent: mail that comes while it runs waits for the next. At most
//!   `wake_max_per_hour` wakes per agent (default 20); over that, mail waits and the skip is logged.

use crate::util::now_unix;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc};

/// Something an agent should hear about: new mail (`NEW ...`) or a task change (`TASK ...`).
pub struct Event {
    pub id: String,
    pub subject: String,
    /// The line a watcher gets.
    pub line: String,
    /// Who it is for: the recipient, channel members, grantees, a task's creator.
    pub targets: Vec<String>,
    /// Named with @: they hear it even outside the channel, and are woken at once.
    pub mentions: Vec<String>,
    /// Whether targets are woken (debounced). Channel posts are not; mentions always are.
    pub wake: bool,
    /// When the log had it (after fsync): mail-to-wake latency starts here.
    pub at: Instant,
    /// The message kind (`note` if unset); empty for task lines. Taps filter on it.
    pub kind: String,
}

impl Event {
    pub fn mail(m: &crate::msg::Stored, targets: Vec<String>, mentions: Vec<String>, wake: bool) -> Event {
        Event {
            id: m.id().into(),
            subject: m.get("subject").into(),
            line: format!("NEW {} {} {} {}\n", m.id(), m.get("from"), m.get("to"), m.get("subject")),
            targets,
            mentions,
            wake,
            at: Instant::now(),
            kind: match m.get("x-kind") {
                "" => "note".to_string(),
                k => k.to_string(),
            },
        }
    }

    pub fn line(id: &str, line: String, targets: Vec<String>, wake: bool) -> Event {
        Event {
            id: id.into(),
            subject: line.trim().into(),
            line,
            targets,
            mentions: vec![],
            wake,
            at: Instant::now(),
            kind: String::new(),
        }
    }

    pub fn for_agent(&self, a: &str) -> bool {
        a == "*" || self.targets.iter().any(|t| t == a) || self.mentions.iter().any(|t| t == a)
    }
}

#[derive(Default)]
struct Presence {
    watching: usize,
    state: String,
    since: i64,
}

pub struct Live {
    pub events: broadcast::Sender<Arc<Event>>,
    presence: Mutex<HashMap<String, Presence>>,
    pub wakes: AtomicU64,
    pub wakes_held: AtomicU64,
    pub m: crate::metrics::Metrics,
    pub taps_run: AtomicU64,
    pub taps_dropped: AtomicU64,
}

pub const STATES: [&str; 5] = ["online", "idle", "working", "waiting", "offline"];

impl Live {
    pub fn new() -> Arc<Live> {
        let (events, _) = broadcast::channel(65_536);
        Arc::new(Live {
            events,
            presence: Mutex::new(HashMap::new()),
            wakes: AtomicU64::new(0),
            wakes_held: AtomicU64::new(0),
            m: crate::metrics::Metrics::new(),
            taps_run: AtomicU64::new(0),
            taps_dropped: AtomicU64::new(0),
        })
    }

    pub fn watch(self: &Arc<Self>, agent: &str) -> WatchGuard {
        let mut p = self.presence.lock().unwrap();
        let e = p.entry(agent.to_string()).or_default();
        e.watching += 1;
        if e.watching == 1 {
            e.since = now_unix();
        }
        WatchGuard { live: self.clone(), agent: agent.to_string() }
    }

    pub fn set_state(&self, agent: &str, state: &str) {
        let mut p = self.presence.lock().unwrap();
        let e = p.entry(agent.to_string()).or_default();
        e.state = state.to_string();
        e.since = now_unix();
    }

    /// Open WATCH streams per agent that ever had one.
    pub fn watching(&self) -> Vec<(String, u32)> {
        let p = self.presence.lock().unwrap();
        let mut v: Vec<(String, u32)> = p.iter().map(|(a, x)| (a.clone(), x.watching as u32)).collect();
        v.sort();
        v
    }

    pub fn is_watched(&self, agent: &str) -> bool {
        self.presence.lock().unwrap().get(agent).is_some_and(|p| p.watching > 0)
    }

    /// `agent state watchers since` per roster agent, then the wake counters.
    pub fn who(&self, agents: &[String]) -> String {
        let p = self.presence.lock().unwrap();
        let mut out = String::new();
        for a in agents {
            let (state, watching, since) = match p.get(a) {
                Some(x) => {
                    let st = if !x.state.is_empty() {
                        x.state.as_str()
                    } else if x.watching > 0 {
                        "online"
                    } else {
                        "offline"
                    };
                    (st, x.watching, crate::util::iso(x.since))
                }
                None => ("offline", 0, "-".to_string()),
            };
            out += &format!("{a} {state} watching:{watching} since:{since}\n");
        }
        out += &format!(
            "wakes {} held {}\n",
            self.wakes.load(Ordering::Relaxed),
            self.wakes_held.load(Ordering::Relaxed)
        );
        out
    }
}

pub struct WatchGuard {
    live: Arc<Live>,
    agent: String,
}

impl Drop for WatchGuard {
    fn drop(&mut self) {
        let mut p = self.live.presence.lock().unwrap();
        if let Some(e) = p.get_mut(&self.agent) {
            e.watching = e.watching.saturating_sub(1);
        }
    }
}

pub struct WakeCfg {
    pub cmds: HashMap<String, String>,
    pub debounce: Duration,
    pub max_per_hour: usize,
}

impl WakeCfg {
    pub fn from_config(data: &std::path::Path) -> WakeCfg {
        let get = |k: &str| crate::server::config_values(data, k);
        let cmds = get("wake")
            .into_iter()
            .filter_map(|l| l.split_once(' ').map(|(a, c)| (a.to_string(), c.trim().to_string())))
            .collect();
        let num = |k: &str, d: u64| get(k).first().and_then(|v| v.parse().ok()).unwrap_or(d);
        WakeCfg {
            cmds,
            debounce: Duration::from_millis(num("wake_debounce_ms", 2000)),
            max_per_hour: num("wake_max_per_hour", 20) as usize,
        }
    }
}

#[derive(Default)]
struct Pending {
    mail: Vec<Arc<Event>>,
    deadline: Option<tokio::time::Instant>,
    running: bool,
    fired: Vec<Instant>,
}

/// The waker: one task, every agent's wake state.
pub async fn waker(live: Arc<Live>, cfg: WakeCfg) {
    if cfg.cmds.is_empty() {
        return;
    }
    for (a, c) in &cfg.cmds {
        eprintln!("flaghoist: wake hook for {a}: {c}");
    }
    let mut rx = live.events.subscribe();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<String>();
    let mut st: HashMap<String, Pending> = HashMap::new();
    loop {
        let next = st.values().filter(|p| !p.running).filter_map(|p| p.deadline).min();
        tokio::select! {
            ev = rx.recv() => match ev {
                Ok(ev) => {
                    let now = tokio::time::Instant::now();
                    // A mention cuts through the debounce; plain mail waits for the window.
                    for a in ev.mentions.iter().filter(|a| cfg.cmds.contains_key(*a)) {
                        let p = st.entry(a.clone()).or_default();
                        p.deadline = Some(now);
                        p.mail.push(ev.clone());
                    }
                    if ev.wake {
                        for a in ev.targets.iter().filter(|a| cfg.cmds.contains_key(*a) && !ev.mentions.contains(a)) {
                            let p = st.entry(a.clone()).or_default();
                            if p.deadline.is_none() {
                                p.deadline = Some(now + cfg.debounce);
                            }
                            p.mail.push(ev.clone());
                        }
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => eprintln!("flaghoist: waker lagged {n} events"),
                Err(broadcast::error::RecvError::Closed) => return,
            },
            Some(agent) = done_rx.recv() => {
                if let Some(p) = st.get_mut(&agent) {
                    p.running = false;
                    if !p.mail.is_empty() && p.deadline.is_none() {
                        p.deadline = Some(tokio::time::Instant::now() + cfg.debounce);
                    }
                }
            }
            _ = async { tokio::time::sleep_until(next.unwrap()).await }, if next.is_some() => {
                let now = tokio::time::Instant::now();
                let due: Vec<String> = st
                    .iter()
                    .filter(|(_, p)| !p.running && p.deadline.is_some_and(|d| d <= now))
                    .map(|(a, _)| a.clone())
                    .collect();
                for agent in due {
                    let p = st.get_mut(&agent).unwrap();
                    p.deadline = None;
                    if live.is_watched(&agent) {
                        p.mail.clear(); // awake and watching: it saw the mail itself
                        continue;
                    }
                    p.fired.retain(|t| t.elapsed() < Duration::from_secs(3600));
                    if p.fired.len() >= cfg.max_per_hour {
                        live.wakes_held.fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "flaghoist: wake for {agent} held: {} wakes in the last hour (cap {}); {} message(s) wait",
                            p.fired.len(), cfg.max_per_hour, p.mail.len()
                        );
                        p.deadline = Some(now + Duration::from_secs(60));
                        continue;
                    }
                    let mail = std::mem::take(&mut p.mail);
                    p.running = true;
                    p.fired.push(Instant::now());
                    live.wakes.fetch_add(1, Ordering::Relaxed);
                    spawn_wake(&agent, &cfg.cmds[&agent], mail, done_tx.clone());
                }
            }
        }
    }
}

fn spawn_wake(agent: &str, cmd: &str, mail: Vec<Arc<Event>>, done: mpsc::UnboundedSender<String>) {
    let ids: Vec<&str> = mail.iter().map(|m| m.id.as_str()).collect();
    let subjects: Vec<&str> = mail.iter().map(|m| m.subject.as_str()).collect();
    let first = mail.iter().map(|m| m.at).min().unwrap_or_else(Instant::now);
    let child = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .env("FH_AGENT", agent)
        .env("FH_COUNT", mail.len().to_string())
        .env("FH_IDS", ids.join(" "))
        .env("FH_SUBJECTS", subjects.join("\n"))
        .stdin(std::process::Stdio::null())
        .spawn();
    eprintln!(
        "flaghoist: wake {agent}: {} message(s), {:.1} ms after the first was stored",
        mail.len(),
        first.elapsed().as_secs_f64() * 1000.0
    );
    let agent = agent.to_string();
    tokio::spawn(async move {
        match child {
            Ok(mut c) => {
                if let Ok(st) = c.wait().await
                    && !st.success()
                {
                    eprintln!("flaghoist: wake {agent} exited {st}");
                }
            }
            Err(e) => eprintln!("flaghoist: wake {agent} failed to start: {e}"),
        }
        let _ = done.send(agent);
    });
}

/// Taps: `tap <kinds> <shell command>` in the config (kinds comma separated, or `*`). After a
/// matching message is stored and acknowledged, the command runs with FH_ID, FH_KIND and FH_FROM
/// set. Off the send path: the writer only broadcasts; this task queues (up to `tap_queue`,
/// default 1000) and runs one command at a time per tap. A full queue drops the newest and counts
/// it (taps_dropped); mail is never held for a tap.
pub struct Tap {
    pub kinds: Vec<String>,
    pub cmd: String,
}

pub fn taps_from_config(data: &std::path::Path) -> (Vec<Tap>, usize) {
    let get = |k: &str| crate::server::config_values(data, k);
    let taps = get("tap")
        .into_iter()
        .filter_map(|l| {
            let (k, c) = l.split_once(' ')?;
            Some(Tap { kinds: k.split(',').map(str::to_string).collect(), cmd: c.trim().to_string() })
        })
        .collect();
    let q = get("tap_queue").first().and_then(|v| v.parse().ok()).unwrap_or(1000);
    (taps, q)
}

pub async fn tapper(live: Arc<Live>, taps: Vec<Tap>, queue: usize) {
    for t in taps {
        eprintln!("flaghoist: tap {} -> {}", t.kinds.join(","), t.cmd);
        let (tx, mut rx) = mpsc::channel::<(String, String, String)>(queue.max(1));
        let mut events = live.events.subscribe();
        let l2 = live.clone();
        // Listener: never blocks; a full queue or a lagged receiver drops and counts.
        tokio::spawn(async move {
            loop {
                match events.recv().await {
                    Ok(ev) => {
                        if ev.kind.is_empty() || !(t.kinds.iter().any(|k| k == "*" || *k == ev.kind)) {
                            continue;
                        }
                        let from = ev.line.split(' ').nth(2).unwrap_or("").to_string();
                        if tx.try_send((ev.id.clone(), ev.kind.clone(), from)).is_err() {
                            l2.taps_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        l2.taps_dropped.fetch_add(n, Ordering::Relaxed);
                    }
                    Err(_) => return,
                }
            }
        });
        let l3 = live.clone();
        let cmd = t.cmd;
        // Runner: one command at a time for this tap.
        tokio::spawn(async move {
            while let Some((id, kind, from)) = rx.recv().await {
                let st = tokio::process::Command::new("sh")
                    .arg("-c")
                    .arg(&cmd)
                    .env("FH_ID", &id)
                    .env("FH_KIND", &kind)
                    .env("FH_FROM", &from)
                    .stdin(std::process::Stdio::null())
                    .status()
                    .await;
                l3.taps_run.fetch_add(1, Ordering::Relaxed);
                match st {
                    Ok(s) if !s.success() => eprintln!("flaghoist: tap for {id} exited {s}"),
                    Err(e) => eprintln!("flaghoist: tap for {id} failed to start: {e}"),
                    _ => {}
                }
            }
        });
    }
}
