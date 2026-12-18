//! The daemon: listeners, one task per connection, one writer thread that owns the log.
//!
//! Wire protocol (text lines, a body is sent as a byte count and then the bytes, IMAP style, so a
//! session can be typed by hand in `nc -U`):
//!
//! ```text
//! S: FLAGHOIST 1 <challenge hex>
//! C: AUTH <agent> <ed25519 sig over "flaghoist-auth-v1\n" + challenge, hex>
//! S: OK <agent>
//! C: SEND <n>\n<n bytes: envelope lines, sig line, ---, body>   S: OK <id> | OK <id> dup
//! C: DONE <id>                                                  S: OK done <id> | OK already <id>
//! C: LIST [agent] | READ <id> [full] | LOG [n] | STAT           S: DATA <n>\n<n bytes>
//! C: METRICS | GRAPH [since unix] | BACKUP                       S: DATA <n>\n<n bytes>
//! C: PING                                                       S: PONG
//! C: QUIT
//! S: ERR <code> <reason>   (for any refusal)
//! ```
//!
//! Every SEND is checked here (sender is the logged-in agent, signature, body hash, size, secret
//! filter) and then by the writer (clock window, replayed nonce, idempotency key). The writer
//! drains whatever is queued, writes it as one batch, fsyncs once, then answers everyone in it.

use crate::filter::SecretFilter;
use crate::keys::load_roster;
use crate::live::{Event, Live, STATES, WakeCfg, waker};
use crate::msg::{Envelope, body_hash, parse_wire};
use crate::rules::Ctx;
use crate::store::{
    Log, MAX_BODY, REC_CHAN, REC_CURSOR, REC_DONE, REC_MSG, REC_TASK, Refusal, State, done_payload,
};
use crate::util::{compact, hex, now_unix, parse_dur, random, unhex};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

pub const AUTH_CONTEXT: &[u8] = b"flaghoist-auth-v1\n";
const MAX_LINE: usize = 1024;
const BATCH: usize = 4096;

pub struct Opts {
    pub data: PathBuf,
    pub sock: PathBuf,
    pub tcp: Option<String>,
    pub fsync: bool,
}

/// `<key> <value>` lines of `<data>/config`.
pub fn config_values(data: &Path, key: &str) -> Vec<String> {
    let text = std::fs::read_to_string(data.join("config")).unwrap_or_default();
    let prefix = format!("{key} ");
    text.lines()
        .filter_map(|l| l.trim().strip_prefix(prefix.as_str()))
        .map(|v| v.trim().to_string())
        .collect()
}

enum Op {
    Send {
        env: Box<Envelope>,
        sig: String,
        body: String,
        roster: Arc<Snap>,
    },
    Chan {
        agent: String,
        name: String,
        join: bool,
    },
    Channels,
    ChRead {
        agent: String,
        name: String,
        n: usize,
        advance: bool,
    },
    Tasks {
        agent: String,
        filter: String,
    },
    TaskChange {
        agent: String,
        id: String,
        op: String,
        arg: String,
        note: String,
    },
    Digest {
        agent: String,
    },
    AuthCheck {
        id: String,
    },
    Metrics,
    Graph {
        since: i64,
    },
    /// Check deadlines (`sla` lines) and alert on what is overdue.
    Tick {
        roster: Arc<Snap>,
    },
    /// A system alert from the daemon (an agent offline, a backup that failed).
    Alert {
        roster: Arc<Snap>,
        tag: String,
        subject: String,
        body: String,
    },
    Backup {
        dest: PathBuf,
    },
    Done {
        id: String,
        by: String,
    },
    List {
        agents: Vec<String>,
    },
    Read {
        id: String,
        full: bool,
    },
    Log {
        n: usize,
    },
    Stat,
}

struct Job {
    op: Op,
    reply: oneshot::Sender<Vec<u8>>,
}

fn data(text: &str) -> Vec<u8> {
    let mut v = format!("DATA {}\n", text.len()).into_bytes();
    v.extend_from_slice(text.as_bytes());
    v
}

fn err(code: &str, msg: &str) -> Vec<u8> {
    format!("ERR {code} {msg}\n").into_bytes()
}

fn refusal(r: Refusal) -> Vec<u8> {
    err(r.0, &r.1)
}

/// A message as a v0 file, for the mirror: where it goes and what it says.
pub struct MirrorFile {
    to: String,
    id: String,
    text: String,
    open: bool,
}

fn mirror_file(m: &crate::msg::Stored, open: bool) -> MirrorFile {
    MirrorFile { to: m.get("to").into(), id: m.id().into(), text: m.render(), open }
}

/// The v0 mirror: every message as a v0 file (to-<agent>/ while open, done/ after), written after
/// the log has it. For people and v0 readers (a dashboard, say); never read back by the daemon.
fn mirror(dir: PathBuf, rx: std::sync::mpsc::Receiver<MirrorFile>) {
    let safe = |s: &str| !s.is_empty() && !s.contains('/') && !s.starts_with('.');
    for f in rx {
        if !safe(&f.id) || !safe(&f.to) {
            continue;
        }
        let name = format!("{}.md", f.id);
        let open_dir = dir.join(format!("to-{}", f.to));
        let target = if f.open { open_dir.clone() } else { dir.join("done") };
        let res = (|| -> std::io::Result<()> {
            std::fs::create_dir_all(&target)?;
            let tmp = target.join(format!(".{name}.tmp"));
            std::fs::write(&tmp, &f.text)?;
            std::fs::rename(&tmp, target.join(&name))?; // a reader never sees half a file
            if !f.open {
                let _ = std::fs::remove_file(open_dir.join(&name));
            }
            Ok(())
        })();
        if let Err(e) = res {
            eprintln!("flaghoist: mirror {name}: {e}");
        }
    }
}

/// The writer's settings from the config.
pub struct WCfg {
    pub data: PathBuf,
    pub loop_max: usize,
    /// `sla <kind> <duration>`: open messages of that kind unanswered past it get an alert.
    pub slas: Vec<(String, i64)>,
    /// `alert_to <agent>`: who gets alerts besides the humans on the roster.
    pub alert_to: Vec<String>,
}

impl WCfg {
    pub fn from_config(data: &Path) -> WCfg {
        let slas = config_values(data, "sla")
            .iter()
            .filter_map(|l| {
                let (k, d) = l.split_once(' ')?;
                Some((k.to_string(), parse_dur(d)?))
            })
            .collect();
        WCfg {
            data: data.to_path_buf(),
            loop_max: config_values(data, "loop_max_hops").first().and_then(|v| v.parse().ok()).unwrap_or(12),
            slas,
            alert_to: config_values(data, "alert_to")
                .iter()
                .flat_map(|l| l.split_whitespace())
                .map(String::from)
                .collect(),
        }
    }
}

/// Humans on the roster, then the `alert_to` agents on it, each once.
fn alert_recipients(roster: &Snap, alert_to: &[String]) -> Vec<String> {
    let mut v: Vec<String> = roster.names.iter().filter(|n| roster.humans.contains(*n)).cloned().collect();
    for a in alert_to {
        if roster.names.contains(a) && !v.contains(a) {
            v.push(a.clone());
        }
    }
    v
}

/// Everything the writer does with a system message: state, log batch, mirror, push.
struct Out<'a> {
    recs: &'a mut Vec<(u8, Vec<u8>)>,
    mirrored: &'a mut Vec<MirrorFile>,
    fresh: &'a mut Vec<Event>,
    mirror: bool,
}

impl Out<'_> {
    fn system(&mut self, state: &mut State, m: crate::msg::Stored) {
        let payload = m.encode();
        state.apply(REC_MSG, &payload);
        self.recs.push((REC_MSG, payload));
        if self.mirror {
            self.mirrored.push(mirror_file(&m, true));
        }
        self.fresh.push(Event::mail(&m, vec![m.get("to").to_string()], vec![], true));
    }
}

/// A fresh system message id: `<time>-flaghoist-<tag>-<n>`, unused in the log.
fn system_id(state: &State, now: i64, tag: &str) -> String {
    (1..).map(|n| format!("{}-flaghoist-{tag}-{n}", compact(now))).find(|id| !state.has(id)).unwrap()
}

fn age(secs: i64) -> String {
    match secs {
        s if s >= 86_400 => format!("{}d {}h", s / 86_400, s % 86_400 / 3600),
        s if s >= 3600 => format!("{}h {}m", s / 3600, s % 3600 / 60),
        s => format!("{}m", s / 60),
    }
}

/// The writer: the only code that touches the log and the state.
fn writer(
    mut log: Log,
    mut state: State,
    mut rx: mpsc::Receiver<Job>,
    mirror: Option<std::sync::mpsc::Sender<MirrorFile>>,
    live: Arc<Live>,
    cfg: WCfg,
) {
    let loop_max = cfg.loop_max;
    let mut fresh: Vec<Event> = vec![];
    if let Some(tx) = &mirror {
        for (m, &open) in state.msgs.iter().zip(&state.open) {
            let _ = tx.send(mirror_file(m, open));
        }
    }
    let mut mirrored: Vec<MirrorFile> = vec![];
    let mut recs: Vec<(u8, Vec<u8>)> = Vec::with_capacity(BATCH);
    let mut out: Vec<(oneshot::Sender<Vec<u8>>, Vec<u8>)> = Vec::with_capacity(BATCH);
    while let Some(first) = rx.blocking_recv() {
        let mut jobs = vec![first];
        while jobs.len() < BATCH {
            match rx.try_recv() {
                Ok(j) => jobs.push(j),
                Err(_) => break,
            }
        }
        let now = now_unix();
        for Job { op, reply } in jobs {
            let mut o =
                Out { recs: &mut recs, mirrored: &mut mirrored, fresh: &mut fresh, mirror: mirror.is_some() };
            let answer = match op {
                Op::Metrics => {
                    let open = state.open.iter().filter(|&&x| x).count() as u64;
                    let gauges = [
                        ("flaghoist_messages", "messages in the log", state.msgs.len() as u64),
                        ("flaghoist_messages_open", "messages not done", open),
                        ("flaghoist_records", "log records", log.records),
                        ("flaghoist_channels", "channels", state.x.channels.len() as u64),
                        ("flaghoist_tasks", "tasks", state.x.tasks.len() as u64),
                        ("flaghoist_loops_held", "threads held by the loop guard", state.x.loops_held),
                        (
                            "flaghoist_taps_run",
                            "tap commands run",
                            live.taps_run.load(std::sync::atomic::Ordering::Relaxed),
                        ),
                        (
                            "flaghoist_taps_dropped",
                            "tap jobs dropped (queue full)",
                            live.taps_dropped.load(std::sync::atomic::Ordering::Relaxed),
                        ),
                    ];
                    let wakes = (
                        live.wakes.load(std::sync::atomic::Ordering::Relaxed),
                        live.wakes_held.load(std::sync::atomic::Ordering::Relaxed),
                    );
                    data(&live.m.render(&gauges, &live.watching(), wakes))
                }
                Op::Graph { since } => data(&state.graph(since)),
                Op::Tick { roster } => {
                    let to = alert_recipients(&roster, &cfg.alert_to);
                    let late = state.overdue(&cfg.slas, now);
                    for [id, from, rcpt, kind, subject, secs] in &late {
                        let secs: i64 = secs.parse().unwrap_or(0);
                        let limit = cfg.slas.iter().find(|(k, _)| k == kind).map(|x| x.1).unwrap_or(0);
                        for a in &to {
                            let body = format!(
                                "{from}'s {kind} to {rcpt}, \"{subject}\" ({id}), has had no reply from {rcpt} \
                                 and is not done after {}. The deadline for a {kind} is {} (sla in the \
                                 Flaghoist config). Answer it in its thread or mark it done.\n",
                                age(secs),
                                age(limit)
                            );
                            let sid = system_id(&state, now, "late");
                            let m = crate::rules::system_msg(
                                &sid,
                                a,
                                &format!("Overdue {kind}: {subject}"),
                                id,
                                now,
                                &[("x-kind", "escalate"), ("x-alert-for", id)],
                                body,
                            );
                            o.system(&mut state, m);
                            live.m.alerts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        if to.is_empty() {
                            // Nobody to tell: remember it anyway, so it is not checked forever.
                            state.x.alerted.insert(id.clone());
                        }
                    }
                    format!("OK {} overdue\n", late.len()).into_bytes()
                }
                Op::Alert { roster, tag, subject, body } => {
                    let to = alert_recipients(&roster, &cfg.alert_to);
                    for a in &to {
                        let sid = system_id(&state, now, &tag);
                        let m = crate::rules::system_msg(
                            &sid,
                            a,
                            &subject,
                            "",
                            now,
                            &[("x-kind", "escalate")],
                            body.clone(),
                        );
                        o.system(&mut state, m);
                        live.m.alerts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    format!("OK alerted {}\n", to.len()).into_bytes()
                }
                Op::Backup { dest } => {
                    match crate::ops::backup_copy(&cfg.data, &dest, log.records, &log.head) {
                        Ok(t) => data(&t),
                        Err(e) => err("io", &format!("backup to {}: {e}", dest.display())),
                    }
                }
                Op::Send { env, sig, body, roster } => {
                    if let Some(id) = state.idem_hit(&env.from, &env.idem) {
                        format!("OK {id} dup\n").into_bytes()
                    } else {
                        let ctx = Ctx { agents: &roster.names, humans: &roster.humans, now, loop_max };
                        let outcome = state
                            .admit(&env, &sig, &body, now)
                            .map_err(|r| (r, vec![]))
                            .and_then(|m| state.admit_ext(&env, m, &ctx));
                        match outcome {
                            Ok(a) => {
                                let payload = a.stored.encode();
                                state.apply(REC_MSG, &payload);
                                o.recs.push((REC_MSG, payload));
                                if o.mirror {
                                    o.mirrored.push(mirror_file(&a.stored, true));
                                }
                                o.fresh.extend(a.events);
                                format!("OK {}\n", a.stored.id()).into_bytes()
                            }
                            Err((r, sys)) => {
                                for m in sys {
                                    let thread = m.get("x-thread").to_string();
                                    o.system(&mut state, m);
                                    state.mark_held(&thread);
                                }
                                refusal(r)
                            }
                        }
                    }
                }
                Op::Chan { agent, name, join } => match state.chan_op(&agent, &name, join) {
                    Ok((rec, reply)) => {
                        if !rec.is_empty() {
                            state.apply(REC_CHAN, &rec);
                            o.recs.push((REC_CHAN, rec));
                        }
                        reply.into_bytes()
                    }
                    Err(r) => refusal(r),
                },
                Op::Channels => data(&state.channels()),
                Op::ChRead { agent, name, n, advance } => match state.chan_read(&agent, &name, n, advance) {
                    Ok((rec, text)) => {
                        if !rec.is_empty() {
                            state.apply(REC_CURSOR, &rec);
                            o.recs.push((REC_CURSOR, rec));
                        }
                        data(&text)
                    }
                    Err(r) => refusal(r),
                },
                Op::Tasks { agent, filter } => data(&state.tasks(&agent, &filter, now)),
                Op::TaskChange { agent, id, op, arg, note } => {
                    match state.task_op(&agent, &id, &op, &arg, &note, now) {
                        Ok((rec, reply, evs)) => {
                            state.apply(REC_TASK, &rec);
                            o.recs.push((REC_TASK, rec));
                            o.fresh.extend(evs);
                            reply.into_bytes()
                        }
                        Err(r) => refusal(r),
                    }
                }
                Op::Digest { agent } => data(&state.digest(&agent, now)),
                Op::AuthCheck { id } => data(&state.auth_check(&id, now)),
                Op::Done { id, by } => match state.get(&id) {
                    None => err("no_message", &format!("no message {id}")),
                    Some((_, false)) => format!("OK already {id}\n").into_bytes(),
                    Some((_, true)) => {
                        let p = done_payload(&id, &by);
                        state.apply(REC_DONE, &p);
                        o.recs.push((REC_DONE, p));
                        if mirror.is_some()
                            && let Some((m, _)) = state.get(&id)
                        {
                            o.mirrored.push(mirror_file(m, false));
                        }
                        format!("OK done {id}\n").into_bytes()
                    }
                },
                Op::List { agents } => data(&state.list(&agents)),
                Op::Read { id, full } => match state.get(&id) {
                    Some((m, _)) => data(&if full { m.render_full() } else { m.render() }),
                    None => err("no_message", &format!("no message {id}")),
                },
                Op::Log { n } => data(&state.log(n)),
                Op::Stat => {
                    let open = state.open.iter().filter(|&&o| o).count();
                    data(&format!(
                        "records {}\nmessages {}\nopen {open}\nchannels {}\ntasks {}\nloops_held {}\nchain_head {}\nfsync {}\n",
                        log.records,
                        state.msgs.len(),
                        state.x.channels.len(),
                        state.x.tasks.len(),
                        state.x.loops_held,
                        hex(&log.head),
                        log.fsync
                    ))
                }
            };
            out.push((reply, answer));
        }
        let t0 = std::time::Instant::now();
        let n_recs = recs.len() as u64;
        if let Err(e) = log.append(&recs) {
            // Crash-only: nothing in this batch was acknowledged; restart recovers the log.
            eprintln!("flaghoist: log write failed, stopping: {e}");
            for (tx, _) in out.drain(..) {
                let _ = tx.send(err("io", "log write failed"));
            }
            std::process::exit(1);
        }
        if n_recs > 0 {
            live.m.commit.observe(t0.elapsed());
            live.m.records_written.fetch_add(n_recs, std::sync::atomic::Ordering::Relaxed);
        }
        recs.clear();
        for (tx, b) in out.drain(..) {
            let _ = tx.send(b);
        }
        let stored = std::time::Instant::now();
        for mut ev in fresh.drain(..) {
            ev.at = stored;
            let _ = live.events.send(Arc::new(ev)); // no watcher and no waker: nobody to tell
        }
        if let Some(tx) = &mirror {
            for f in mirrored.drain(..) {
                let _ = tx.send(f);
            }
        }
    }
}

/// The roster as the daemon uses it: keys, names in order, and which agents are human.
pub struct Snap {
    pub keys: Vec<(String, VerifyingKey)>,
    pub names: Vec<String>,
    pub humans: HashSet<String>,
}

type Roster = Arc<Snap>;

struct Shared {
    data: PathBuf,
    filter: SecretFilter,
    tx: mpsc::Sender<Job>,
    /// The parsed roster and the file's (mtime, size) it came from: reparsed only when it changes.
    roster: Mutex<(Option<(std::time::SystemTime, u64)>, Roster)>,
    live: Arc<Live>,
}

impl Shared {
    async fn ask(&self, op: Op) -> Vec<u8> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Job { op, reply }).await.is_err() {
            return err("io", "writer stopped");
        }
        rx.await.unwrap_or_else(|_| err("io", "writer stopped"))
    }

    /// One stat per call; the file is parsed again only after it changed (a new agent).
    fn roster(&self) -> Roster {
        let stamp = std::fs::metadata(self.data.join("roster"))
            .ok()
            .and_then(|m| Some((m.modified().ok()?, m.len())));
        let mut r = self.roster.lock().unwrap();
        if r.0.is_none() || r.0 != stamp {
            let keys = load_roster(&self.data);
            let names = keys.iter().map(|(n, _)| n.clone()).collect();
            let humans = crate::keys::load_humans(&self.data);
            *r = (stamp, Arc::new(Snap { keys, names, humans }));
        }
        r.1.clone()
    }

    /// Everything about a SEND that needs no state.
    fn check_send(&self, agent: &str, key: &VerifyingKey, raw: &[u8]) -> Result<Op, Refusal> {
        let roster = self.roster();
        let r = |c: &'static str, m: &str| Err(Refusal(c, m.to_string()));
        let Ok(text) = std::str::from_utf8(raw) else { return r("bad_message", "not UTF-8") };
        let Some((env, sig, body)) = parse_wire(text) else {
            return r("bad_message", "missing envelope fields or the --- line");
        };
        if !env.well_formed() {
            return r("bad_message", "a header field holds a newline");
        }
        if env.from != agent {
            return r("impersonation", "from is not the agent logged in on this connection");
        }
        if !env.verify(key, &sig) {
            return r("bad_signature", "the signature does not match the envelope and the key");
        }
        if body_hash(&body) != env.body_hash {
            return r("bad_body_hash", "the body does not match the signed hash");
        }
        if env.from == env.to {
            return r("bad_message", "from and to are the same");
        }
        if !env.to.starts_with('#') && !roster.names.contains(&env.to) {
            return r("no_agent", "to is not on the roster");
        }
        if env.subject.trim().is_empty() || body.trim().is_empty() {
            return r("bad_message", "empty subject or body");
        }
        if body.len() > crate::rules::body_cap(&env.to) {
            return r("too_big", "body over 256 KB: send a path instead");
        }
        if self.filter.looks_secret(&body) || self.filter.looks_secret(&env.subject) {
            return r("secret", "looks like a secret; send a file path instead");
        }
        Ok(Op::Send { env: Box::new(env), sig, body, roster })
    }
}

fn check_auth(roster: &[(String, VerifyingKey)], agent: &str, sig: &str, ch: &[u8]) -> Option<VerifyingKey> {
    let key = roster.iter().find(|(n, _)| n == agent)?.1;
    let raw: [u8; 64] = unhex(sig)?.try_into().ok()?;
    let mut msg = AUTH_CONTEXT.to_vec();
    msg.extend_from_slice(ch);
    key.verify(&msg, &Signature::from_bytes(&raw)).ok()?;
    Some(key)
}

/// Stream new mail for `target` (an agent, or `*`) until the client goes away or sends QUIT.
/// PING still answers PONG, so a client can check the stream is alive.
async fn watch<R, W>(
    r: BufReader<R>,
    mut w: W,
    sh: &Arc<Shared>,
    agent: &str,
    target: &str,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut rx = sh.live.events.subscribe();
    // Watching your own mailbox means you are awake: wake hooks leave you alone.
    let _awake = (target == agent).then(|| sh.live.watch(agent));
    w.write_all(format!("OK watching {target}\n").as_bytes()).await?;
    let mut lines = r.lines(); // next_line is cancel-safe: no half line lost inside select!
    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Ok(ev) if ev.for_agent(target) => {
                    w.write_all(ev.line.as_bytes()).await?;
                    sh.live.m.push.observe(ev.at.elapsed());
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    w.write_all(format!("LAGGED {n}\n").as_bytes()).await?
                }
                Err(_) => return Ok(()),
            },
            l = lines.next_line() => match l?.as_deref().map(str::trim) {
                None | Some("QUIT") => return Ok(()),
                Some("PING") => w.write_all(b"PONG\n").await?,
                Some(_) => w.write_all(&err("bad_command", "only PING and QUIT while watching")).await?,
            },
        }
    }
}

/// Counts an open connection for as long as it lives.
struct SessionGuard(Arc<Live>);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.m.sessions.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

fn undata(v: &[u8]) -> String {
    let s = String::from_utf8_lossy(v);
    match s.strip_prefix("DATA ") {
        Some(rest) => rest.split_once('\n').map(|x| x.1.to_string()).unwrap_or_default(),
        None => s.to_string(),
    }
}

/// Copy the log (in the writer, between batches), verify the copy off the writer, prune old
/// copies. A copy that fails to verify is kept, counted and alerted on.
async fn backup(sh: &Arc<Shared>) -> Vec<u8> {
    use std::sync::atomic::Ordering::Relaxed;
    let root = crate::ops::backup_root(&sh.data);
    let mut dest = root.join(compact(now_unix()));
    if dest.exists() {
        dest = root.join(format!("{}-{}", compact(now_unix()), hex(&random::<3>())));
    }
    let copied = sh.ask(Op::Backup { dest: dest.clone() }).await;
    let (ok, report) = if copied.starts_with(b"DATA") {
        let d = dest.clone();
        tokio::task::spawn_blocking(move || crate::ops::verify_dir(&d))
            .await
            .unwrap_or((false, "verify crashed\n".into()))
    } else {
        (false, String::from_utf8_lossy(&copied).to_string())
    };
    let keep = config_values(&sh.data, "backup_keep").first().and_then(|v| v.parse().ok()).unwrap_or(14);
    let pruned = if ok { crate::ops::prune(&root, keep) } else { vec![] };
    if ok {
        sh.live.m.backups_ok.fetch_add(1, Relaxed);
        sh.live.m.last_backup.store(now_unix() as u64, Relaxed);
    } else {
        sh.live.m.backups_failed.fetch_add(1, Relaxed);
        let body =
            format!("The backup to {} did not verify. Nothing was pruned.\n\n{report}", dest.display());
        let op = Op::Alert {
            roster: sh.roster(),
            tag: "backup".into(),
            subject: "Flaghoist backup FAILED".into(),
            body,
        };
        sh.ask(op).await;
    }
    data(&format!(
        "{}{report}pruned {}\nverified: {}\n",
        if copied.starts_with(b"DATA") { undata(&copied) } else { String::new() },
        pruned.len(),
        if ok { "yes" } else { "NO" }
    ))
}

/// Deadlines and presence, every `alert_tick_ms` (30 s): `sla` lines are checked in the writer;
/// `alert_offline <agent> <dur>`: an agent that was watching and stopped for longer than `dur`
/// gets one alert, and one more when it is back.
async fn alerter(sh: Arc<Shared>, tick: std::time::Duration, offline: Vec<(String, i64)>, sla: bool) {
    // per agent: (seen watching, offline since, alert sent)
    let mut st: std::collections::HashMap<String, (bool, Option<i64>, bool)> = Default::default();
    loop {
        tokio::time::sleep(tick).await;
        if sla {
            sh.ask(Op::Tick { roster: sh.roster() }).await;
        }
        let now = now_unix();
        for (agent, dur) in &offline {
            let e = st.entry(agent.clone()).or_insert((false, None, false));
            let (subject, body) = if sh.live.is_watched(agent) {
                let back = e.2.then(|| {
                    (format!("{agent} is back online"), format!("{agent} is watching its mailbox again.\n"))
                });
                *e = (true, None, false);
                match back {
                    Some(x) => x,
                    None => continue,
                }
            } else if e.0 {
                let since = *e.1.get_or_insert(now);
                if e.2 || now - since < *dur {
                    continue;
                }
                e.2 = true;
                (
                    format!("{agent} is offline"),
                    format!(
                        "{agent} stopped watching its mailbox at {} and has not come back (alert after {}s). \
                         Mail to it is stored and waits; it is not lost.\n",
                        crate::util::iso(since),
                        dur
                    ),
                )
            } else {
                continue; // never seen online since the daemon started: no alarm
            };
            sh.ask(Op::Alert { roster: sh.roster(), tag: "presence".into(), subject, body }).await;
        }
    }
}

/// `metrics_listen <addr>`: GET /metrics as OpenMetrics text over plain HTTP. No login: bind it
/// to localhost or a private address.
async fn serve_metrics(sh: Arc<Shared>, addr: String) {
    let l = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => return eprintln!("flaghoist: metrics on {addr}: {e}"),
    };
    eprintln!("flaghoist: metrics on http://{addr}/metrics");
    loop {
        let Ok((mut s, _)) = l.accept().await else { continue };
        let sh = sh.clone();
        tokio::spawn(async move {
            // Read the request head (to the blank line): closing with unread bytes resets.
            let mut buf = Vec::with_capacity(512);
            let read_head = async {
                let mut chunk = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 8192 {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
            };
            if tokio::time::timeout(std::time::Duration::from_secs(5), read_head).await.is_err() {
                return;
            }
            let req = String::from_utf8_lossy(&buf);
            let (status, body) = if req.starts_with("GET /metrics ") || req.starts_with("GET /metrics?") {
                ("200 OK", undata(&sh.ask(Op::Metrics).await))
            } else {
                ("404 Not Found", "GET /metrics\n".to_string())
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/openmetrics-text; version=1.0.0; charset=utf-8\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(body.as_bytes()).await;
            let _ = s.shutdown().await;
        });
    }
}

async fn session<S: AsyncRead + AsyncWrite + Unpin>(stream: S, sh: Arc<Shared>) -> std::io::Result<()> {
    sh.live.m.sessions.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let _guard = SessionGuard(sh.live.clone());
    let (r, mut w) = tokio::io::split(stream);
    let mut r = BufReader::new(r);
    let challenge: [u8; 32] = random();
    w.write_all(format!("FLAGHOIST 1 {}\n", hex(&challenge)).as_bytes()).await?;
    let mut who: Option<(String, VerifyingKey)> = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = (&mut r).take(MAX_LINE as u64).read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        if !line.ends_with('\n') {
            w.write_all(&err("bad_command", "line too long")).await?;
            return Ok(());
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let (verb, args) = parts.split_first().map(|(v, a)| (*v, a)).unwrap_or(("", &[]));
        let reply = match (verb, &who) {
            ("PING", _) => b"PONG\n".to_vec(),
            ("QUIT", _) => return Ok(()),
            ("AUTH", None) if args.len() == 2 => {
                match check_auth(&sh.roster().keys, args[0], args[1], &challenge) {
                    Some(k) => {
                        sh.live.m.logins.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        who = Some((args[0].to_string(), k));
                        format!("OK {}\n", args[0]).into_bytes()
                    }
                    None => {
                        sh.live.m.logins_failed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        w.write_all(&err("auth", "unknown agent or bad signature")).await?;
                        return Ok(());
                    }
                }
            }
            (_, None) => err("auth", "AUTH first"),
            ("SEND", Some((agent, key))) => {
                let Some(len) = args.first().and_then(|a| a.parse::<usize>().ok()) else {
                    w.write_all(&err("bad_command", "SEND <bytes>")).await?;
                    return Ok(());
                };
                if len > MAX_BODY + 4096 {
                    w.write_all(&err("too_big", "message over the size limit")).await?;
                    return Ok(());
                }
                let mut buf = vec![0u8; len];
                r.read_exact(&mut buf).await?;
                let t0 = std::time::Instant::now();
                let (kind, answer) = match sh.check_send(agent, key, &buf) {
                    Ok(op) => {
                        let kind = match &op {
                            Op::Send { env, .. } => env.kind().to_string(),
                            _ => String::new(),
                        };
                        (kind, sh.ask(op).await)
                    }
                    Err(x) => (String::new(), refusal(x)),
                };
                sh.live.m.send.observe(t0.elapsed());
                sh.live.m.count_send(&kind, &answer);
                answer
            }
            ("DONE", Some((agent, _))) if args.len() == 1 => {
                sh.ask(Op::Done { id: args[0].into(), by: agent.clone() }).await
            }
            ("LIST", Some(_)) => {
                let agents = match args.first() {
                    Some(a) => vec![a.to_string()],
                    None => sh.roster().names.clone(),
                };
                sh.ask(Op::List { agents }).await
            }
            ("READ", Some(_)) if !args.is_empty() => {
                sh.ask(Op::Read { id: args[0].into(), full: args.get(1) == Some(&"full") }).await
            }
            ("LOG", Some(_)) => {
                let n = args.first().and_then(|a| a.parse().ok()).unwrap_or(20);
                sh.ask(Op::Log { n }).await
            }
            ("STAT", Some(_)) => sh.ask(Op::Stat).await,
            ("METRICS", Some(_)) => sh.ask(Op::Metrics).await,
            ("GRAPH", Some(_)) => {
                let since = args.first().and_then(|a| a.parse().ok()).unwrap_or(0);
                sh.ask(Op::Graph { since }).await
            }
            ("BACKUP", Some(_)) => backup(&sh).await,
            ("JOIN" | "LEAVE", Some((agent, _))) if args.len() == 1 => {
                sh.ask(Op::Chan { agent: agent.clone(), name: args[0].into(), join: verb == "JOIN" }).await
            }
            ("CHANNELS", Some(_)) => sh.ask(Op::Channels).await,
            ("CHREAD" | "CHLOG", Some((agent, _))) if !args.is_empty() => {
                let n = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(20);
                let op =
                    Op::ChRead { agent: agent.clone(), name: args[0].into(), n, advance: verb == "CHREAD" };
                sh.ask(op).await
            }
            ("TASKS", Some((agent, _))) => {
                let filter = args.first().unwrap_or(&"open").to_string();
                sh.ask(Op::Tasks { agent: agent.clone(), filter }).await
            }
            ("CLAIM" | "RENEW" | "RELEASE" | "TASKSET", Some((agent, _))) if !args.is_empty() => {
                let op = if verb == "TASKSET" { "set".to_string() } else { verb.to_lowercase() };
                let arg = args.get(1).unwrap_or(&"").to_string();
                let note = args.get(2..).map(|a| a.join(" ")).unwrap_or_default();
                sh.ask(Op::TaskChange { agent: agent.clone(), id: args[0].into(), op, arg, note }).await
            }
            ("DIGEST", Some((agent, _))) => {
                let who = args.first().map(|a| a.to_string()).unwrap_or_else(|| agent.clone());
                sh.ask(Op::Digest { agent: who }).await
            }
            ("AUTHCHECK", Some(_)) if args.len() == 1 => sh.ask(Op::AuthCheck { id: args[0].into() }).await,
            ("WHO", Some(_)) => data(&sh.live.who(&sh.roster().names)),
            ("PRESENCE", Some((agent, _))) if args.len() == 1 && STATES.contains(&args[0]) => {
                sh.live.set_state(agent, args[0]);
                format!("OK {agent} {}\n", args[0]).into_bytes()
            }
            ("WATCH", Some((agent, _))) => {
                let target = args.first().map(|a| a.to_string()).unwrap_or_else(|| agent.clone());
                return watch(r, w, &sh, agent, &target).await;
            }
            _ => err("bad_command", "unknown command or wrong arguments"),
        };
        w.write_all(&reply).await?;
    }
}

/// Hold the data dir's lock for the life of the process: one daemon (or one import) at a time.
pub fn lock(data: &Path) -> std::io::Result<std::fs::File> {
    std::fs::create_dir_all(data)?;
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(data.join("lock"))?;
    f.try_lock().map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::WouldBlock, format!("{} is in use", data.display()))
    })?;
    Ok(f)
}

pub fn open_state(data: &Path, fsync: bool) -> std::io::Result<(Log, State, crate::store::Recovery)> {
    let mut state = State::default();
    let (mut log, rec) = Log::open(&data.join("log"), |k, p| state.apply(k, p))?;
    log.fsync = fsync;
    Ok((log, state, rec))
}

pub fn run(o: Opts) -> std::io::Result<()> {
    let _lock = lock(&o.data)?;
    let (log, state, rec) = open_state(&o.data, o.fsync)?;
    eprintln!(
        "flaghoist: {} records in {} segment(s), {} messages, torn tail cut: {} bytes, fsync {}",
        rec.records,
        rec.segments,
        state.msgs.len(),
        rec.torn_bytes,
        o.fsync
    );
    let (tx, rx) = mpsc::channel(BATCH * 4);
    let mirror_tx = config_values(&o.data, "mirror_v0").into_iter().next().map(|dir| {
        eprintln!("flaghoist: v0 mirror in {dir}");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || mirror(PathBuf::from(dir), rx));
        tx
    });
    let live = Live::new();
    let wcfg = WCfg::from_config(&o.data);
    let has_sla = !wcfg.slas.is_empty();
    for (k, d) in &wcfg.slas {
        eprintln!("flaghoist: sla {k} {d}s, alerts to humans + {:?}", wcfg.alert_to);
    }
    let w_live = live.clone();
    std::thread::spawn(move || writer(log, state, rx, mirror_tx, w_live, wcfg));
    let offline: Vec<(String, i64)> = config_values(&o.data, "alert_offline")
        .iter()
        .filter_map(|l| {
            let (a, d) = l.split_once(' ')?;
            Some((a.to_string(), parse_dur(d)?))
        })
        .collect();
    let tick = config_values(&o.data, "alert_tick_ms").first().and_then(|v| v.parse().ok()).unwrap_or(30_000);
    let metrics_at = config_values(&o.data, "metrics_listen").into_iter().next();
    let (taps, tap_queue) = crate::live::taps_from_config(&o.data);
    let wake_cfg = WakeCfg::from_config(&o.data);
    let sh = Arc::new(Shared {
        live: live.clone(),
        filter: SecretFilter::from_config(&o.data.join("config")),
        data: o.data,
        tx,
        roster: Mutex::new((None, Arc::new(Snap { keys: vec![], names: vec![], humans: HashSet::new() }))),
    });
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        tokio::spawn(crate::live::tapper(live.clone(), taps, tap_queue));
        tokio::spawn(waker(live, wake_cfg));
        if has_sla || !offline.is_empty() {
            tokio::spawn(alerter(sh.clone(), std::time::Duration::from_millis(tick), offline, has_sla));
        }
        if let Some(addr) = metrics_at {
            tokio::spawn(serve_metrics(sh.clone(), addr));
        }
        let _ = std::fs::remove_file(&o.sock); // we hold the lock, so a socket file left is stale
        let unix = tokio::net::UnixListener::bind(&o.sock)?;
        std::fs::set_permissions(&o.sock, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        eprintln!("flaghoist: listening on {}", o.sock.display());
        if let Some(addr) = o.tcp {
            let tcp = tokio::net::TcpListener::bind(&addr).await?;
            eprintln!("flaghoist: listening on tcp {addr}");
            let sh = sh.clone();
            tokio::spawn(async move {
                while let Ok((s, _)) = tcp.accept().await {
                    let _ = s.set_nodelay(true);
                    tokio::spawn(session(s, sh.clone()));
                }
            });
        }
        loop {
            let (s, _) = unix.accept().await?;
            tokio::spawn(session(s, sh.clone()));
        }
    })
}
