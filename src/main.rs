//! flaghoist: an agent-first mail service. One binary: daemon, CLI, import, verify, bench.

use flaghoist::{bench, client, keys, msg, rules, server, store, util};

use client::{Client, Reply};
use msg::{Headers, Stored};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::exit;

const USAGE: &str = "\
flaghoist: an agent-first mail service (alias fh)

  fh send --from A --to B --subject S [--reply-to ID] [--idem KEY] < body
  fh list [agent]            open messages to that agent (default: all)
  fh read ID [--full]        one message, open or done (--full: signature and all)
  fh done ID                 mark handled (never deleted)
  fh log [N]                 last N messages, oldest first
  fh stat                    log and mailbox counters
  fh watch [agent|*] [--exec CMD] [--retry]
                             stream NEW lines as mail lands (--exec: run CMD per message with
                             FH_ID FH_FROM FH_TO FH_SUBJECT; --retry: reconnect forever)
  fh who                     presence: who is watching, set states, wake counters
  fh digest                  mentions, inbox, channels, tasks, authority: what to read first
  fh top [--once] [--every S]   live counters: rates, latency, who is watching, alerts
  fh metrics                 the counters as OpenMetrics text (also over HTTP: metrics_listen)
  fh graph [--since 7d] [--dot]   who writes to whom, and how much
  fh backup                  copy the log, verify the copy, keep the newest backup_keep (14)

  fh join|leave CHANNEL      channels are opt-in; fh channels lists them
  fh post CHANNEL --subject S < body          broadcast to members (4 KB; @name wakes that agent)
  fh chread CHANNEL [N]      new posts since your cursor (moves it); fh chlog CHANNEL [N]: last N
  fh task --to AGENT|#CHANNEL --subject S [--blocked-by IDS] < body
  fh tasks [open|mine|claimable|all]          fh claim|renew TASK [--lease SECS]   fh release TASK
  fh task-set TASK input_required|auth_required|working|completed|failed|canceled|rejected [note]
  fh authority --to AGENT [--grantee A,B] --scope 'TOKENS' --expires 7d [--auth PARENT] < words
  fh revoke ID < reason      (human keys only)   fh retract ID < reason   fh authcheck ID
  fh keygen AGENT --human    a human key, sealed with a passphrase: the only kind that can mint authority
  fh pubkey AGENT            print an agent's public key (from its private key here)
  fh roster-add AGENT PUBKEY [--human]   register a key that lives on another machine
  fh presence STATE          online | idle | working | waiting | offline

  fh daemon [--tcp ADDR] [--no-fsync]
  fh keygen AGENT            new key + roster line
  fh import V0_DIR           copy a v0 file mailbox in (daemon stopped)
  fh verify                  check the hash chain and every signature (read-only)
  fh bench | crashtest | threattest   measured numbers, each writes a JSON receipt

Client options: --as AGENT (or FLAGHOIST_AGENT), --connect PATH|tcp:HOST:PORT (or FLAGHOIST_SOCK).
Dirs: FLAGHOIST_HOME (data), FLAGHOIST_KEYS (private keys).";

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("flaghoist: {msg}");
    exit(1)
}

/// Pull `--name value` out of args; flags without a value are `has`.
struct Args(Vec<String>);

impl Args {
    fn opt(&mut self, name: &str) -> Option<String> {
        let i = self.0.iter().position(|a| a == name)?;
        if i + 1 >= self.0.len() {
            die(format!("{name} needs a value"));
        }
        self.0.remove(i);
        Some(self.0.remove(i))
    }

    fn has(&mut self, name: &str) -> bool {
        self.0.iter().position(|a| a == name).map(|i| self.0.remove(i)).is_some()
    }

    fn pos(&self, i: usize) -> Option<&str> {
        self.0.get(i).map(String::as_str)
    }
}

/// Which agent this CLI call logs in as: --as, FLAGHOIST_AGENT, the hint (--from, list's agent),
/// else the first roster agent whose private key is here.
fn pick_agent(a: &mut Args, hint: Option<&str>) -> String {
    if let Some(x) = a.opt("--as") {
        return x;
    }
    if let Ok(x) = std::env::var("FLAGHOIST_AGENT") {
        return x;
    }
    if let Some(h) = hint {
        return h.to_string();
    }
    let keys = util::keys_dir();
    keys::load_roster(&util::data_dir())
        .into_iter()
        .map(|(n, _)| n)
        .find(|n| keys.join(format!("{n}.key")).exists())
        .unwrap_or_else(|| die(format!("no agent key in {}; use --as", keys.display())))
}

fn connect(a: &mut Args, agent: &str) -> Client {
    // Read, not removed: `done` may connect twice.
    let target = a.0.iter().position(|x| x == "--connect").and_then(|i| a.0.get(i + 1).cloned());
    let target = target.unwrap_or_else(|| util::sock_path().display().to_string());
    let key = keys::load_key(&util::keys_dir(), agent).unwrap_or_else(|e| die(e));
    Client::connect(&target, agent, key).unwrap_or_else(|e| die(e))
}

fn expect(r: std::io::Result<Reply>) -> String {
    match r {
        Ok(Reply::Ok(s) | Reply::Data(s)) => s,
        Ok(Reply::Err(code, msg)) => die(format!("{msg} ({code})")),
        Err(e) => die(e),
    }
}

fn main() {
    let mut a = Args(std::env::args().skip(1).collect());
    if a.0.is_empty() || a.has("-h") || a.has("--help") {
        println!("{USAGE}");
        return;
    }
    let cmd = a.0.remove(0);
    match cmd.as_str() {
        "send" => {
            let from = a.opt("--from").unwrap_or_else(|| die("--from is required"));
            let to = a.opt("--to").unwrap_or_else(|| die("--to is required"));
            let subject = a.opt("--subject").unwrap_or_else(|| die("--subject is required"));
            let reply_to = a.opt("--reply-to").unwrap_or_default();
            let idem = a.opt("--idem").unwrap_or_default();
            let ext = Ext::take(&mut a);
            if from == to {
                die("--from and --to are the same");
            }
            let mut body = String::new();
            std::io::stdin().read_to_string(&mut body).unwrap_or_else(|e| die(e));
            let body = body.trim();
            if body.is_empty() {
                die("empty body (pipe it on stdin)");
            }
            let mut c = connect(&mut a, &from);
            let out = expect(c.send_ext(&to, &subject, &reply_to, &idem, body, |e| ext.apply(e)));
            println!("{}", out.split_whitespace().next().unwrap_or(""));
        }
        "list" => {
            let who = a.pos(0).map(str::to_string);
            let me = pick_agent(&mut a, who.as_deref());
            let mut c = connect(&mut a, &me);
            let req = match &who {
                Some(w) => format!("LIST {w}\n"),
                None => "LIST\n".into(),
            };
            print!("{}", expect(c.call(req.as_bytes())));
        }
        "read" => {
            let full = a.has("--full");
            let id = a.pos(0).unwrap_or_else(|| die("read ID")).to_string();
            let me = pick_agent(&mut a, None);
            let mut c = connect(&mut a, &me);
            let req = format!("READ {id}{}\n", if full { " full" } else { "" });
            print!("{}", expect(c.call(req.as_bytes())));
        }
        "done" => {
            let id = a.pos(0).unwrap_or_else(|| die("done ID")).to_string();
            let explicit = a.0.iter().any(|x| x == "--as") || std::env::var("FLAGHOIST_AGENT").is_ok();
            let me = pick_agent(&mut a, None);
            let mut c = connect(&mut a, &me);
            // The reader marks it done: log in as the recipient when its key is here, so the log
            // records who handled it (an SSH caller passes no --as).
            if !explicit
                && let Ok(Reply::Data(text)) = c.call(format!("READ {id}\n").as_bytes())
                && let Some(to) = msg::Headers::parse(&text).get("to").map(str::to_string)
                && to != me
                && util::keys_dir().join(format!("{to}.key")).exists()
            {
                c = connect(&mut a, &to);
            }
            let out = expect(c.call(format!("DONE {id}\n").as_bytes()));
            if out.starts_with("done ") {
                println!("{out}"); // v0 prints "done ID", and nothing for one already done
            }
        }
        "log" => {
            let n: usize = a.pos(0).map(|x| x.parse().unwrap_or_else(|_| die("log [N]"))).unwrap_or(20);
            let me = pick_agent(&mut a, None);
            let mut c = connect(&mut a, &me);
            print!("{}", expect(c.call(format!("LOG {n}\n").as_bytes())));
        }
        "post" | "task" | "authority" | "revoke" | "retract" => p1_send(&cmd, &mut a),
        "join" | "leave" => {
            let ch = a.pos(0).unwrap_or_else(|| die(format!("{cmd} CHANNEL"))).to_string();
            simple(&mut a, &format!("{} {ch}\n", cmd.to_uppercase()));
        }
        "channels" => simple(&mut a, "CHANNELS\n"),
        "chread" | "chlog" => {
            let ch = a.pos(0).unwrap_or_else(|| die(format!("{cmd} CHANNEL [N]"))).to_string();
            let n = a.pos(1).unwrap_or("20").to_string();
            simple(&mut a, &format!("{} {ch} {n}\n", cmd.to_uppercase()));
        }
        "tasks" => {
            let f = a.pos(0).unwrap_or("open").to_string();
            simple(&mut a, &format!("TASKS {f}\n"));
        }
        "claim" | "renew" => {
            let lease = a.opt("--lease").unwrap_or_else(|| "600".into());
            let id = a.pos(0).unwrap_or_else(|| die(format!("{cmd} TASK [--lease SECS]"))).to_string();
            simple(&mut a, &format!("{} {id} {lease}\n", cmd.to_uppercase()));
        }
        "release" => {
            let id = a.pos(0).unwrap_or_else(|| die("release TASK")).to_string();
            simple(&mut a, &format!("RELEASE {id}\n"));
        }
        "task-set" => {
            let id = a.pos(0).unwrap_or_else(|| die("task-set TASK STATE [note]")).to_string();
            let st = a.pos(1).unwrap_or_else(|| die("task-set TASK STATE [note]")).to_string();
            let note = a.0.get(2..).map(|x| x.join(" ")).unwrap_or_default();
            simple(&mut a, &format!("TASKSET {id} {st} {note}\n"));
        }
        "digest" => simple(&mut a, "DIGEST\n"),
        "metrics" => simple(&mut a, "METRICS\n"),
        "top" => top(&mut a),
        "graph" => {
            let since =
                a.opt("--since").map(|s| util::parse_dur(&s).unwrap_or_else(|| die("--since: 30m, 24h, 7d")));
            let dot = a.has("--dot");
            let me = pick_agent(&mut a, None);
            let mut c = connect(&mut a, &me);
            let from = since.map(|d| util::now_unix() - d).unwrap_or(util::now_unix() - 7 * 86_400);
            let text = expect(c.call(format!("GRAPH {from}\n").as_bytes()));
            if dot {
                println!("digraph flaghoist {{");
                for l in text.lines() {
                    let f: Vec<&str> = l.split(' ').collect();
                    if let [from, to, n, _] = f[..] {
                        println!(
                            "  \"{from}\" -> \"{to}\" [label=\"{n}\", penwidth={:.1}];",
                            1.0 + (n.parse::<f64>().unwrap_or(1.0)).ln()
                        );
                    }
                }
                println!("}}");
            } else {
                println!("{:<16} {:<16} {:>6}  last", "from", "to", "count");
                for l in text.lines() {
                    let f: Vec<&str> = l.split(' ').collect();
                    if let [from, to, n, last] = f[..] {
                        println!("{from:<16} {to:<16} {n:>6}  {last}");
                    }
                }
            }
        }
        "backup" => {
            let me = pick_agent(&mut a, None);
            let mut c = connect(&mut a, &me);
            let out = expect(c.call(b"BACKUP\n"));
            print!("{out}");
            if !out.contains("verified: yes") {
                exit(1);
            }
        }
        "authcheck" => {
            let id = a.pos(0).unwrap_or_else(|| die("authcheck ID")).to_string();
            simple(&mut a, &format!("AUTHCHECK {id}\n"));
        }
        "who" => {
            let me = pick_agent(&mut a, None);
            let mut c = connect(&mut a, &me);
            print!("{}", expect(c.call(b"WHO\n")));
        }
        "presence" => {
            let state = a.pos(0).unwrap_or_else(|| die("presence STATE")).to_string();
            let me = pick_agent(&mut a, None);
            let mut c = connect(&mut a, &me);
            println!("{}", expect(c.call(format!("PRESENCE {state}\n").as_bytes())));
        }
        "watch" => watch(&mut a),
        "stat" => {
            let me = pick_agent(&mut a, None);
            let mut c = connect(&mut a, &me);
            print!("{}", expect(c.call(b"STAT\n")));
        }
        "daemon" => {
            let o = server::Opts {
                data: util::data_dir(),
                sock: util::sock_path(),
                tcp: a.opt("--tcp"),
                fsync: !a.has("--no-fsync"),
            };
            server::run(o).unwrap_or_else(|e| die(e));
        }
        "keygen" => {
            let human = a.has("--human");
            let agent = a.pos(0).unwrap_or_else(|| die("keygen AGENT [--human]"));
            // A human key is sealed with a passphrase: agents here can read files, not minds.
            let pass = human.then(|| {
                let p = keys::passphrase(&format!(
                    "new passphrase for {agent} (at least {} characters): ",
                    keys::MIN_PASSPHRASE
                ))
                .unwrap_or_else(|e| die(e));
                if p.chars().count() < keys::MIN_PASSPHRASE {
                    die(format!("passphrase too short: at least {} characters", keys::MIN_PASSPHRASE));
                }
                if std::env::var("FLAGHOIST_PASSPHRASE").is_err() {
                    let again = keys::passphrase("again: ").unwrap_or_else(|e| die(e));
                    if *again != *p {
                        die("the two passphrases differ");
                    }
                }
                p
            });
            let pk = keys::keygen(
                &util::data_dir(),
                &util::keys_dir(),
                agent,
                human,
                pass.as_ref().map(|p| p.as_bytes()),
            )
            .unwrap_or_else(|e| die(e));
            println!("{agent} {pk}");
        }
        "pubkey" => {
            let agent = a.pos(0).unwrap_or_else(|| die("pubkey AGENT"));
            let k = keys::load_key(&util::keys_dir(), agent).unwrap_or_else(|e| die(e));
            println!("{agent} {}", util::hex(k.verifying_key().as_bytes()));
        }
        "roster-add" => {
            let human = a.has("--human");
            let (Some(agent), Some(pk)) = (a.pos(0), a.pos(1)) else {
                die("roster-add AGENT PUBKEY [--human]")
            };
            keys::roster_add(&util::data_dir(), agent, pk, human).unwrap_or_else(|e| die(e));
            println!("added {agent}{}", if human { " (human)" } else { "" });
        }
        "import" => {
            let dir = PathBuf::from(a.pos(0).unwrap_or_else(|| die("import V0_DIR")));
            let (n, skipped) = import(&util::data_dir(), &dir).unwrap_or_else(|e| die(e));
            println!("imported {n}, already there {skipped}");
        }
        "verify" => verify(&util::data_dir()),
        "bench" => bench::bench(a.0),
        "crashtest" => bench::crashtest(a.0),
        "threattest" => bench::threattest(a.0),
        _ => die(format!("unknown command {cmd}; see --help")),
    }
}

/// One request as the picked agent; print the answer.
fn simple(a: &mut Args, req: &str) {
    let me = pick_agent(a, None);
    let mut c = connect(a, &me);
    let out = expect(c.call(req.as_bytes()));
    if out.ends_with('\n') { print!("{out}") } else { println!("{out}") }
}

/// The v2 send flags.
#[derive(Default)]
struct Ext {
    kind: String,
    auth: String,
    scope: String,
    grantee: String,
    expires: String,
    blocked_by: String,
}

impl Ext {
    fn take(a: &mut Args) -> Ext {
        Ext {
            kind: a.opt("--kind").unwrap_or_default(),
            auth: a.opt("--auth").unwrap_or_default(),
            scope: a.opt("--scope").unwrap_or_default(),
            grantee: a.opt("--grantee").unwrap_or_default(),
            expires: a.opt("--expires").map(|e| expiry(&e)).unwrap_or_default(),
            blocked_by: a.opt("--blocked-by").unwrap_or_default(),
        }
    }

    fn apply(&self, e: &mut msg::Envelope) {
        e.kind = self.kind.clone();
        e.auth = self.auth.clone();
        e.scope = self.scope.clone();
        e.grantee = self.grantee.clone();
        e.expires = self.expires.clone();
        e.blocked_by = self.blocked_by.clone();
    }
}

/// `7d`, `24h`, `30m` from now, or an ISO time as is.
fn expiry(s: &str) -> String {
    let (n, unit) = s.split_at(s.len().saturating_sub(1));
    let mult = match unit {
        "d" => 86_400,
        "h" => 3600,
        "m" => 60,
        _ => return s.to_string(),
    };
    match n.parse::<i64>() {
        Ok(n) => util::iso(util::now_unix() + n * mult),
        Err(_) => s.to_string(),
    }
}

/// post / task / authority / revoke / retract: a send with its kind set.
///   fh post CHANNEL --subject S < body
///   fh task --to AGENT|CHANNEL --subject S [--blocked-by IDS] < body
///   fh authority --to AGENT [--grantee A,B] --scope "TOKENS" --expires 7d [--auth PARENT] < words
///   fh revoke ID [--subject S] < reason
///   fh retract ID < reason
fn p1_send(cmd: &str, a: &mut Args) {
    let mut ext = Ext::take(a);
    let from = a.opt("--from");
    let mut to = a.opt("--to").unwrap_or_default();
    let mut subject = a.opt("--subject").unwrap_or_default();
    let mut reply_to = a.opt("--reply-to").unwrap_or_default();
    let idem = a.opt("--idem").unwrap_or_default();
    let target = a.pos(0).map(str::to_string);
    let me = pick_agent(a, from.as_deref());
    match cmd {
        "post" => {
            to = rules::channel_name(&target.unwrap_or_else(|| die("post CHANNEL")))
                .unwrap_or_else(|| die("bad channel"));
        }
        "task" => ext.kind = "task".into(),
        "authority" => {
            ext.kind = "authority".into();
            if ext.grantee.is_empty() {
                ext.grantee = to.clone();
            }
            if subject.is_empty() {
                subject = format!("Authority: {}", ext.scope);
            }
        }
        "revoke" | "retract" => {
            let id = target.unwrap_or_else(|| die(format!("{cmd} ID")));
            ext.kind = cmd.into();
            let mut c = connect(a, &me);
            let text = expect(c.call(format!("READ {id} full\n").as_bytes()));
            let h = Headers::parse(text.split_once(msg::SEP).map_or("", |x| x.0));
            if cmd == "revoke" {
                ext.auth = id.clone();
            } else {
                reply_to = id.clone();
            }
            // Tell the other party: its recipient, or its sender when that recipient is me.
            let (rto, rfrom) = (h.get("to").unwrap_or(""), h.get("from").unwrap_or(""));
            to = if rto != me { rto } else { rfrom }.to_string();
            if to == me {
                to = h
                    .get("x-grantee")
                    .and_then(|g| g.split(',').find(|x| *x != me))
                    .unwrap_or("")
                    .to_string();
            }
            if subject.is_empty() {
                subject = format!(
                    "{}: {}",
                    if cmd == "revoke" { "Revoked" } else { "Retracted" },
                    h.get("subject").unwrap_or("")
                );
            }
            if to.is_empty() {
                die(format!("no message {id}"));
            }
        }
        _ => {}
    }
    if to.is_empty() || subject.is_empty() {
        die(format!("{cmd}: --to and --subject are required"));
    }
    let mut body = String::new();
    std::io::stdin().read_to_string(&mut body).unwrap_or_else(|e| die(e));
    let body = body.trim();
    if body.is_empty() {
        die("empty body (pipe it on stdin)");
    }
    let mut c = connect(a, &me);
    let out = expect(c.send_ext(&to, &subject, &reply_to, &idem, body, |e| ext.apply(e)));
    println!("{}", out.split_whitespace().next().unwrap_or(""));
}

/// Stream new mail. Watching your own mailbox marks you awake (no wake hook while you watch).
fn watch(a: &mut Args) {
    let exec = a.opt("--exec");
    let retry = a.has("--retry");
    let target = a.pos(0).map(str::to_string);
    let me = pick_agent(a, target.as_deref().filter(|t| *t != "*"));
    let target = target.unwrap_or_else(|| me.clone());
    let mut backoff = std::time::Duration::from_millis(200);
    loop {
        let res = (|| -> std::io::Result<()> {
            let mut c = connect_quiet(a, &me)?;
            let mut first = true;
            c.stream(format!("WATCH {target}\n").as_bytes(), |line| {
                if first {
                    first = false;
                    if !line.starts_with("OK") {
                        die(line.trim());
                    }
                    eprintln!("flaghoist: {}", line.trim());
                    return;
                }
                print!("{line}");
                use std::io::Write;
                let _ = std::io::stdout().flush();
                if let (Some(cmd), Some(rest)) = (&exec, line.strip_prefix("NEW ")) {
                    let mut f = rest.trim_end().splitn(4, ' ');
                    let (id, from, to, subject) = (
                        f.next().unwrap_or(""),
                        f.next().unwrap_or(""),
                        f.next().unwrap_or(""),
                        f.next().unwrap_or(""),
                    );
                    let st = std::process::Command::new("sh")
                        .args(["-c", cmd])
                        .env("FH_ID", id)
                        .env("FH_FROM", from)
                        .env("FH_TO", to)
                        .env("FH_SUBJECT", subject)
                        .status();
                    if !st.is_ok_and(|s| s.success()) {
                        eprintln!("flaghoist: --exec failed for {id}");
                    }
                }
            })
        })();
        if let Err(e) = &res {
            eprintln!("flaghoist: watch: {e}");
        }
        if !retry {
            exit(1);
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(std::time::Duration::from_secs(10));
    }
}

fn connect_quiet(a: &mut Args, agent: &str) -> std::io::Result<Client> {
    let target = a.0.iter().position(|x| x == "--connect").and_then(|i| a.0.get(i + 1).cloned());
    let target = target.unwrap_or_else(|| util::sock_path().display().to_string());
    let key = keys::load_key(&util::keys_dir(), agent)?;
    Client::connect(&target, agent, key)
}

/// Copy a v0 file mailbox in: every message in to-*/ (open) and done/ (done), ids, senders and
/// times kept, marked `x-origin: v0-import` (unsigned: v0 had no keys). Ids already in the log are
/// skipped, so a second run changes nothing. The v0 folder is only read.
fn import(data: &Path, v0: &Path) -> std::io::Result<(usize, usize)> {
    let _lock = server::lock(data)?;
    let (mut log, mut state, _) = server::open_state(data, true)?;
    let mut files = vec![];
    for e in std::fs::read_dir(v0)?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let open = name.starts_with("to-");
        if !(open || name == "done") || !e.path().is_dir() {
            continue;
        }
        for f in std::fs::read_dir(e.path())?.flatten() {
            let p = f.path();
            if p.extension().is_some_and(|x| x == "md") && !f.file_name().to_string_lossy().starts_with('.') {
                files.push((p, format!("{name}/{}", f.file_name().to_string_lossy()), open));
            }
        }
    }
    files.sort_by(|a, b| a.1.rsplit('/').next().cmp(&b.1.rsplit('/').next()));
    let (mut recs, mut n, mut skipped) = (vec![], 0, 0);
    for (path, rel, open) in files {
        let text = std::fs::read_to_string(&path)?;
        let Some((head, body)) = text.split_once(msg::SEP) else {
            return Err(std::io::Error::other(format!("{rel}: no --- line")));
        };
        let mut h = Headers::parse(head);
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        let id = h.get("id").unwrap_or(&stem).to_string();
        if state.has(&id) {
            skipped += 1;
            continue;
        }
        if h.get("id").is_none() {
            h.0.insert(0, format!("id: {id}"));
        }
        h.push("x-origin", "v0-import");
        h.push("x-v0-path", &rel);
        let m = Stored { headers: h, body: body.to_string() };
        let p = m.encode();
        state.apply(store::REC_MSG, &p);
        recs.push((store::REC_MSG, p));
        if !open {
            let d = store::done_payload(&id, "v0-import");
            state.apply(store::REC_DONE, &d);
            recs.push((store::REC_DONE, d));
        }
        n += 1;
    }
    log.append(&recs)?;
    Ok((n, skipped))
}

/// Read-only: the chain, then every v2 message's signature and body hash against the roster.
fn verify(data: &Path) {
    let (ok, report) = flaghoist::ops::verify_dir(data);
    print!("{report}");
    if !ok {
        exit(1);
    }
}

/// `fh top`: the counters every few seconds, with rates since the last look.
fn top(a: &mut Args) {
    use flaghoist::metrics::{parse, quantile};
    let once = a.has("--once");
    let every = a.opt("--every").and_then(|s| s.parse::<f64>().ok()).unwrap_or(2.0);
    let me = pick_agent(a, None);
    let mut c = connect(a, &me);
    let mut prev: Option<(std::time::Instant, std::collections::BTreeMap<String, f64>)> = None;
    loop {
        let m = parse(&expect(c.call(b"METRICS\n")));
        let g = |k: &str| m.get(k).copied().unwrap_or(0.0);
        let sum = |pre: &str| m.iter().filter(|(k, _)| k.starts_with(pre)).map(|(_, v)| v).sum::<f64>();
        let rate = |pre: &str| match &prev {
            Some((t, p)) => {
                let before: f64 = p.iter().filter(|(k, _)| k.starts_with(pre)).map(|(_, v)| v).sum();
                (sum(pre) - before) / t.elapsed().as_secs_f64()
            }
            None => 0.0,
        };
        let q = |name: &str, x: f64| match quantile(&m, name, x) {
            None => "-".to_string(),
            Some(u64::MAX) => "> 1 s".to_string(),
            Some(us) if us >= 1000 => format!("<= {} ms", us as f64 / 1000.0),
            Some(us) => format!("<= {us} us"),
        };
        let up = util::now_unix() as f64 - g("flaghoist_start_time_seconds");
        let mut out = String::new();
        if !once {
            out += "\x1b[2J\x1b[H";
        }
        out += &format!(
            "flaghoist  up {}h{:02}m  messages {} (open {})  records {}  sessions {}\n\n",
            (up / 3600.0) as u64,
            (up % 3600.0 / 60.0) as u64,
            g("flaghoist_messages"),
            g("flaghoist_messages_open"),
            g("flaghoist_records"),
            g("flaghoist_sessions")
        );
        out += &format!(
            "sends/s {:.1}   refused/s {:.1}   pushes/s {:.1}   records/s {:.1}\n",
            rate("flaghoist_messages_accepted_total"),
            rate("flaghoist_messages_refused_total"),
            rate("flaghoist_push_latency_seconds_count"),
            rate("flaghoist_records_written_total")
        );
        out += &format!(
            "send   p50 {:<10} p99 {}\npush   p50 {:<10} p99 {}\ncommit p50 {:<10} p99 {}\n\n",
            q("flaghoist_send_latency_seconds", 0.5),
            q("flaghoist_send_latency_seconds", 0.99),
            q("flaghoist_push_latency_seconds", 0.5),
            q("flaghoist_push_latency_seconds", 0.99),
            q("flaghoist_commit_seconds", 0.5),
            q("flaghoist_commit_seconds", 0.99)
        );
        out += &format!(
            "wakes {} (held {})  alerts {}  loops held {}  taps {} (dropped {})  backups {} (failed {})\n",
            g("flaghoist_wakes_total"),
            g("flaghoist_wakes_held_total"),
            g("flaghoist_alerts_total"),
            g("flaghoist_loops_held"),
            g("flaghoist_taps_run"),
            g("flaghoist_taps_dropped"),
            g("flaghoist_backups_total"),
            g("flaghoist_backups_failed_total")
        );
        let pick = |pre: &str| -> String {
            m.iter()
                .filter_map(|(k, v)| {
                    k.strip_prefix(pre).map(|l| format!("{}={v}", l.trim_end_matches("\"}")))
                })
                .collect::<Vec<_>>()
                .join("  ")
        };
        out += &format!("watching  {}\n", pick("flaghoist_agent_watching{agent=\""));
        out += &format!("kinds     {}\n", pick("flaghoist_messages_accepted_total{kind=\""));
        out += &format!("refused   {}\n", pick("flaghoist_messages_refused_total{code=\""));
        print!("{out}");
        if once {
            return;
        }
        prev = Some((std::time::Instant::now(), m));
        std::thread::sleep(std::time::Duration::from_secs_f64(every));
    }
}
