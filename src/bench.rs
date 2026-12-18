//! Numbers we can prove. Each command starts its own daemon(s) in a fresh directory, measures, and
//! writes a JSON receipt: the exact command, git commit, CPU, kernel, filesystem, Rust version and
//! the raw results, so anyone can rerun it and compare.
//!
//! - `bench`: send latency and throughput, N agents on their own connections, fsync on and off;
//!   plus per-message CLI calls, and the v0 script on the same box if `--v0 PATH` is given.
//! - `crashtest`: kill -9 the daemon while agents write; count acknowledged messages that are
//!   gone after restart (must be 0) and the time to recover.
//! - `threattest`: forged, replayed, impersonated, tampered and stale messages; count rejected.

use crate::client::{Client, Reply};
use crate::keys::{keygen, load_key};
use crate::msg::body_hash;
use crate::util::{compact, hex, iso, now_unix, random};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("flaghoist: {msg}");
    std::process::exit(1)
}

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn num(args: &[String], name: &str, default: usize) -> usize {
    opt(args, name).map(|v| v.parse().unwrap_or_else(|_| die(format!("{name} N")))).unwrap_or(default)
}

// ---- receipts -------------------------------------------------------------------------------

fn js(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn first_line(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").to_string())
        .unwrap_or_default()
}

fn mount_of(dir: &Path) -> (String, String, String) {
    let dir = std::fs::canonicalize(dir).unwrap_or(dir.to_path_buf());
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mut best = (0, String::new(), String::new(), String::new());
    for l in mounts.lines() {
        let f: Vec<&str> = l.split(' ').collect();
        if f.len() > 2 && dir.starts_with(f[1]) && f[1].len() >= best.0 {
            best = (f[1].len(), f[1].into(), f[2].into(), f[0].into());
        }
    }
    (best.1, best.2, best.3)
}

/// The machine and build a number was measured on.
fn environment(dir: &Path) -> String {
    let cpu = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let model = cpu
        .lines()
        .find_map(|l| l.strip_prefix("model name"))
        .map(|s| s.trim_start_matches([' ', '\t', ':']));
    let cores = cpu.lines().filter(|l| l.starts_with("processor")).count();
    let mem = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem_kb = mem.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("0").to_string();
    let (mnt, fstype, dev) = mount_of(dir);
    let dirty = !first_line("git", &["status", "--porcelain", "--untracked-files=no", "--", "."]).is_empty();
    let exe = std::env::current_exe().ok();
    let size = exe.as_ref().and_then(|e| std::fs::metadata(e).ok()).map(|m| m.len()).unwrap_or(0);
    format!(
        "{{\"utc\": {}, \"command\": {}, \"git_commit\": {}, \"git_dirty\": {dirty}, \
         \"flaghoist_version\": {}, \"rustc\": {}, \"profile\": {}, \"binary_bytes\": {size}, \
         \"cpu\": {}, \"cpu_threads\": {cores}, \"mem_total_kb\": {mem_kb}, \"kernel\": {}, \
         \"data_dir\": {}, \"mount\": {}, \"fstype\": {}, \"device\": {}}}",
        js(&iso(now_unix())),
        js(&std::env::args().collect::<Vec<_>>().join(" ")),
        js(&first_line("git", &["rev-parse", "HEAD"])),
        js(env!("CARGO_PKG_VERSION")),
        js(env!("FH_RUSTC")),
        js(if cfg!(debug_assertions) { "debug" } else { "release" }),
        js(model.unwrap_or("?")),
        js(std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim()),
        js(&dir.display().to_string()),
        js(&mnt),
        js(&fstype),
        js(&dev),
    )
}

fn write_receipt(args: &[String], kind: &str, base: &Path, results: &str) {
    let out = opt(args, "--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{kind}-{}.json", compact(now_unix()))));
    let body = format!(
        "{{\n\"kind\": {},\n\"environment\": {},\n\"results\": {}\n}}\n",
        js(kind),
        environment(base),
        results
    );
    std::fs::write(&out, body).unwrap_or_else(|e| die(e));
    eprintln!("receipt: {}", out.display());
}

// ---- a daemon of our own --------------------------------------------------------------------

struct Daemon {
    child: Child,
    sock: PathBuf,
    keys: PathBuf,
}

impl Daemon {
    fn start(home: &Path, fsync: bool) -> (Daemon, Duration) {
        let sock = home.join("fh.sock");
        let keys = home.join("keys");
        let err =
            std::fs::OpenOptions::new().create(true).append(true).open(home.join("daemon.err")).unwrap();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.arg("daemon")
            .env("FLAGHOIST_HOME", home)
            .env("FLAGHOIST_KEYS", &keys)
            .env("FLAGHOIST_SOCK", &sock)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(err);
        if !fsync {
            cmd.arg("--no-fsync");
        }
        let t = Instant::now();
        let child = cmd.spawn().unwrap_or_else(|e| die(e));
        let mut d = Daemon { child, sock, keys };
        loop {
            if let Ok(s) = UnixStream::connect(&d.sock) {
                let mut l = String::new();
                if BufReader::new(s).read_line(&mut l).is_ok() && l.starts_with("FLAGHOIST") {
                    break;
                }
            }
            if let Ok(Some(st)) = d.child.try_wait() {
                die(format!("daemon exited at start ({st}); see {}/daemon.err", home.display()));
            }
            if t.elapsed() > Duration::from_secs(30) {
                d.kill();
                die("daemon did not come up in 30 s");
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        (d, t.elapsed())
    }

    fn client(&self, agent: &str) -> std::io::Result<Client> {
        let key = load_key(&self.keys, agent)?;
        Client::connect(&self.sock.display().to_string(), agent, key)
    }

    /// (VmRSS, VmHWM) in kB.
    fn rss(&self) -> (u64, u64) {
        let s = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).unwrap_or_default();
        let get = |k: &str| {
            s.lines()
                .find_map(|l| l.strip_prefix(k))
                .and_then(|v| v.split_whitespace().next()?.parse().ok())
                .unwrap_or(0)
        };
        (get("VmRSS:"), get("VmHWM:"))
    }

    fn kill(&mut self) {
        let _ = self.child.kill(); // SIGKILL
        let _ = self.child.wait();
    }
}

fn fresh(base: &Path, name: &str) -> PathBuf {
    let d = base.join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap_or_else(|e| die(e));
    d
}

fn agents(home: &Path, names: &[String]) {
    for n in names {
        keygen(home, &home.join("keys"), n, n == "erin", None).unwrap_or_else(|e| die(e));
    }
}

fn base_dir(args: &[String]) -> PathBuf {
    opt(args, "--dir").map(PathBuf::from).unwrap_or_else(|| {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| ".".into());
        home.join(".cache/flaghoist-bench")
    })
}

// ---- stats ----------------------------------------------------------------------------------

fn pct(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let i = ((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len()) - 1;
    sorted[i]
}

fn lat_json(mut ns: Vec<u64>) -> String {
    ns.sort_unstable();
    let us = |v: u64| v as f64 / 1000.0;
    let mean = if ns.is_empty() { 0.0 } else { ns.iter().sum::<u64>() as f64 / ns.len() as f64 / 1000.0 };
    format!(
        "{{\"n\": {}, \"mean_us\": {mean:.1}, \"p50_us\": {:.1}, \"p90_us\": {:.1}, \"p99_us\": {:.1}, \
         \"p999_us\": {:.1}, \"max_us\": {:.1}}}",
        ns.len(),
        us(pct(&ns, 0.5)),
        us(pct(&ns, 0.9)),
        us(pct(&ns, 0.99)),
        us(pct(&ns, 0.999)),
        us(*ns.last().unwrap_or(&0)),
    )
}

// ---- bench ----------------------------------------------------------------------------------

const BODY: &str = "Status: P0 build green. Receipt rcpt_0123456789abcdef. Next: P1 wake hooks. \
Evidence: services/flaghoist/BENCH.md, log head 9f86d081884c7d65. Blocked: nothing.";

/// N agents, each on its own connection, all sending to one inbox at once.
fn run_load(base: &Path, n: usize, per: usize, fsync: bool) -> String {
    run_load_cfg(base, n, per, fsync, "")
}

/// A load run with extra config lines (e.g. a tap on every message).
fn run_load_cfg(base: &Path, n: usize, per: usize, fsync: bool, config: &str) -> String {
    let tag = if config.is_empty() { "" } else { "-cfg" };
    let home = fresh(base, &format!("load-{n}-{}{tag}", if fsync { "fsync" } else { "nofsync" }));
    let mut names: Vec<String> = (0..n).map(|i| format!("a{i}")).collect();
    names.push("inbox".into());
    agents(&home, &names);
    if !config.is_empty() {
        std::fs::write(home.join("config"), config).unwrap();
    }
    let (d, startup) = Daemon::start(&home, fsync);
    let idle = d.rss();
    let d = Arc::new(Mutex::new(d));
    let barrier = Arc::new(Barrier::new(n + 1));
    let mut hs = vec![];
    for name in &names[..n] {
        let name = name.clone();
        let (d, b) = (d.clone(), barrier.clone());
        hs.push(std::thread::spawn(move || {
            let mut c = d.lock().unwrap().client(&name).unwrap_or_else(|e| die(e));
            let mut lat = Vec::with_capacity(per);
            b.wait();
            for i in 0..per {
                let t = Instant::now();
                match c.send("inbox", &format!("status {i}"), "", "", BODY) {
                    Ok(Reply::Ok(_)) => lat.push(t.elapsed().as_nanos() as u64),
                    other => die(format!("send failed: {other:?}")),
                }
            }
            lat
        }));
    }
    barrier.wait();
    let t = Instant::now();
    let mut all = vec![];
    for h in hs {
        all.extend(h.join().unwrap());
    }
    let wall = t.elapsed();
    let mut d = Arc::try_unwrap(d).ok().unwrap().into_inner().unwrap();
    let peak = d.rss();
    let mut c = d.client("inbox").unwrap();
    let stat = match c.call(b"STAT\n") {
        Ok(Reply::Data(s)) => s,
        other => die(format!("stat: {other:?}")),
    };
    let msgs: usize = stat.lines().find_map(|l| l.strip_prefix("messages ")?.parse().ok()).unwrap_or(0);
    drop(c);
    d.kill();
    let log_bytes: u64 =
        std::fs::read_dir(home.join("log")).unwrap().flatten().map(|e| e.metadata().unwrap().len()).sum();
    let total = n * per;
    let _ = std::fs::remove_dir_all(&home);
    eprintln!(
        "  {n:>5} agents, fsync {fsync:<5}: {:>9.0} msg/s, p50 {:.0} us, p99 {:.0} us, stored {msgs}/{total}",
        total as f64 / wall.as_secs_f64(),
        {
            let mut v = all.clone();
            v.sort_unstable();
            pct(&v, 0.5) as f64 / 1000.0
        },
        {
            let mut v = all.clone();
            v.sort_unstable();
            pct(&v, 0.99) as f64 / 1000.0
        }
    );
    format!(
        "{{\"agents\": {n}, \"fsync\": {fsync}, \"messages\": {total}, \"stored\": {msgs}, \
         \"body_bytes\": {}, \"wall_s\": {:.3}, \"msgs_per_s\": {:.0}, \"send_latency\": {}, \
         \"daemon_startup_ms\": {:.1}, \"daemon_rss_idle_kb\": {}, \"daemon_rss_peak_kb\": {}, \
         \"log_bytes\": {log_bytes}}}",
        BODY.len(),
        wall.as_secs_f64(),
        total as f64 / wall.as_secs_f64(),
        lat_json(all),
        startup.as_secs_f64() * 1000.0,
        idle.0,
        peak.1,
    )
}

/// One OS process per message, as an agent calling the CLI does (what v0 always does).
fn run_cli(base: &Path, calls: usize, v0: Option<&str>) -> String {
    let home = fresh(base, "cli");
    agents(&home, &["a".into(), "b".into()]);
    let (mut d, _) = Daemon::start(&home, true);
    let exe = std::env::current_exe().unwrap();
    let time_calls = |mk: &dyn Fn() -> Command| {
        let mut lat = vec![];
        for _ in 0..calls {
            let t = Instant::now();
            let mut c = mk().stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap_or_else(|e| die(e));
            {
                use std::io::Write;
                c.stdin.take().unwrap().write_all(BODY.as_bytes()).unwrap();
            }
            let st = c.wait().unwrap();
            if !st.success() {
                die("a CLI send failed");
            }
            lat.push(t.elapsed().as_nanos() as u64);
        }
        lat
    };
    let fh = time_calls(&|| {
        let mut c = Command::new(&exe);
        c.args(["send", "--from", "a", "--to", "b", "--subject", "status"])
            .env("FLAGHOIST_HOME", &home)
            .env("FLAGHOIST_KEYS", home.join("keys"))
            .env("FLAGHOIST_SOCK", home.join("fh.sock"));
        c
    });
    d.kill();
    let mut out = format!("{{\"calls\": {calls}, \"flaghoist_cli\": {}", lat_json(fh));
    if let Some(v0) = v0 {
        let v0dir = fresh(base, "v0");
        let lat = time_calls(&|| {
            let mut c = Command::new("python3");
            c.args([v0, "send", "--from", "alpha", "--to", "beta", "--subject", "status"])
                .env("AGENT_MAIL_DIR", &v0dir);
            c
        });
        let _ = write!(out, ", \"v0_cli\": {}, \"v0_script\": {}", lat_json(lat), js(v0));
        let _ = std::fs::remove_dir_all(&v0dir);
    }
    let _ = std::fs::remove_dir_all(&home);
    out.push('}');
    out
}

/// How fast a watching agent hears about mail: one sender, one watcher (WATCH stream), messages
/// one at a time. "push" = send start to the NEW line arriving; "after_ok" = OK to NEW line.
fn run_push(base: &Path, n: usize, fsync: bool) -> String {
    let home = fresh(base, &format!("push-{}", if fsync { "fsync" } else { "nofsync" }));
    agents(&home, &["s".into(), "r".into()]);
    let (mut d, _) = Daemon::start(&home, fsync);
    let mut watcher = d.client("r").unwrap_or_else(|e| die(e));
    let (tx, rx) = std::sync::mpsc::channel::<(String, Instant)>();
    std::thread::spawn(move || {
        let _ = watcher.stream(b"WATCH r\n", |l| {
            if let Some(rest) = l.strip_prefix("NEW ") {
                let id = rest.split(' ').next().unwrap_or("").to_string();
                let _ = tx.send((id, Instant::now()));
            }
        });
    });
    std::thread::sleep(Duration::from_millis(100)); // the watch is registered
    let mut c = d.client("s").unwrap_or_else(|e| die(e));
    let (mut push, mut after_ok) = (Vec::with_capacity(n), Vec::with_capacity(n));
    for i in 0..n {
        let t0 = Instant::now();
        let id = match c.send("r", &format!("ping {i}"), "", "", BODY) {
            Ok(Reply::Ok(id)) => id,
            other => die(format!("send failed: {other:?}")),
        };
        let ok = Instant::now();
        let (got, at) = rx.recv_timeout(Duration::from_secs(5)).unwrap_or_else(|_| die("no NEW line in 5 s"));
        if got != id {
            die(format!("NEW for {got}, expected {id}"));
        }
        push.push(at.duration_since(t0).as_nanos() as u64);
        after_ok.push(at.saturating_duration_since(ok).as_nanos() as u64);
    }
    d.kill();
    let _ = std::fs::remove_dir_all(&home);
    let mut sorted = push.clone();
    sorted.sort_unstable();
    eprintln!(
        "  push, fsync {fsync:<5}: send to NEW line p50 {:.0} us, p99 {:.0} us",
        pct(&sorted, 0.5) as f64 / 1000.0,
        pct(&sorted, 0.99) as f64 / 1000.0
    );
    format!(
        "{{\"fsync\": {fsync}, \"messages\": {n}, \"send_to_push\": {}, \"ok_to_push\": {}}}",
        lat_json(push),
        lat_json(after_ok)
    )
}

/// Mail to wake: a wake hook that appends a line; time from send start to the line in the
/// file. A DM waits out the debounce (set to 0 here); a mention cuts through it.
fn run_wake(base: &Path, n: usize) -> String {
    let home = fresh(base, "wake");
    agents(&home, &["s".into(), "r".into()]);
    let out = home.join("woke.txt");
    std::fs::write(
        home.join("config"),
        format!(
            "wake r echo \"$FH_IDS\" >> {}\nwake_debounce_ms 0\nwake_max_per_hour 100000\n",
            out.display()
        ),
    )
    .unwrap();
    let (mut d, _) = Daemon::start(&home, true);
    let mut c = d.client("s").unwrap_or_else(|e| die(e));
    let mut lat = Vec::with_capacity(n);
    for i in 0..n {
        let t0 = Instant::now();
        let id = match c.send("r", &format!("wake {i}"), "", "", "@r wake up") {
            Ok(Reply::Ok(id)) => id,
            other => die(format!("send failed: {other:?}")),
        };
        loop {
            let text = std::fs::read_to_string(&out).unwrap_or_default();
            if text.lines().any(|l| l.split(' ').any(|x| x == id)) {
                break;
            }
            if t0.elapsed() > Duration::from_secs(10) {
                die("no wake in 10 s");
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        lat.push(t0.elapsed().as_nanos() as u64);
    }
    d.kill();
    let _ = std::fs::remove_dir_all(&home);
    let mut v = lat.clone();
    v.sort_unstable();
    eprintln!(
        "  wake (mention, fsync on): send to hook running p50 {:.2} ms, p99 {:.2} ms",
        pct(&v, 0.5) as f64 / 1e6,
        pct(&v, 0.99) as f64 / 1e6
    );
    format!("{{\"messages\": {n}, \"fsync\": true, \"send_to_wake\": {}}}", lat_json(lat))
}

pub fn bench(args: Vec<String>) {
    let base = base_dir(&args);
    std::fs::create_dir_all(&base).unwrap_or_else(|e| die(e));
    let list = opt(&args, "--agents").unwrap_or_else(|| "1,10,100,1000".into());
    let total = num(&args, "--messages", 20_000);
    let calls = num(&args, "--cli-calls", 200);
    let v0 = opt(&args, "--v0");
    let mut runs = vec![];
    eprintln!("flaghoist bench in {}", base.display());
    for fsync in [true, false] {
        for n in list.split(',').map(|x| x.trim().parse::<usize>().unwrap_or_else(|_| die("--agents 1,10"))) {
            let per = (total / n).max(20);
            runs.push(run_load(&base, n, per, fsync));
        }
    }
    let pushes = [run_push(&base, 2000, true), run_push(&base, 2000, false)];
    let wake = run_wake(&base, 200);
    // A tap on every message that takes 300 ms (a slow policy-check stand-in) against no tap: the
    // same load, 100 agents, fsync on. The tap queue fills and drops; sends must not slow.
    eprintln!("  tap off vs a 300 ms tap on every message (100 agents, fsync on):");
    let tap = [
        run_load_cfg(&base, 100, (total / 100).max(20), true, ""),
        run_load_cfg(&base, 100, (total / 100).max(20), true, "tap * sleep 0.3\n"),
    ];
    eprintln!("  CLI calls ({calls} each)...");
    let cli = run_cli(&base, calls, v0.as_deref());
    let results = format!(
        "{{\"load\": [\n  {}\n], \"push\": [\n  {}\n], \"wake\": {wake}, \"tap_off_vs_on\": [\n  {}\n], \"cli\": {cli}}}",
        runs.join(",\n  "),
        pushes.join(",\n  "),
        tap.join(",\n  ")
    );
    write_receipt(&args, "bench", &base, &results);
}

// ---- crashtest ------------------------------------------------------------------------------

pub fn crashtest(args: Vec<String>) {
    let base = base_dir(&args);
    let runs = num(&args, "--runs", 100);
    let writers = num(&args, "--writers", 4);
    let home = fresh(&base, "crash");
    let mut names: Vec<String> = (0..writers).map(|i| format!("w{i}")).collect();
    names.push("inbox".into());
    agents(&home, &names);
    let (mut acked_total, mut lost_total, mut recover_ms, mut torn_runs) = (0usize, 0usize, vec![], 0usize);
    let mut lost_ids: Vec<String> = vec![];
    eprintln!("flaghoist crashtest: {runs} runs, {writers} writers, kill -9 at a random moment");
    for run in 0..runs {
        let (d, _) = Daemon::start(&home, true);
        let d = Arc::new(Mutex::new(d));
        let acked = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut hs = vec![];
        for name in &names[..writers] {
            let name = name.clone();
            let (d, acked) = (d.clone(), acked.clone());
            hs.push(std::thread::spawn(move || {
                let Ok(mut c) = d.lock().unwrap().client(&name) else { return };
                for i in 0.. {
                    match c.send("inbox", &format!("crash {run} {i}"), "", "", BODY) {
                        Ok(Reply::Ok(id)) => acked.lock().unwrap().push(id),
                        _ => return, // the daemon died under us
                    }
                }
            }));
        }
        let wait = 5 + u64::from(u16::from_le_bytes(random::<2>())) % 200;
        std::thread::sleep(Duration::from_millis(wait));
        d.lock().unwrap().kill();
        for h in hs {
            let _ = h.join();
        }
        let acked = std::mem::take(&mut *acked.lock().unwrap());
        // Restart: recovery runs before the socket opens, so startup time is recovery time.
        let (mut d2, took) = Daemon::start(&home, true);
        recover_ms.push(took.as_nanos() as u64);
        let mut c = d2.client("inbox").unwrap_or_else(|e| die(e));
        let have: std::collections::HashSet<String> = match c.call(b"LOG 100000000\n") {
            Ok(Reply::Data(s)) => {
                s.lines().filter_map(|l| l.split_whitespace().next().map(String::from)).collect()
            }
            other => die(format!("log: {other:?}")),
        };
        let lost: Vec<String> = acked.iter().filter(|id| !have.contains(*id)).cloned().collect();
        acked_total += acked.len();
        lost_total += lost.len();
        lost_ids.extend(lost);
        drop(c);
        d2.kill();
        if (run + 1) % 10 == 0 || run + 1 == runs {
            eprintln!("  run {}: acked so far {acked_total}, lost {lost_total}", run + 1);
        }
    }
    let err = std::fs::read_to_string(home.join("daemon.err")).unwrap_or_default();
    for l in err.lines() {
        if let Some(n) =
            l.split("torn tail cut: ").nth(1).and_then(|s| s.split_whitespace().next()?.parse::<u64>().ok())
            && n > 0
        {
            torn_runs += 1;
        }
    }
    let verify = Command::new(std::env::current_exe().unwrap())
        .arg("verify")
        .env("FLAGHOIST_HOME", &home)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let results = format!(
        "{{\"runs\": {runs}, \"writers\": {writers}, \"acked\": {acked_total}, \"lost_acked\": {lost_total}, \
         \"lost_ids\": [{}], \"torn_tails_cut\": {torn_runs}, \"recovery\": {}, \"verify_after\": {}, \
         \"note\": {}}}",
        lost_ids.iter().map(|s| js(s)).collect::<Vec<_>>().join(", "),
        lat_json(recover_ms),
        js(&verify),
        js("kill -9 tests a process crash: the page cache survives. Power loss is covered by fsync \
            before ack but is not exercised here."),
    );
    eprintln!("lost acked messages: {lost_total} of {acked_total}");
    write_receipt(&args, "crashtest", &base, &results);
    let _ = std::fs::remove_dir_all(&home);
    if lost_total > 0 {
        std::process::exit(1);
    }
}

// ---- threattest -----------------------------------------------------------------------------

pub fn threattest(args: Vec<String>) {
    let base = base_dir(&args);
    let reps = num(&args, "--reps", 100);
    let home = fresh(&base, "threat");
    agents(&home, &["alice".into(), "bob".into(), "mallory".into(), "erin".into()]);
    std::fs::create_dir_all(home.join("secrets")).unwrap();
    std::fs::write(home.join("secrets/api_key"), "not-a-real-key-but-a-known-value-42\n").unwrap();
    std::fs::write(home.join("config"), format!("secret_dir {}\n", home.join("secrets").display())).unwrap();
    let (mut d, _) = Daemon::start(&home, true);
    let alice_key = load_key(&d.keys, "alice").unwrap();
    let mallory_key = load_key(&d.keys, "mallory").unwrap();
    let mut alice = d.client("alice").unwrap();
    let mut mallory = d.client("mallory").unwrap();
    let bob = d.client("bob").unwrap();
    let code = |r: std::io::Result<Reply>| match r {
        Ok(Reply::Err(c, _)) => c,
        Ok(Reply::Ok(_)) => "ACCEPTED".into(),
        Ok(Reply::Data(_)) => "data".into(),
        Err(e) => format!("conn:{:?}", e.kind()),
    };
    // (case, expected refusal, observed codes)
    let mut cases: Vec<(&str, &str, Vec<String>)> = vec![];
    let mut run = |name: &'static str, want: &'static str, f: &mut dyn FnMut() -> String| {
        let got: Vec<String> = (0..reps).map(|_| f()).collect();
        cases.push((name, want, got));
    };
    run("valid message (control, must be accepted)", "ACCEPTED", &mut || {
        code(alice.send("bob", "hello", "", "", "a normal message"))
    });
    run("forged signature (random bytes)", "bad_signature", &mut || {
        let e = alice.envelope("bob", "pay", "", "", "send money");
        code(alice.send_env(&e, &hex(&random::<64>()), "send money"))
    });
    run("impersonation: mallory sends as alice, signed with mallory's key", "impersonation", &mut || {
        let mut e = mallory.envelope("bob", "from alice", "", "", "trust me");
        e.from = "alice".into();
        let sig = e.sign(&mallory_key);
        code(mallory.send_env(&e, &sig, "trust me"))
    });
    run("impersonation: mallory relays a real message signed by alice", "impersonation", &mut || {
        let e = alice.envelope("bob", "real", "", "", "real words");
        let sig = e.sign(&alice_key);
        code(mallory.send_env(&e, &sig, "real words"))
    });
    run("login as alice with mallory's key", "conn:PermissionDenied", &mut || {
        let key = mallory_key.clone();
        match Client::connect(&d.sock.display().to_string(), "alice", key) {
            Ok(_) => "ACCEPTED".into(),
            Err(e) => format!("conn:{:?}", e.kind()),
        }
    });
    run("login as an agent not on the roster", "conn:PermissionDenied", &mut || match Client::connect(
        &d.sock.display().to_string(),
        "eve",
        mallory_key.clone(),
    ) {
        Ok(_) => "ACCEPTED".into(),
        Err(e) => format!("conn:{:?}", e.kind()),
    });
    run("replay: alice's accepted message sent again", "replay", &mut || {
        let e = alice.envelope("bob", "once", "", "", "do it once");
        let sig = alice.sign(&e);
        let first = code(alice.send_env(&e, &sig, "do it once"));
        if first != "ACCEPTED" {
            return format!("setup:{first}");
        }
        code(alice.send_env(&e, &sig, "do it once"))
    });
    run("tampered body, signature kept", "bad_body_hash", &mut || {
        let e = alice.envelope("bob", "amount", "", "", "pay 10");
        let sig = alice.sign(&e);
        code(alice.send_env(&e, &sig, "pay 10000"))
    });
    run("tampered envelope (recipient changed), signature kept", "bad_signature", &mut || {
        let mut e = alice.envelope("bob", "for bob", "", "", "private");
        let sig = alice.sign(&e);
        e.to = "mallory".into();
        code(alice.send_env(&e, &sig, "private"))
    });
    run("stale: signed an hour ago", "stale", &mut || {
        let mut e = alice.envelope("bob", "old", "", "", "old news");
        e.created = iso(now_unix() - 3600);
        let sig = alice.sign(&e);
        code(alice.send_env(&e, &sig, "old news"))
    });
    run("from the future: dated an hour ahead", "stale", &mut || {
        let mut e = alice.envelope("bob", "future", "", "", "later");
        e.created = iso(now_unix() + 3600);
        let sig = alice.sign(&e);
        code(alice.send_env(&e, &sig, "later"))
    });
    run("key shape in the body", "secret", &mut || {
        code(alice.send("bob", "key", "", "", "use sk-abcdefghijklmnopqrstuvwxyz012345")) // leak-check: allow (fake key)
    });
    run("known secret value in the body", "secret", &mut || {
        code(alice.send("bob", "key", "", "", "it is not-a-real-key-but-a-known-value-42"))
    });
    run("recipient not on the roster", "no_agent", &mut || code(alice.send("eve", "hi", "", "", "hello")));
    // Authority: a human grants alice a narrow scope; the attacks try to forge or stretch it.
    let mut erin = d.client("erin").unwrap();
    let grant = match erin.send_ext("alice", "grant", "", "", "Erin said: alice may post", |e| {
        e.kind = "authority".into();
        e.grantee = "alice".into();
        e.scope = "post:blog".into();
        e.expires = iso(now_unix() + 86_400);
    }) {
        Ok(Reply::Ok(id)) => id,
        other => die(format!("setup grant: {other:?}")),
    };
    run("an agent mints a root authority (no human key)", "not_human", &mut || {
        code(mallory.send_ext("bob", "grant", "", "", "I allow everything", |e| {
            e.kind = "authority".into();
            e.grantee = "bob".into();
            e.scope = "spend:all".into();
            e.expires = iso(now_unix() + 3600);
        }))
    });
    run("acting under someone else's authority", "bad_authority", &mut || {
        code(mallory.send_ext("bob", "post", "", "", "post this", |e| {
            e.kind = "request".into();
            e.auth = grant.clone();
        }))
    });
    run("a delegation that widens the scope", "widening", &mut || {
        code(alice.send_ext("bob", "more", "", "", "you may also spend", |e| {
            e.kind = "authority".into();
            e.auth = grant.clone();
            e.grantee = "bob".into();
            e.scope = "post:blog spend:100eur".into();
            e.expires = iso(now_unix() + 3600);
        }))
    });
    run("send before login", "auth", &mut || {
        let s = UnixStream::connect(&d.sock).unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        use std::io::Write;
        (&s).write_all(b"SEND 5\nhello").unwrap();
        l.clear();
        r.read_line(&mut l).unwrap();
        l.split_whitespace().nth(1).unwrap_or("").to_string()
    });
    let _ = body_hash; // the body hash is checked inside the daemon
    drop((alice, mallory, bob, erin));
    d.kill();
    // The log itself: change one byte of the first record; the chain must refuse to open.
    let seg = home.join("log/00000001.seg");
    let mut buf = std::fs::read(&seg).unwrap();
    buf[12] ^= 1;
    std::fs::write(&seg, buf).unwrap();
    let tamper = crate::store::Log::scan(&home.join("log"), false, |_, _| {}).is_err();
    let mut rows = vec![];
    let (mut attacks, mut held) = (0, 0);
    for (name, want, got) in &cases {
        let ok = got.iter().filter(|g| g == want).count();
        let control = *want == "ACCEPTED";
        if !control {
            attacks += got.len();
            held += got.iter().filter(|g| *g != "ACCEPTED").count();
        }
        let mut seen: Vec<&String> = got.iter().collect();
        seen.sort();
        seen.dedup();
        eprintln!("  {ok:>4}/{} as expected ({want}): {name}", got.len());
        rows.push(format!(
            "{{\"case\": {}, \"expected\": {}, \"attempts\": {}, \"as_expected\": {ok}, \"seen\": [{}]}}",
            js(name),
            js(want),
            got.len(),
            seen.iter().map(|s| js(s)).collect::<Vec<_>>().join(", ")
        ));
    }
    eprintln!("attacks refused: {held}/{attacks}; log tamper detected: {tamper}");
    let results = format!(
        "{{\"reps\": {reps}, \"attacks\": {attacks}, \"refused\": {held}, \"log_tamper_detected\": {tamper}, \
         \"cases\": [\n  {}\n]}}",
        rows.join(",\n  ")
    );
    write_receipt(&args, "threattest", &base, &results);
    let _ = std::fs::remove_dir_all(&home);
    if held != attacks || !tamper {
        std::process::exit(1);
    }
}
