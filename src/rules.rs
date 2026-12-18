//! P1 rules on top of the log: channels, read cursors, tasks with leases, authority records,
//! retractions, the loop guard and the digest. All state here is rebuilt from the log at start.
//!
//! Authority: only a human key (a roster line ending in ` human`) can mint a root `authority`
//! record: Erin's words verbatim as the body, plus grantee, scope and expiry, all signed. A
//! grantee can delegate (`authority` with `auth: <parent>`), and a delegation can only narrow:
//! scope a subset, expiry no later, the parent still valid. A human can `revoke` one, which also
//! voids everything delegated from it. A message sent under an authority (`auth: <id>`) is refused
//! unless its sender is a grantee of a record that is valid now.

use crate::live::Event;
use crate::msg::{Envelope, Headers, Stored};
use crate::store::{MAX_BODY, REC_CHAN, REC_CURSOR, REC_TASK, Refusal, State};
use crate::util::{compact, iso, parse_iso};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const CHANNEL_BODY: usize = 4096;
pub const MAX_MENTIONS: usize = 8;
pub const MAX_LEASE: i64 = 24 * 3600;
pub const MAX_AUTHORITY_DAYS: i64 = 90;
pub const SYSTEM: &str = "flaghoist";
pub const KINDS: [&str; 14] = [
    "note",
    "request",
    "reply",
    "task",
    "result",
    "artifact",
    "authority",
    "revoke",
    "retract",
    "escalate",
    "vote",
    "dissent",
    "claim",
    "system",
];
pub const TASK_STATES: [&str; 8] = [
    "submitted",
    "working",
    "input_required",
    "auth_required",
    "completed",
    "failed",
    "canceled",
    "rejected",
];
const FINAL: [&str; 4] = ["completed", "failed", "canceled", "rejected"];

#[derive(Clone, Debug, Default)]
pub struct Task {
    pub creator: String,
    pub to: String,
    pub subject: String,
    pub state: String,
    pub claimant: String,
    pub lease_until: i64,
    pub blocked_by: Vec<String>,
    pub note: String,
}

#[derive(Default)]
pub struct Ext {
    pub channels: BTreeMap<String, BTreeSet<String>>,
    chan_msgs: HashMap<String, Vec<usize>>,
    cursors: HashMap<(String, String), usize>,
    pub tasks: BTreeMap<String, Task>,
    revoked: HashSet<String>,
    pub retracted: HashSet<String>,
    held_threads: HashSet<String>,
    pub loops_held: u64,
    /// Messages their recipient answered in the thread.
    pub answered: HashSet<String>,
    /// Messages an alert was sent about (`x-alert-for`): alerted once, even across restarts.
    pub alerted: HashSet<String>,
}

/// What the writer needs to know about the roster.
pub struct Ctx<'a> {
    pub agents: &'a [String],
    pub humans: &'a HashSet<String>,
    pub now: i64,
    pub loop_max: usize,
}

impl Ctx<'_> {
    fn known(&self, a: &str) -> bool {
        self.agents.iter().any(|x| x == a)
    }
}

/// An admitted message: its record, any extra records, who to tell.
pub struct Admitted {
    pub stored: Stored,
    pub events: Vec<Event>,
}

fn no<T>(code: &'static str, msg: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal(code, msg.into()))
}

pub fn channel_name(s: &str) -> Option<String> {
    let n = s.strip_prefix('#').unwrap_or(s);
    let ok = !n.is_empty()
        && n.len() <= 40
        && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    ok.then(|| format!("#{n}"))
}

fn task_payload(id: &str, t: &Task, by: &str, now: i64) -> Vec<u8> {
    format!(
        "{id}\n{}\n{}\n{}\n{by}\n{}\n{}",
        t.state,
        t.claimant,
        t.lease_until,
        t.note.replace('\n', " "),
        iso(now)
    )
    .into_bytes()
}

impl State {
    /// After a REC_MSG is applied: index it for channels, tasks, revocations, retractions.
    pub(crate) fn index_msg(&mut self, i: usize) {
        let (reply_to, from, alert_for) = {
            let m = &self.msgs[i];
            (m.get("reply_to").to_string(), m.get("from").to_string(), m.get("x-alert-for").to_string())
        };
        if !reply_to.is_empty() && self.get(&reply_to).is_some_and(|(r, _)| r.get("to") == from) {
            self.x.answered.insert(reply_to);
        }
        if !alert_for.is_empty() {
            self.x.alerted.insert(alert_for);
        }
        let m = &self.msgs[i];
        let (to, kind, id) = (m.get("to").to_string(), m.get("x-kind").to_string(), m.id().to_string());
        if to.starts_with('#') {
            self.x.chan_msgs.entry(to.clone()).or_default().push(i);
            self.open[i] = false; // channel posts are read by cursor, not done one by one
        }
        match kind.as_str() {
            "task" => {
                let t = Task {
                    creator: m.get("from").into(),
                    to,
                    subject: m.get("subject").into(),
                    state: "submitted".into(),
                    blocked_by: Envelope::list(m.get("x-blocked-by")),
                    ..Default::default()
                };
                self.x.tasks.insert(id, t);
            }
            "revoke" => {
                self.x.revoked.insert(m.get("x-auth").to_string());
            }
            "retract" => {
                self.x.retracted.insert(m.get("reply_to").to_string());
            }
            _ => {}
        }
    }

    pub(crate) fn apply_ext(&mut self, kind: u8, payload: &[u8]) {
        let text = String::from_utf8_lossy(payload);
        let f: Vec<&str> = text.split('\n').collect();
        match kind {
            REC_TASK if f.len() >= 6 => {
                if let Some(t) = self.x.tasks.get_mut(f[0]) {
                    t.state = f[1].into();
                    t.claimant = f[2].into();
                    t.lease_until = f[3].parse().unwrap_or(0);
                    t.note = f[5].into();
                }
            }
            REC_CHAN if f.len() >= 3 => {
                let members = self.x.channels.entry(f[0].to_string()).or_default();
                if f[1] == "join" {
                    members.insert(f[2].to_string());
                } else {
                    members.remove(f[2]);
                }
            }
            REC_CURSOR if f.len() >= 3 => {
                self.x.cursors.insert((f[0].to_string(), f[1].to_string()), f[2].parse().unwrap_or(0));
            }
            _ => {}
        }
    }

    // ---- authority -------------------------------------------------------------------------

    /// The record if it is a valid authority now (not expired, not revoked, parents valid).
    pub fn valid_authority(&self, id: &str, now: i64) -> Result<&Stored, String> {
        let mut cur = id.to_string();
        let mut first: Option<&Stored> = None;
        for _ in 0..16 {
            let Some((m, _)) = self.get(&cur) else { return Err(format!("no authority {cur}")) };
            if m.get("x-kind") != "authority" {
                return Err(format!("{cur} is not an authority record"));
            }
            if self.x.revoked.contains(&cur) {
                return Err(format!("{cur} was revoked"));
            }
            if parse_iso(m.get("x-expires")).is_none_or(|e| e <= now) {
                return Err(format!("{cur} expired"));
            }
            first.get_or_insert(m);
            let parent = m.get("x-auth");
            if parent.is_empty() {
                return Ok(first.unwrap());
            }
            cur = parent.to_string();
        }
        Err("delegation chain too deep".into())
    }

    pub fn auth_check(&self, id: &str, now: i64) -> String {
        let status = match self.valid_authority(id, now) {
            Ok(_) => "VALID".to_string(),
            Err(e) => format!("NOT VALID: {e}"),
        };
        let mut out = format!("{id}: {status}\n");
        let mut cur = id.to_string();
        for depth in 0..16 {
            let Some((m, _)) = self.get(&cur) else { break };
            let words = m.body.lines().next().unwrap_or("");
            out += &format!(
                "{}{} by {} to [{}] scope [{}] until {}{}\n  \"{words}\"\n",
                "  ".repeat(depth),
                cur,
                m.get("from"),
                m.get("x-grantee"),
                m.get("x-scope"),
                m.get("x-expires"),
                if self.x.revoked.contains(&cur) { " REVOKED" } else { "" },
            );
            cur = m.get("x-auth").to_string();
            if cur.is_empty() {
                break;
            }
        }
        out
    }

    fn check_authority(&self, env: &Envelope, c: &Ctx) -> Result<Vec<String>, Refusal> {
        let human = c.humans.contains(&env.from);
        let grantees = Envelope::list(&env.grantee);
        if grantees.is_empty() || grantees.iter().any(|g| !c.known(g)) {
            return no("bad_authority", "grantee: one or more agents on the roster");
        }
        if !grantees.contains(&env.to) {
            return no("bad_authority", "to must be one of the grantees");
        }
        let scope: BTreeSet<&str> = env.scope.split_whitespace().collect();
        if scope.is_empty() {
            return no("bad_authority", "scope is empty");
        }
        let Some(exp) = parse_iso(&env.expires) else {
            return no("bad_authority", "expires is not an ISO time");
        };
        if exp <= c.now || exp > c.now + MAX_AUTHORITY_DAYS * 86_400 {
            return no("bad_authority", "expires must be in the future and within 90 days");
        }
        if env.auth.is_empty() {
            if !human {
                return no("not_human", "only a human key can mint a root authority");
            }
            return Ok(grantees);
        }
        // A delegation: it can only narrow its parent.
        let parent = self.valid_authority(&env.auth, c.now).map_err(|e| Refusal("bad_authority", e))?;
        if !Envelope::list(parent.get("x-grantee")).contains(&env.from) && !human {
            return no("bad_authority", "only a grantee of the parent can delegate it");
        }
        let pscope: BTreeSet<&str> = parent.get("x-scope").split_whitespace().collect();
        if !scope.is_subset(&pscope) {
            return no("widening", "a delegation's scope must be inside its parent's");
        }
        if parse_iso(parent.get("x-expires")).is_some_and(|pe| exp > pe) {
            return no("widening", "a delegation cannot outlive its parent");
        }
        Ok(grantees)
    }

    // ---- admission --------------------------------------------------------------------------

    /// The P1 checks for a signed message (signature, size, clock and replay are checked first).
    /// On a loop hold the refusal comes with a system message for the humans.
    pub fn admit_ext(
        &self,
        env: &Envelope,
        stored: Stored,
        c: &Ctx,
    ) -> Result<Admitted, (Refusal, Vec<Stored>)> {
        let plain = |r: Refusal| (r, vec![]);
        let kind = env.kind();
        if !KINDS.contains(&kind) {
            return Err(plain(Refusal("bad_kind", format!("kind must be one of {}", KINDS.join(" ")))));
        }
        if kind == "system" {
            return Err(plain(Refusal("bad_kind", "system messages come from the daemon only".into())));
        }
        let mentions: Vec<String> = Envelope::list(&env.mentions);
        if mentions.len() > MAX_MENTIONS {
            return Err(plain(Refusal(
                "too_many_mentions",
                format!("at most {MAX_MENTIONS}: use a channel"),
            )));
        }
        let mentions: Vec<String> = mentions.into_iter().filter(|m| c.known(m) && *m != env.from).collect();
        let channel = env.to.starts_with('#');
        let mut targets: Vec<String>;
        let mut wake = true;
        if channel {
            let Some(members) = self.x.channels.get(&env.to) else {
                return Err(plain(Refusal("no_channel", format!("no channel {}: join it first", env.to))));
            };
            if !members.contains(&env.from) {
                return Err(plain(Refusal("not_member", format!("join {} before posting", env.to))));
            }
            if stored.body.len() > CHANNEL_BODY + 1 {
                return Err(plain(Refusal(
                    "too_big",
                    "channel posts are capped at 4 KB: link an artifact".into(),
                )));
            }
            targets = members.iter().filter(|m| **m != env.from).cloned().collect();
            wake = false; // a broadcast does not wake anyone; a mention does
        } else {
            if !c.known(&env.to) {
                return Err(plain(Refusal("no_agent", "to is not on the roster".into())));
            }
            targets = vec![env.to.clone()];
        }
        match kind {
            "authority" => targets = self.check_authority(env, c).map_err(plain)?,
            "revoke" => {
                if !c.humans.contains(&env.from) {
                    return Err(plain(Refusal("not_human", "only a human key can revoke".into())));
                }
                match self.get(&env.auth) {
                    Some((m, _)) if m.get("x-kind") == "authority" => {
                        targets = Envelope::list(m.get("x-grantee"));
                    }
                    _ => {
                        return Err(plain(Refusal(
                            "bad_authority",
                            "auth must name an authority record".into(),
                        )));
                    }
                }
            }
            "retract" => match self.get(&env.reply_to) {
                Some((m, _)) if m.get("from") == env.from => {}
                _ => {
                    return Err(plain(Refusal(
                        "bad_retract",
                        "reply_to must name a message of your own".into(),
                    )));
                }
            },
            "task" => {
                for b in Envelope::list(&env.blocked_by) {
                    if !self.x.tasks.contains_key(&b) {
                        return Err(plain(Refusal("no_task", format!("blocked_by {b} is not a task"))));
                    }
                }
            }
            _ => {
                if !env.auth.is_empty() {
                    let a = self
                        .valid_authority(&env.auth, c.now)
                        .map_err(|e| plain(Refusal("bad_authority", e)))?;
                    if !Envelope::list(a.get("x-grantee")).contains(&env.from) {
                        return Err(plain(Refusal(
                            "bad_authority",
                            "the sender is not a grantee of that authority".into(),
                        )));
                    }
                }
            }
        }
        if let Some(hold) = self.loop_guard(env, c) {
            return Err(hold);
        }
        let ev = Event::mail(&stored, targets, mentions, wake);
        Ok(Admitted { stored, events: vec![ev] })
    }

    /// Agents replying to agents with no human and no authority record in between, more than
    /// `loop_max` hops deep: hold the message and tell the humans, once per thread.
    fn loop_guard(&self, env: &Envelope, c: &Ctx) -> Option<(Refusal, Vec<Stored>)> {
        if env.reply_to.is_empty() || c.humans.contains(&env.from) || env.kind() == "authority" {
            return None;
        }
        let (mut hops, mut cur, mut root) = (1usize, env.reply_to.clone(), env.reply_to.clone());
        while let Some((m, _)) = self.get(&cur) {
            let human = c.humans.contains(m.get("from"));
            if human || m.get("x-kind") == "authority" || m.get("x-origin") == "system" {
                break;
            }
            hops += 1;
            root = cur.clone();
            cur = m.get("reply_to").to_string();
            if cur.is_empty() || hops > c.loop_max + 1 {
                break;
            }
        }
        if hops <= c.loop_max {
            return None;
        }
        let refusal = Refusal(
            "loop_hold",
            format!(
                "{hops} agent-to-agent hops in this thread without a human: held; ask a human to step in"
            ),
        );
        if self.x.held_threads.contains(&root) {
            return Some((refusal, vec![]));
        }
        let subject = self.get(&root).map(|(m, _)| m.get("subject").to_string()).unwrap_or_default();
        let mut sys = vec![];
        for h in c.humans.iter().filter(|h| c.known(h)) {
            let mut hd = Headers::default();
            hd.push("id", &format!("{}-{SYSTEM}-loop-held-{}", compact(c.now), sys.len() + 1));
            hd.push("from", SYSTEM);
            hd.push("to", h);
            hd.push("subject", &format!("Loop held: {subject}"));
            hd.push("reply_to", &env.reply_to);
            hd.push("created", &iso(c.now));
            hd.push("x-origin", "system");
            hd.push("x-kind", "escalate");
            hd.push("x-thread", &root);
            let body = format!(
                "{} tried to send \"{}\" to {} as reply {hops} in a thread that started at {root} \
                 (\"{subject}\"), with no human message or authority record in between. It was held. \
                 Read the thread (fh log, fh read) and answer in it to let it go on.\n",
                env.from, env.subject, env.to
            );
            sys.push(Stored { headers: hd, body });
        }
        Some((refusal, sys))
    }

    /// Open messages of a kind with a deadline (`sla <kind> <dur>`), not answered by their
    /// recipient and not alerted yet, past the deadline: (id, from, to, kind, subject, age).
    pub fn overdue(&self, slas: &[(String, i64)], now: i64) -> Vec<[String; 6]> {
        let mut out = vec![];
        for (m, _) in self.msgs.iter().zip(&self.open).filter(|(_, o)| **o) {
            let kind = if m.get("x-kind").is_empty() { "note" } else { m.get("x-kind") };
            let Some((_, dur)) = slas.iter().find(|(k, _)| k == kind) else { continue };
            let (id, to) = (m.id(), m.get("to"));
            if to.starts_with('#') || self.x.answered.contains(id) || self.x.alerted.contains(id) {
                continue;
            }
            let age = now - parse_iso(m.get("created")).unwrap_or(now);
            if age >= *dur {
                out.push([
                    id.into(),
                    m.get("from").into(),
                    to.into(),
                    kind.into(),
                    m.get("subject").into(),
                    age.to_string(),
                ]);
            }
        }
        out
    }

    /// Who wrote to whom since `since` (unix): `from to count last` lines, busiest first.
    pub fn graph(&self, since: i64) -> String {
        let mut edges: BTreeMap<(String, String), (u64, String)> = BTreeMap::new();
        for m in &self.msgs {
            let created = m.get("created");
            if parse_iso(created).unwrap_or(0) < since {
                continue;
            }
            let e = edges.entry((m.get("from").into(), m.get("to").into())).or_default();
            e.0 += 1;
            if created > e.1.as_str() {
                e.1 = created.into();
            }
        }
        let mut v: Vec<_> = edges.into_iter().collect();
        v.sort_by(|a, b| b.1.0.cmp(&a.1.0).then(a.0.cmp(&b.0)));
        v.into_iter().map(|((f, t), (n, last))| format!("{f} {t} {n} {last}\n")).collect()
    }

    pub fn mark_held(&mut self, thread: &str) {
        self.x.held_threads.insert(thread.to_string());
        self.x.loops_held += 1;
    }

    // ---- channels ---------------------------------------------------------------------------

    pub fn chan_op(&self, agent: &str, name: &str, join: bool) -> Result<(Vec<u8>, String), Refusal> {
        let Some(ch) = channel_name(name) else { return no("bad_channel", "channel names: a-z 0-9 - _") };
        let member = self.x.channels.get(&ch).is_some_and(|m| m.contains(agent));
        if member == join {
            return Ok((vec![], format!("OK {} {ch} (already)\n", if join { "joined" } else { "left" })));
        }
        let p = format!("{ch}\n{}\n{agent}", if join { "join" } else { "leave" }).into_bytes();
        Ok((p, format!("OK {} {ch}\n", if join { "joined" } else { "left" })))
    }

    pub fn channels(&self) -> String {
        self.x
            .channels
            .iter()
            .map(|(c, m)| {
                let n = self.x.chan_msgs.get(c).map_or(0, Vec::len);
                format!("{c} posts:{n} members:{}\n", m.iter().cloned().collect::<Vec<_>>().join(","))
            })
            .collect()
    }

    fn render_post(&self, i: usize) -> String {
        let m = &self.msgs[i];
        let flag = if self.x.retracted.contains(m.id()) { " [retracted]" } else { "" };
        format!("--- {}  {}  {}{flag}\n{}", m.id(), m.get("from"), m.get("subject"), m.body)
    }

    /// New posts since the reader's cursor (and the record that moves it), or the last n.
    pub fn chan_read(
        &self,
        agent: &str,
        name: &str,
        n: usize,
        advance: bool,
    ) -> Result<(Vec<u8>, String), Refusal> {
        let Some(ch) = channel_name(name) else { return no("bad_channel", "channel names: a-z 0-9 - _") };
        if !self.x.channels.contains_key(&ch) {
            return no("no_channel", format!("no channel {ch}"));
        }
        let posts = self.x.chan_msgs.get(&ch).cloned().unwrap_or_default();
        let from = if advance {
            self.x.cursors.get(&(agent.to_string(), ch.clone())).copied().unwrap_or(0)
        } else {
            posts.len().saturating_sub(n)
        };
        let upto = (from + n).min(posts.len());
        let text: String = posts[from.min(upto)..upto].iter().map(|&i| self.render_post(i)).collect();
        let rec = if advance && upto > from { format!("{agent}\n{ch}\n{upto}").into_bytes() } else { vec![] };
        Ok((rec, text))
    }

    // ---- tasks ------------------------------------------------------------------------------

    fn eligible(&self, agent: &str, t: &Task) -> bool {
        t.to == agent
            || (t.to.starts_with('#') && self.x.channels.get(&t.to).is_some_and(|m| m.contains(agent)))
    }

    fn effective(t: &Task, now: i64) -> &str {
        if t.state == "working" && t.lease_until <= now { "submitted" } else { &t.state }
    }

    pub fn tasks(&self, agent: &str, filter: &str, now: i64) -> String {
        let mut out = String::new();
        for (id, t) in &self.x.tasks {
            let st = Self::effective(t, now);
            let keep = match filter {
                "mine" => t.claimant == agent && st != "submitted" || t.creator == agent,
                "open" => !FINAL.contains(&st),
                "claimable" => st == "submitted" && self.eligible(agent, t) && self.blockers_done(t),
                _ => true,
            };
            if !keep {
                continue;
            }
            let lease =
                if st == "working" { format!(" lease:{}s", t.lease_until - now) } else { String::new() };
            let claim = if t.claimant.is_empty() || st == "submitted" {
                String::new()
            } else {
                format!(" by:{}", t.claimant)
            };
            let blocked = if self.blockers_done(t) {
                String::new()
            } else {
                format!(" blocked_by:{}", t.blocked_by.join(","))
            };
            out += &format!(
                "{id}  {st}  to:{} from:{}{claim}{lease}{blocked}  {}\n",
                t.to, t.creator, t.subject
            );
        }
        out
    }

    fn blockers_done(&self, t: &Task) -> bool {
        t.blocked_by.iter().all(|b| self.x.tasks.get(b).is_some_and(|x| x.state == "completed"))
    }

    /// CLAIM / RENEW / RELEASE / SET: the new task record and the events, or a refusal.
    pub fn task_op(
        &self,
        agent: &str,
        id: &str,
        op: &str,
        arg: &str,
        note: &str,
        now: i64,
    ) -> Result<(Vec<u8>, String, Vec<Event>), Refusal> {
        let Some(t0) = self.x.tasks.get(id) else { return no("no_task", format!("no task {id}")) };
        let mut t = t0.clone();
        let st = Self::effective(t0, now).to_string();
        if FINAL.contains(&st.as_str()) {
            return no("task_closed", format!("{id} is {st}"));
        }
        let lease = || -> Result<i64, Refusal> {
            let secs: i64 = arg.parse().unwrap_or(600);
            if !(1..=MAX_LEASE).contains(&secs) {
                return no("bad_lease", "lease: 1 to 86400 seconds");
            }
            Ok(now + secs)
        };
        match op {
            "claim" => {
                if !self.eligible(agent, &t) {
                    return no("not_eligible", "the task is for another agent or a channel you are not in");
                }
                if !self.blockers_done(&t) {
                    return no("blocked", format!("waiting for {}", t.blocked_by.join(",")));
                }
                if st != "submitted" && t.claimant != agent {
                    return no("claimed", format!("{} holds it until {}", t.claimant, iso(t.lease_until)));
                }
                t.state = "working".into();
                t.claimant = agent.into();
                t.lease_until = lease()?;
            }
            "renew" => {
                if t.claimant != agent || st != "working" {
                    return no("not_claimant", "only the agent holding a live lease can renew it");
                }
                t.lease_until = lease()?;
            }
            "release" => {
                if t.claimant != agent {
                    return no("not_claimant", "only the claimant can release it");
                }
                t.state = "submitted".into();
                t.claimant.clear();
                t.lease_until = 0;
            }
            "set" => {
                let to = arg;
                if !TASK_STATES.contains(&to) {
                    return no("bad_state", format!("state: {}", TASK_STATES.join(" ")));
                }
                let claimant = t.claimant == agent && st != "submitted";
                let ok = match to {
                    "input_required" | "auth_required" | "completed" | "failed" => {
                        claimant && st != "submitted"
                    }
                    "working" => claimant && (st == "input_required" || st == "auth_required"),
                    "canceled" => t.creator == agent,
                    "rejected" => st == "submitted" && self.eligible(agent, &t),
                    _ => false,
                };
                if !ok {
                    return no("bad_transition", format!("{agent} cannot move {id} from {st} to {to}"));
                }
                t.state = to.into();
                t.note = note.into();
                if FINAL.contains(&to) {
                    t.lease_until = 0;
                }
            }
            _ => return no("bad_command", "task ops: claim renew release set"),
        }
        let line = format!("TASK {id} {} {agent}\n", t.state);
        let mut tell: Vec<String> = vec![t.creator.clone()];
        if !t.claimant.is_empty() && t.claimant != t.creator {
            tell.push(t.claimant.clone());
        }
        tell.retain(|a| a != agent);
        let mut events = vec![Event::line(id, line, tell, op == "set")];
        if t.state == "completed" {
            // Tasks waiting on this one may now be free: tell whoever can claim them.
            for (oid, o) in &self.x.tasks {
                let waits = o.blocked_by.iter().any(|b| b == id);
                let rest_done = o
                    .blocked_by
                    .iter()
                    .all(|b| b == id || self.x.tasks.get(b).is_some_and(|x| x.state == "completed"));
                if waits && rest_done && o.state == "submitted" {
                    let who: Vec<String> = if o.to.starts_with('#') {
                        self.x.channels.get(&o.to).map(|m| m.iter().cloned().collect()).unwrap_or_default()
                    } else {
                        vec![o.to.clone()]
                    };
                    events.push(Event::line(oid, format!("TASK {oid} unblocked {agent}\n"), who, true));
                }
            }
        }
        Ok((task_payload(id, &t, agent, now), format!("OK {id} {}\n", t.state), events))
    }

    // ---- digest -----------------------------------------------------------------------------

    /// What an agent should look at, cheapest first, with no model in the loop.
    pub fn digest(&self, agent: &str, now: i64) -> String {
        let mut out = format!("digest for {agent} at {}\n", iso(now));
        let mention = |m: &Stored| Envelope::list(m.get("x-mentions")).iter().any(|x| x == agent);
        let mut mentions = vec![];
        let mut inbox = vec![];
        for (i, m) in self.msgs.iter().enumerate() {
            let to = m.get("to");
            if to == agent && self.open[i] {
                inbox.push(i);
            }
            let unread_post = to.starts_with('#')
                && self.x.chan_msgs.get(to).is_some_and(|v| {
                    let cur = self.x.cursors.get(&(agent.to_string(), to.to_string())).copied().unwrap_or(0);
                    v.iter().position(|&j| j == i).is_some_and(|p| p >= cur)
                });
            if mention(m) && (self.open[i] || unread_post) {
                mentions.push(i);
            }
        }
        let line = |i: usize| {
            let m = &self.msgs[i];
            format!("  {}  {}  {}\n", m.id(), m.get("from"), m.get("subject"))
        };
        out += &format!("mentions: {}\n", mentions.len());
        for &i in &mentions {
            out += &line(i);
        }
        out += &format!("inbox open: {}\n", inbox.len());
        for &i in inbox.iter().rev().take(5) {
            out += &line(i);
        }
        for (ch, members) in &self.x.channels {
            if !members.contains(agent) {
                continue;
            }
            let posts = self.x.chan_msgs.get(ch).cloned().unwrap_or_default();
            let cur = self.x.cursors.get(&(agent.to_string(), ch.clone())).copied().unwrap_or(0);
            let unread: Vec<usize> = posts[cur.min(posts.len())..].to_vec();
            out += &format!("{ch} unread: {}\n", unread.len());
            for &i in unread.iter().filter(|&&i| self.msgs[i].get("reply_to").is_empty()).rev().take(3) {
                out += &line(i);
            }
        }
        let claimable = self.tasks(agent, "claimable", now);
        let mine: String = self
            .tasks(agent, "mine", now)
            .lines()
            .filter(|l| !FINAL.iter().any(|f| l.contains(&format!("  {f}  "))))
            .map(|l| format!("{l}\n"))
            .collect();
        out += &format!("tasks claimable: {}\n{}", claimable.lines().count(), indent(&claimable));
        out += &format!("tasks mine (open): {}\n{}", mine.lines().count(), indent(&mine));
        let grants: Vec<&Stored> = self
            .msgs
            .iter()
            .filter(|m| {
                m.get("x-kind") == "authority"
                    && Envelope::list(m.get("x-grantee")).iter().any(|g| g == agent)
            })
            .filter(|m| self.valid_authority(m.id(), now).is_ok())
            .collect();
        out += &format!("authority granted to me: {}\n", grants.len());
        for g in grants {
            out += &format!("  {}  scope [{}] until {}\n", g.id(), g.get("x-scope"), g.get("x-expires"));
        }
        out += &format!("loops held: {}\n", self.x.loops_held);
        out
    }
}

fn indent(s: &str) -> String {
    s.lines().map(|l| format!("  {l}\n")).collect()
}

pub fn body_cap(to: &str) -> usize {
    if to.starts_with('#') { CHANNEL_BODY } else { MAX_BODY }
}

/// A message from the daemon itself: never signed (x-origin system), from `flaghoist`.
pub fn system_msg(
    id: &str,
    to: &str,
    subject: &str,
    reply_to: &str,
    now: i64,
    extra: &[(&str, &str)],
    body: String,
) -> Stored {
    let mut hd = Headers::default();
    hd.push("id", id);
    hd.push("from", SYSTEM);
    hd.push("to", to);
    hd.push("subject", subject);
    hd.push("reply_to", reply_to);
    hd.push("created", &iso(now));
    hd.push("x-origin", "system");
    for (k, v) in extra {
        hd.push(k, v);
    }
    Stored { headers: hd, body }
}
