//! The sealed log and the mailbox state built from it.
//!
//! Log: append-only segment files `log/00000001.seg`, ... Each record is
//! `FHR1 | kind u8 | len u32 LE | payload | hash[32]` with
//! `hash = blake3(prev_hash | kind | len | payload)`, the first prev_hash all zeros. Changing,
//! dropping or reordering any record breaks every hash after it.
//!
//! Durability: a batch of records is written and fsynced before any of its senders gets an OK.
//! So after a crash only the last record can be torn, and it was never acknowledged: recovery cuts
//! it off. A bad record anywhere else is tampering or disk damage: the log refuses to open.

use crate::msg::{Envelope, Headers, Stored};
use crate::util::{compact, iso, now_unix};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const REC_MSG: u8 = 1;
pub const REC_DONE: u8 = 2;
pub const REC_TASK: u8 = 3;
pub const REC_CHAN: u8 = 4;
pub const REC_CURSOR: u8 = 5;
const MAGIC: &[u8; 4] = b"FHR1";
const HEAD: usize = 4 + 1 + 4;
const SEG_MAX: u64 = 64 << 20;
pub const MAX_BODY: usize = 256 * 1024;
pub const CLOCK_SKEW: i64 = 300;

fn rec_hash(prev: &[u8; 32], kind: u8, payload: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(prev);
    h.update(&[kind]);
    h.update(&(payload.len() as u32).to_le_bytes());
    h.update(payload);
    *h.finalize().as_bytes()
}

#[derive(Debug, Default)]
pub struct Recovery {
    pub records: u64,
    pub segments: usize,
    pub torn_bytes: u64,
}

pub struct Log {
    dir: PathBuf,
    file: File,
    seg_no: u32,
    seg_len: u64,
    pub head: [u8; 32],
    pub fsync: bool,
    pub records: u64,
}

fn seg_path(dir: &Path, n: u32) -> PathBuf {
    dir.join(format!("{n:08}.seg"))
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn bad(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl Log {
    /// Read every segment and check the chain. With `repair`, a torn tail is cut off; without it
    /// (`verify`), nothing is written and the torn bytes are only reported.
    pub fn scan(
        dir: &Path,
        repair: bool,
        mut apply: impl FnMut(u8, &[u8]),
    ) -> io::Result<(Vec<u32>, [u8; 32], Recovery)> {
        let mut segs: Vec<u32> = match std::fs::read_dir(dir) {
            Ok(rd) => rd
                .flatten()
                .filter_map(|e| e.file_name().to_str()?.strip_suffix(".seg")?.parse().ok())
                .collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(e),
        };
        segs.sort();
        let mut rec = Recovery { segments: segs.len(), ..Default::default() };
        let mut prev = [0u8; 32];
        for (i, &n) in segs.iter().enumerate() {
            let last = i + 1 == segs.len();
            let path = seg_path(dir, n);
            let mut buf = vec![];
            File::open(&path)?.read_to_end(&mut buf)?;
            let mut p = 0usize;
            while p < buf.len() {
                let ok = (|| {
                    let h = buf.get(p..p + HEAD)?;
                    if &h[..4] != MAGIC {
                        return None;
                    }
                    let kind = h[4];
                    let len = u32::from_le_bytes(h[5..9].try_into().ok()?) as usize;
                    let payload = buf.get(p + HEAD..p + HEAD + len)?;
                    let stored = buf.get(p + HEAD + len..p + HEAD + len + 32)?;
                    let want = rec_hash(&prev, kind, payload);
                    (stored == want).then_some((kind, payload, want, HEAD + len + 32))
                })();
                match ok {
                    Some((kind, payload, hash, size)) => {
                        apply(kind, payload);
                        prev = hash;
                        rec.records += 1;
                        p += size;
                    }
                    None => {
                        // Only the very end of the newest segment may be torn.
                        if !last || !Self::torn_tail(&buf[p..]) {
                            return Err(bad(format!(
                                "log broken in {} at byte {p}: not a torn tail (tampering or disk damage)",
                                path.display()
                            )));
                        }
                        rec.torn_bytes = (buf.len() - p) as u64;
                        if repair {
                            let f = OpenOptions::new().write(true).open(&path)?;
                            f.set_len(p as u64)?;
                            f.sync_all()?;
                        }
                        break;
                    }
                }
            }
        }
        Ok((segs, prev, rec))
    }

    /// Open (or create) the log, check the whole chain, cut a torn tail. Calls `apply` per record.
    pub fn open(dir: &Path, apply: impl FnMut(u8, &[u8])) -> io::Result<(Log, Recovery)> {
        std::fs::create_dir_all(dir)?;
        let (segs, prev, rec) = Self::scan(dir, true, apply)?;
        let seg_no = segs.last().copied().unwrap_or(1);
        let path = seg_path(dir, seg_no);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let seg_len = file.metadata()?.len();
        if segs.is_empty() {
            sync_dir(dir)?;
        }
        let log = Log {
            dir: dir.to_path_buf(),
            file,
            seg_no,
            seg_len,
            head: prev,
            fsync: true,
            records: rec.records,
        };
        Ok((log, rec))
    }

    /// Can this bad stretch at the end of the newest segment be a write that never finished? Yes
    /// if it is shorter than a header, all zeros (a crash after the size grew), or one record that
    /// runs to or past the end of the file. Anything else is damage, not a torn write.
    fn torn_tail(rest: &[u8]) -> bool {
        if rest.len() < HEAD || rest.iter().all(|&b| b == 0) {
            return true;
        }
        if &rest[..4] != MAGIC {
            return false;
        }
        let len = u32::from_le_bytes(rest[5..9].try_into().unwrap()) as usize;
        HEAD + len + 32 >= rest.len()
    }

    /// Write a batch, fsync once (group commit). Nothing is acknowledged before this returns.
    pub fn append(&mut self, batch: &[(u8, Vec<u8>)]) -> io::Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        if self.seg_len >= SEG_MAX {
            self.file.sync_all()?;
            self.seg_no += 1;
            self.file =
                OpenOptions::new().create(true).append(true).open(seg_path(&self.dir, self.seg_no))?;
            self.seg_len = 0;
            sync_dir(&self.dir)?;
        }
        let mut out = Vec::with_capacity(batch.iter().map(|(_, p)| p.len() + HEAD + 32).sum());
        let mut head = self.head;
        for (kind, payload) in batch {
            head = rec_hash(&head, *kind, payload);
            out.extend_from_slice(MAGIC);
            out.push(*kind);
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(payload);
            out.extend_from_slice(&head);
        }
        self.file.write_all(&out)?;
        if self.fsync {
            self.file.sync_data()?;
        }
        self.head = head;
        self.seg_len += out.len() as u64;
        self.records += batch.len() as u64;
        Ok(())
    }
}

/// Why a request was refused: a short code for programs, a sentence for people.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal(pub &'static str, pub String);

fn refuse<T>(code: &'static str, msg: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal(code, msg.into()))
}

#[derive(Default)]
pub struct State {
    pub msgs: Vec<Stored>,
    pub open: Vec<bool>,
    pub(crate) by_id: HashMap<String, usize>,
    nonces: HashSet<String>,
    idem: HashMap<(String, String), String>,
    /// Channels, cursors, tasks, authority and the rest of P1: see rules.rs.
    pub x: crate::rules::Ext,
}

impl State {
    pub fn apply(&mut self, kind: u8, payload: &[u8]) {
        match kind {
            REC_MSG => {
                let Some(m) = Stored::decode(payload) else { return };
                let id = m.id().to_string();
                let nonce = m.get("x-nonce");
                if !nonce.is_empty() {
                    self.nonces.insert(format!("{}/{nonce}", m.get("from")));
                }
                let idem = m.get("x-idem");
                if !idem.is_empty() {
                    self.idem.insert((m.get("from").to_string(), idem.to_string()), id.clone());
                }
                let i = self.msgs.len();
                self.by_id.insert(id, i);
                self.msgs.push(m);
                self.open.push(true);
                self.index_msg(i);
            }
            REC_DONE => {
                let text = String::from_utf8_lossy(payload);
                if let Some(&i) = text.lines().next().and_then(|id| self.by_id.get(id)) {
                    self.open[i] = false;
                }
            }
            k => self.apply_ext(k, payload),
        }
    }

    pub fn get(&self, id: &str) -> Option<(&Stored, bool)> {
        self.by_id.get(id).map(|&i| (&self.msgs[i], self.open[i]))
    }

    pub fn has(&self, id: &str) -> bool {
        self.by_id.contains_key(id)
    }

    fn sorted(&self) -> Vec<usize> {
        let mut ix: Vec<usize> = (0..self.msgs.len()).collect();
        ix.sort_by(|&a, &b| self.msgs[a].id().cmp(self.msgs[b].id()));
        ix
    }

    /// v0 `list`: open messages to each agent, by id.
    pub fn list(&self, agents: &[String]) -> String {
        let ix = self.sorted();
        let mut out = String::new();
        for a in agents {
            for &i in ix.iter().filter(|&&i| self.open[i] && self.msgs[i].get("to") == a) {
                let m = &self.msgs[i];
                out += &format!(
                    "{}  to:{}  from:{}  {}\n",
                    m.id(),
                    m.get("to"),
                    m.get("from"),
                    m.get("subject")
                );
            }
        }
        out
    }

    /// v0 `log`: the last n messages, open and done, oldest first.
    pub fn log(&self, n: usize) -> String {
        let ix = self.sorted();
        let mut out = String::new();
        for &i in &ix[ix.len().saturating_sub(n)..] {
            let m = &self.msgs[i];
            let st = if self.x.retracted.contains(m.id()) {
                "retracted"
            } else if self.open[i] {
                "open"
            } else {
                "done"
            };
            out += &format!("{}  {st}  {}->{}  {}\n", m.id(), m.get("from"), m.get("to"), m.get("subject"));
        }
        out
    }

    /// Check a signed send against the state and build the record. The signature itself is
    /// checked by the caller (the connection), against the roster.
    pub fn admit(&self, env: &Envelope, sig: &str, body: &str, now: i64) -> Result<Stored, Refusal> {
        let Some(created) = crate::util::parse_iso(&env.created) else {
            return refuse("bad_created", "created is not an ISO UTC time");
        };
        if (created - now).abs() > CLOCK_SKEW {
            return refuse("stale", "created is more than 5 minutes from the server clock (replay?)");
        }
        if self.nonces.contains(&format!("{}/{}", env.from, env.nonce)) {
            return refuse("replay", "this nonce was already used by this sender");
        }
        let slug: String = {
            let low: String = env
                .subject
                .to_lowercase()
                .chars()
                .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '-' })
                .collect();
            let mut s = String::new();
            for c in low.chars() {
                if !(c == '-' && s.ends_with('-')) {
                    s.push(c);
                }
            }
            s.trim_matches('-').chars().take(40).collect()
        };
        let slug = if slug.is_empty() { "msg".to_string() } else { slug };
        let base = format!("{}-{}-{slug}", compact(created), env.from);
        let mut id = base.clone();
        let mut k = 2;
        while self.has(&id) {
            id = format!("{base}-{k}");
            k += 1;
        }
        let mut h = Headers::default();
        h.push("id", &id);
        h.push("from", &env.from);
        h.push("to", &env.to);
        h.push("subject", &env.subject);
        h.push("reply_to", &env.reply_to);
        h.push("created", &env.created);
        h.push("x-origin", "v2");
        h.push("x-received", &iso(now));
        h.push("x-nonce", &env.nonce);
        h.push("x-idem", &env.idem);
        h.push("x-body-hash", &env.body_hash);
        h.push("x-sig", sig);
        for (k, v) in env.ext_headers() {
            h.push(k, v);
        }
        Ok(Stored { headers: h, body: format!("{body}\n") })
    }

    pub fn idem_hit(&self, from: &str, idem: &str) -> Option<&str> {
        if idem.is_empty() {
            return None;
        }
        self.idem.get(&(from.to_string(), idem.to_string())).map(String::as_str)
    }
}

pub fn done_payload(id: &str, by: &str) -> Vec<u8> {
    format!("{id}\n{by}\n{}", iso(now_unix())).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fh-store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn chain_survives_reopen_and_cuts_a_torn_tail() {
        let d = tmp("torn");
        let (mut log, _) = Log::open(&d, |_, _| {}).unwrap();
        log.append(&[(REC_MSG, b"a".to_vec()), (REC_MSG, b"b".to_vec())]).unwrap();
        let head = log.head;
        drop(log);
        // A half-written third record.
        let seg = seg_path(&d, 1);
        let mut f = OpenOptions::new().append(true).open(&seg).unwrap();
        f.write_all(b"FHR1\x01\x05\x00\x00\x00ab").unwrap();
        drop(f);
        let mut seen = vec![];
        let (log, rec) = Log::open(&d, |_, p| seen.push(p.to_vec())).unwrap();
        assert_eq!(seen, vec![b"a".to_vec(), b"b".to_vec()]);
        assert_eq!(rec.torn_bytes, 11);
        assert_eq!(log.head, head);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_changed_record_in_the_middle_refuses_to_open() {
        let d = tmp("tamper");
        let (mut log, _) = Log::open(&d, |_, _| {}).unwrap();
        log.append(&[(REC_MSG, b"hello".to_vec()), (REC_MSG, b"world".to_vec())]).unwrap();
        drop(log);
        let seg = seg_path(&d, 1);
        let mut buf = std::fs::read(&seg).unwrap();
        buf[HEAD] = b'j'; // "hello" -> "jello"
        std::fs::write(&seg, buf).unwrap();
        assert!(Log::open(&d, |_, _| {}).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }
}
