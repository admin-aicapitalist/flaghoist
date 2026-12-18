//! Operations on a data directory: verify it, back it up, prune old backups.

use crate::msg::{Envelope, Stored, body_hash};
use crate::store::{self, Log};
use crate::util::hex;
use std::path::{Path, PathBuf};

/// Check a data directory: the hash chain, then every signed message against the roster.
/// Returns (ok, report). Read-only: a torn tail is reported, not cut.
pub fn verify_dir(data: &Path) -> (bool, String) {
    let roster = crate::keys::load_roster(data);
    let (mut v2, mut unsigned, mut bad) = (0, 0, vec![]);
    let res = Log::scan(&data.join("log"), false, |kind, p| {
        if kind != store::REC_MSG {
            return;
        }
        let Some(m) = Stored::decode(p) else {
            bad.push("undecodable record".to_string());
            return;
        };
        if m.get("x-origin") != "v2" {
            unsigned += 1; // imported from v0, or written by the daemon itself
            return;
        }
        v2 += 1;
        let env = Envelope::from_stored(&m);
        let key = roster.iter().find(|(n, _)| *n == env.from).map(|(_, k)| *k);
        let body = m.body.strip_suffix('\n').unwrap_or(&m.body);
        if !key.is_some_and(|k| env.verify(&k, m.get("x-sig"))) || body_hash(body) != env.body_hash {
            bad.push(m.id().to_string());
        }
    });
    match res {
        Err(e) => (false, format!("chain: BROKEN: {e}\n")),
        Ok((segs, head, rec)) => {
            let mut out = format!(
                "chain: ok, {} records in {} segment(s), head {}\n",
                rec.records,
                segs.len(),
                hex(&head)
            );
            if rec.torn_bytes > 0 {
                out += &format!("torn tail: {} bytes (cut at the next daemon start)\n", rec.torn_bytes);
            }
            out += &format!(
                "signed messages: {v2}, bad: {}; unsigned (imported v0 or system): {unsigned}\n",
                bad.len()
            );
            for b in &bad {
                out += &format!("  BAD {b}\n");
            }
            (bad.is_empty(), out)
        }
    }
}

/// Where backups go: `backup_dir` in the config, else `flaghoist-backups` next to the data dir.
pub fn backup_root(data: &Path) -> PathBuf {
    crate::server::config_values(data, "backup_dir")
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| data.parent().unwrap_or(data).join("flaghoist-backups"))
}

/// Copy the log segments and the roster into a new directory `dest`. Called by the writer between
/// batches, so no append runs while the files are copied.
pub fn backup_copy(data: &Path, dest: &Path, records: u64, head: &[u8]) -> std::io::Result<String> {
    std::fs::create_dir_all(dest.parent().unwrap_or(dest))?;
    std::fs::create_dir(dest)?; // never into an existing directory
    std::fs::create_dir(dest.join("log"))?;
    let mut segs: Vec<PathBuf> = std::fs::read_dir(data.join("log"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "seg"))
        .collect();
    segs.sort();
    let mut bytes = 0;
    for s in &segs {
        bytes += std::fs::copy(s, dest.join("log").join(s.file_name().unwrap()))?;
    }
    if data.join("roster").exists() {
        std::fs::copy(data.join("roster"), dest.join("roster"))?;
    }
    std::fs::write(dest.join("head"), format!("records {records}\nhead {}\n", hex(head)))?;
    Ok(format!(
        "backup {}: {} segment(s), {bytes} bytes, {records} records, head {}\n",
        dest.display(),
        segs.len(),
        hex(head)
    ))
}

/// Keep the newest `keep` backups (directory names sort by time); remove the rest.
pub fn prune(root: &Path, keep: usize) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(root) else { return vec![] };
    let mut dirs: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
    dirs.sort();
    let n = dirs.len().saturating_sub(keep);
    dirs.into_iter()
        .take(n)
        .filter(|d| d.join("head").exists()) // only directories that are ours
        .filter_map(|d| std::fs::remove_dir_all(&d).ok().map(|_| d.display().to_string()))
        .collect()
}
