//! The secret filter: a message that looks like it carries a key or a token is refused.
//!
//! Two parts, as in v0: key shapes, and the values of known secret files (directories listed as
//! `secret_dir <path>` lines in `<data>/config`). An `sk-` key only counts when it does not sit
//! inside a word, so an id like `task-sk-...` or `...task-AbCd...` passes and a real key does not.

use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Secret files are reread at most this often (v0 read them on every send).
const RELOAD: Duration = Duration::from_secs(2);

const SHAPES: &str = concat!(
    r"(?:^|[^A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}",
    r"|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}",
    r"|vk_[A-Za-z0-9_-]{20,}",
    r"|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[abp]-[A-Za-z0-9-]{10,}",
);

pub struct SecretFilter {
    shapes: Regex,
    dirs: Vec<PathBuf>,
    cache: Mutex<Option<(Instant, Vec<String>)>>,
}

impl SecretFilter {
    pub fn new(dirs: Vec<PathBuf>) -> Self {
        SecretFilter { shapes: Regex::new(SHAPES).expect("filter regex"), dirs, cache: Mutex::new(None) }
    }

    /// `secret_dir <path>` lines from the config file; missing file = no dirs.
    pub fn from_config(path: &Path) -> Self {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let dirs = text
            .lines()
            .filter_map(|l| l.trim().strip_prefix("secret_dir "))
            .map(|p| PathBuf::from(p.trim()))
            .collect();
        Self::new(dirs)
    }

    /// Values of the secret files, reread every RELOAD: a key written after start is still caught.
    fn known(&self) -> Vec<String> {
        let mut c = self.cache.lock().unwrap();
        if let Some((t, v)) = c.as_ref()
            && t.elapsed() < RELOAD
        {
            return v.clone();
        }
        let v = self.read_known();
        *c = Some((Instant::now(), v.clone()));
        v
    }

    fn read_known(&self) -> Vec<String> {
        let mut out = vec![];
        for d in &self.dirs {
            let Ok(rd) = std::fs::read_dir(d) else { continue };
            for e in rd.flatten() {
                if let Ok(v) = std::fs::read_to_string(e.path()) {
                    let v = v.trim();
                    if v.len() >= 16 {
                        out.push(v.to_string());
                    }
                }
            }
        }
        out
    }

    pub fn looks_secret(&self, text: &str) -> bool {
        self.shapes.is_match(text) || self.known().iter().any(|v| text.contains(v.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_ids_pass_real_keys_do_not() {
        let f = SecretFilter::new(vec![]);
        assert!(!f.looks_secret("scheduled task-1765432100123-abcdefghij-pjd06f"));
        assert!(!f.looks_secret("id task_8a7sk-abcdefghijklmnopqrstuvw"));
        assert!(f.looks_secret("key sk-abcdefghijklmnopqrstuvwxyz0123"));
        assert!(f.looks_secret("sk-abcdefghijklmnopqrstuvwxyz0123 at line start"));
        assert!(f.looks_secret("AKIAABCDEFGHIJKLMNOP")); // leak-check: allow (fake key)
        assert!(f.looks_secret("-----BEGIN OPENSSH PRIVATE KEY-----")); // leak-check: allow (fake key)
        assert!(!f.looks_secret("see ~/.config/myapp/staging_api_key"));
    }

    #[test]
    fn known_values_are_refused() {
        let d = std::env::temp_dir().join(format!("fh-filter-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("k"), "plainvalue-1234567890\n").unwrap();
        let f = SecretFilter::new(vec![d.clone()]);
        assert!(f.looks_secret("leak plainvalue-1234567890 here"));
        assert!(!f.looks_secret("nothing here"));
        std::fs::remove_dir_all(d).unwrap();
    }
}
