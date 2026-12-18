//! Agent keys and the roster.
//!
//! Private key: `<keys>/<agent>.key`, mode 0600: the 32-byte Ed25519 seed in hex, or, for a human
//! key, sealed with a passphrase: `fh-sealed-v1 argon2id <m_kib> <t> <p> <salt> <nonce> <ct>`
//! (Argon2id stretches the passphrase into a ChaCha20-Poly1305 key; the agent name is the
//! associated data, so a sealed file cannot be passed off as another agent's). Agents that can
//! read the file still cannot sign with it without the passphrase.
//! Roster: `<data>/roster`, one `<agent> <public key hex>` line per agent, in the order agents were
//! added. The daemon rereads it at every login, so adding an agent needs no restart.

use crate::util::{hex, random, unhex};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use zeroize::Zeroizing;

const SEALED: &str = "fh-sealed-v1";
/// Argon2id cost: 64 MiB, 3 passes. About a quarter of a second per try on the bench machine.
const ARGON_M_KIB: u32 = 65_536;
const ARGON_T: u32 = 3;
pub const MIN_PASSPHRASE: usize = 12;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn stretch(pass: &[u8], salt: &[u8], m: u32, t: u32, p: u32) -> io::Result<Zeroizing<[u8; 32]>> {
    let params = argon2::Params::new(m, t, p, Some(32)).map_err(|e| bad(format!("argon2 params: {e}")))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(pass, salt, out.as_mut()).map_err(|e| bad(format!("argon2: {e}")))?;
    Ok(out)
}

fn aead(key: &[u8; 32]) -> chacha20poly1305::ChaCha20Poly1305 {
    use chacha20poly1305::KeyInit;
    chacha20poly1305::ChaCha20Poly1305::new(key.into())
}

pub fn seal(agent: &str, seed: &[u8; 32], pass: &[u8]) -> io::Result<String> {
    use chacha20poly1305::aead::{Aead, Payload};
    let salt: [u8; 16] = random();
    let nonce: [u8; 12] = random();
    let k = stretch(pass, &salt, ARGON_M_KIB, ARGON_T, 1)?;
    let ct = aead(&k)
        .encrypt((&nonce).into(), Payload { msg: seed, aad: agent.as_bytes() })
        .map_err(|_| bad("seal failed"))?;
    Ok(format!("{SEALED} argon2id {ARGON_M_KIB} {ARGON_T} 1 {} {} {}", hex(&salt), hex(&nonce), hex(&ct)))
}

fn unseal(agent: &str, line: &str, pass: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    use chacha20poly1305::aead::{Aead, Payload};
    let f: Vec<&str> = line.split_whitespace().collect();
    let [SEALED, "argon2id", m, t, p, salt, nonce, ct] = f[..] else { return Err(bad("unknown key format")) };
    let num = |x: &str| x.parse::<u32>().map_err(|_| bad("bad key file"));
    let (salt, nonce, ct) = (
        unhex(salt).ok_or_else(|| bad("bad key file"))?,
        unhex(nonce).filter(|n| n.len() == 12).ok_or_else(|| bad("bad key file"))?,
        unhex(ct).ok_or_else(|| bad("bad key file"))?,
    );
    let k = stretch(pass, &salt, num(m)?, num(t)?, num(p)?)?;
    let seed = Zeroizing::new(
        aead(&k).decrypt(nonce.as_slice().into(), Payload { msg: &ct, aad: agent.as_bytes() }).map_err(
            |_| io::Error::new(io::ErrorKind::PermissionDenied, format!("wrong passphrase for {agent}")),
        )?,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(seed.get(..32).filter(|_| seed.len() == 32).ok_or_else(|| bad("bad key file"))?);
    Ok(out)
}

/// The passphrase: FLAGHOIST_PASSPHRASE if set (tests and scripts; anything that can read the
/// environment can read it), otherwise asked on the terminal without echo.
pub fn passphrase(prompt: &str) -> io::Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("FLAGHOIST_PASSPHRASE") {
        return Ok(Zeroizing::new(p));
    }
    rpassword::prompt_password(prompt).map(Zeroizing::new).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("this key is sealed: run it in your own terminal to type the passphrase ({e})"),
        )
    })
}

pub fn is_sealed(keys: &Path, agent: &str) -> bool {
    std::fs::read_to_string(keys.join(format!("{agent}.key"))).is_ok_and(|t| t.starts_with(SEALED))
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

pub fn load_key(keys: &Path, agent: &str) -> io::Result<SigningKey> {
    let text = std::fs::read_to_string(keys.join(format!("{agent}.key")))
        .map_err(|e| io::Error::new(e.kind(), format!("no key for {agent} in {}: {e}", keys.display())))?;
    let text = Zeroizing::new(text);
    if text.starts_with(SEALED) {
        let pass = passphrase(&format!("passphrase for {agent}: "))?;
        let seed = unseal(agent, text.trim(), pass.as_bytes())?;
        return Ok(SigningKey::from_bytes(&seed));
    }
    let raw = unhex(text.trim()).filter(|b| b.len() == 32).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, format!("key file for {agent} is not 32 hex bytes"))
    })?;
    Ok(SigningKey::from_bytes(&raw.try_into().unwrap()))
}

/// Agents whose roster line ends in ` human`: their keys can mint authority records.
pub fn load_humans(data: &Path) -> std::collections::HashSet<String> {
    let text = std::fs::read_to_string(data.join("roster")).unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 3 && f[2] == "human").then(|| f[0].to_string())
        })
        .collect()
}

pub fn load_roster(data: &Path) -> Vec<(String, VerifyingKey)> {
    let text = std::fs::read_to_string(data.join("roster")).unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (name, pk) = (f.next()?, f.next()?);
            let raw: [u8; 32] = unhex(pk)?.try_into().ok()?;
            Some((name.to_string(), VerifyingKey::from_bytes(&raw).ok()?))
        })
        .collect()
}

/// Make a key for a new agent and add it to the roster. Refuses to replace an existing key.
/// With a passphrase, the key file is sealed (see the top of this file).
pub fn keygen(data: &Path, keys: &Path, agent: &str, human: bool, pass: Option<&[u8]>) -> io::Result<String> {
    if !valid_name(agent) || agent == crate::rules::SYSTEM {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "agent names: a-z 0-9 - _"));
    }
    if load_roster(data).iter().any(|(n, _)| n == agent) {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{agent} is on the roster")));
    }
    std::fs::create_dir_all(keys)?;
    std::fs::create_dir_all(data)?;
    let seed = Zeroizing::new(random::<32>());
    let text = match pass {
        Some(p) => seal(agent, &seed, p)?,
        None => hex(seed.as_ref()),
    };
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(keys.join(format!("{agent}.key")))?;
    writeln!(f, "{text}")?;
    f.sync_all()?;
    let pk = hex(SigningKey::from_bytes(&seed).verifying_key().as_bytes());
    let mut r = std::fs::OpenOptions::new().create(true).append(true).open(data.join("roster"))?;
    writeln!(r, "{agent} {pk}{}", if human { " human" } else { "" })?;
    r.sync_all()?;
    Ok(pk)
}

/// Add an agent whose key lives elsewhere: only its public key comes here. For a human key, so
/// no agent on this machine can sign with it.
pub fn roster_add(data: &Path, agent: &str, pk_hex: &str, human: bool) -> io::Result<()> {
    if !valid_name(agent) || agent == crate::rules::SYSTEM {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "agent names: a-z 0-9 - _"));
    }
    let raw: [u8; 32] = unhex(pk_hex)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "public key: 64 hex characters"))?;
    VerifyingKey::from_bytes(&raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "not an Ed25519 public key"))?;
    if load_roster(data).iter().any(|(n, _)| n == agent) {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{agent} is on the roster")));
    }
    std::fs::create_dir_all(data)?;
    let mut r = std::fs::OpenOptions::new().create(true).append(true).open(data.join("roster"))?;
    writeln!(r, "{agent} {pk_hex}{}", if human { " human" } else { "" })?;
    r.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_round_trip_wrong_passphrase_and_other_name() {
        let seed = [7u8; 32];
        let line = seal("erin", &seed, b"correct horse battery").unwrap();
        assert!(!line.contains(&hex(&seed)));
        assert_eq!(*unseal("erin", &line, b"correct horse battery").unwrap(), seed);
        let e = unseal("erin", &line, b"wrong horse battery!").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(unseal("mallory", &line, b"correct horse battery").is_err(), "bound to the name");
    }
}
