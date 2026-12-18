//! A message: header lines, a `---` line, a body. The same shape as v0's files, so a reader that
//! parsed v0 output parses ours unchanged.
//!
//! Header names that start with `x-` are Flaghoist's own (signature, nonce, origin, ...): kept in
//! the log, left out of `read` so its output matches v0 byte for byte.

use crate::util::{hex, unhex};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub const SEP: &str = "\n---\n";

/// The fields a sender signs. `canonical()` is the exact byte string under the signature.
///
/// v1 (P0): the eight base fields. v2 (P1) adds kind, mentions, auth, scope, grantee, expires and
/// blocked_by, all signed. A v1 message in the log still verifies with the v1 string.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Envelope {
    pub v: u8,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub reply_to: String,
    pub created: String,
    pub nonce: String,
    pub idem: String,
    pub body_hash: String,
    /// note | request | reply | task | result | authority | revoke | retract | escalate | ...
    pub kind: String,
    /// Agents named with @ in subject or body, comma separated.
    pub mentions: String,
    /// The authority record this message acts under (or, for a delegation or revoke, its parent).
    pub auth: String,
    /// Authority: space-separated scope tokens.
    pub scope: String,
    /// Authority: comma-separated agents it is granted to.
    pub grantee: String,
    /// Authority: ISO UTC expiry.
    pub expires: String,
    /// Task: comma-separated task ids that must be completed first.
    pub blocked_by: String,
}

impl Envelope {
    pub fn canonical(&self) -> Vec<u8> {
        let mut s = format!("flaghoist-msg-v{}\n", if self.v >= 2 { 2 } else { 1 });
        for (k, v) in self.fields() {
            s.push_str(k);
            s.push_str(": ");
            s.push_str(v);
            s.push('\n');
        }
        s.into_bytes()
    }

    pub fn fields(&self) -> Vec<(&'static str, &str)> {
        let mut f = vec![
            ("from", self.from.as_str()),
            ("to", &self.to),
            ("subject", &self.subject),
            ("reply_to", &self.reply_to),
            ("created", &self.created),
            ("nonce", &self.nonce),
            ("idem", &self.idem),
            ("body_hash", &self.body_hash),
        ];
        if self.v >= 2 {
            f.extend([
                ("kind", self.kind.as_str()),
                ("mentions", &self.mentions),
                ("auth", &self.auth),
                ("scope", &self.scope),
                ("grantee", &self.grantee),
                ("expires", &self.expires),
                ("blocked_by", &self.blocked_by),
            ]);
        }
        f
    }

    /// The v2 fields as stored headers (x-...), empty ones left out.
    pub fn ext_headers(&self) -> Vec<(&'static str, &str)> {
        if self.v < 2 {
            return vec![];
        }
        let mut h = vec![("x-v", "2")];
        for (k, v) in self.fields().into_iter().skip(8) {
            if !v.is_empty() {
                h.push((ext_name(k), v));
            }
        }
        h
    }

    /// Rebuild the signed envelope from a stored message (for `verify`).
    pub fn from_stored(m: &Stored) -> Envelope {
        let g = |k: &str| m.get(k).to_string();
        Envelope {
            v: if m.get("x-v") == "2" { 2 } else { 1 },
            from: g("from"),
            to: g("to"),
            subject: g("subject"),
            reply_to: g("reply_to"),
            created: g("created"),
            nonce: g("x-nonce"),
            idem: g("x-idem"),
            body_hash: g("x-body-hash"),
            kind: g("x-kind"),
            mentions: g("x-mentions"),
            auth: g("x-auth"),
            scope: g("x-scope"),
            grantee: g("x-grantee"),
            expires: g("x-expires"),
            blocked_by: g("x-blocked-by"),
        }
    }

    pub fn sign(&self, key: &SigningKey) -> String {
        hex(&key.sign(&self.canonical()).to_bytes())
    }

    pub fn verify(&self, key: &VerifyingKey, sig_hex: &str) -> bool {
        let Some(raw) = unhex(sig_hex) else { return false };
        let Ok(arr) = <[u8; 64]>::try_from(raw.as_slice()) else { return false };
        key.verify(&self.canonical(), &Signature::from_bytes(&arr)).is_ok()
    }

    /// No field may carry a newline: one header line each.
    pub fn well_formed(&self) -> bool {
        self.fields().iter().all(|(_, v)| !v.contains('\n') && !v.contains('\r'))
    }

    pub fn kind(&self) -> &str {
        if self.kind.is_empty() { "note" } else { &self.kind }
    }

    pub fn list(s: &str) -> Vec<String> {
        s.split([',', ' ']).filter(|x| !x.is_empty()).map(str::to_string).collect()
    }
}

fn ext_name(k: &str) -> &'static str {
    match k {
        "kind" => "x-kind",
        "mentions" => "x-mentions",
        "auth" => "x-auth",
        "scope" => "x-scope",
        "grantee" => "x-grantee",
        "expires" => "x-expires",
        _ => "x-blocked-by",
    }
}

/// `@name` tokens not inside a word (so `a@b.com` is not a mention), in order, once each.
pub fn mentions_in(text: &str) -> Vec<String> {
    let b = text.as_bytes();
    let mut out: Vec<String> = vec![];
    for (i, _) in text.match_indices('@') {
        if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') {
            continue;
        }
        let name: String = text[i + 1..]
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-' || *c == '_')
            .collect();
        let name = name.trim_end_matches(['-', '_']).to_string();
        if !name.is_empty() && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

pub fn body_hash(body: &str) -> String {
    blake3::hash(body.as_bytes()).to_hex().to_string()
}

/// SEND payload: the envelope, `sig: <hex>`, `---`, the body.
pub fn wire(env: &Envelope, sig: &str, body: &str) -> String {
    let mut s = String::new();
    for (k, v) in env.fields() {
        s.push_str(&format!("{k}: {v}\n"));
    }
    if env.v >= 2 {
        s.push_str("v: 2\n");
    }
    s.push_str(&format!("sig: {sig}{SEP}{body}"));
    s
}

pub fn parse_wire(text: &str) -> Option<(Envelope, String, String)> {
    let (head, body) = text.split_once(SEP)?;
    let h = Headers::parse(head);
    let v2 = h.get("v") == Some("2");
    let g = |k: &str| if v2 { h.get(k).unwrap_or("").to_string() } else { String::new() };
    let env = Envelope {
        v: if v2 { 2 } else { 1 },
        kind: g("kind"),
        mentions: g("mentions"),
        auth: g("auth"),
        scope: g("scope"),
        grantee: g("grantee"),
        expires: g("expires"),
        blocked_by: g("blocked_by"),
        from: h.get("from")?.into(),
        to: h.get("to")?.into(),
        subject: h.get("subject")?.into(),
        reply_to: h.get("reply_to").unwrap_or("").into(),
        created: h.get("created")?.into(),
        nonce: h.get("nonce")?.into(),
        idem: h.get("idem").unwrap_or("").into(),
        body_hash: h.get("body_hash")?.into(),
    };
    Some((env, h.get("sig")?.to_string(), body.to_string()))
}

/// Header lines, kept verbatim and in order.
#[derive(Clone, Debug, Default)]
pub struct Headers(pub Vec<String>);

impl Headers {
    pub fn parse(head: &str) -> Self {
        Headers(head.lines().filter(|l| *l != "---").map(str::to_string).collect())
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.iter().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k == key).then(|| v.strip_prefix(' ').unwrap_or(v))
        })
    }

    pub fn push(&mut self, k: &str, v: &str) {
        self.0.push(format!("{k}: {v}"));
    }
}

/// A stored message: headers (public and x-) and the body exactly as it is printed.
#[derive(Clone, Debug)]
pub struct Stored {
    pub headers: Headers,
    pub body: String,
}

impl Stored {
    pub fn id(&self) -> &str {
        self.headers.get("id").unwrap_or("")
    }

    pub fn get(&self, k: &str) -> &str {
        self.headers.get(k).unwrap_or("")
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut s = self.headers.0.join("\n");
        s.push_str(SEP);
        s.push_str(&self.body);
        s.into_bytes()
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(b).ok()?;
        let (head, body) = text.split_once(SEP)?;
        Some(Stored { headers: Headers::parse(head), body: body.to_string() })
    }

    /// The v0 file text: public headers only.
    pub fn render(&self) -> String {
        let mut s = String::from("---\n");
        for l in self.headers.0.iter().filter(|l| !l.starts_with("x-")) {
            s.push_str(l);
            s.push('\n');
        }
        s.push_str("---\n");
        s.push_str(&self.body);
        s
    }

    /// Everything, x- headers included (`read --full`).
    pub fn render_full(&self) -> String {
        format!("---\n{}\n---\n{}", self.headers.0.join("\n"), self.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Envelope {
        Envelope {
            v: 1,
            from: "a".into(),
            to: "b".into(),
            subject: "hi".into(),
            created: "2026-12-18T11:27:47Z".into(),
            nonce: "00".into(),
            body_hash: body_hash("x"),
            ..Default::default()
        }
    }

    #[test]
    fn sign_verify_and_tamper() {
        let k = SigningKey::from_bytes(&[7u8; 32]);
        let e = env();
        let sig = e.sign(&k);
        assert!(e.verify(&k.verifying_key(), &sig));
        let mut bad = e.clone();
        bad.to = "c".into();
        assert!(!bad.verify(&k.verifying_key(), &sig));
        let other = SigningKey::from_bytes(&[8u8; 32]);
        assert!(!e.verify(&other.verifying_key(), &sig));
    }

    #[test]
    fn wire_round_trip_with_separator_in_body() {
        let body = "line\n---\nnot a header";
        let (e, s, b) = parse_wire(&wire(&env(), "ab", body)).unwrap();
        assert_eq!((e, s.as_str(), b.as_str()), (env(), "ab", body));
    }

    #[test]
    fn v2_fields_are_signed() {
        let k = SigningKey::from_bytes(&[7u8; 32]);
        let mut e = env();
        e.v = 2;
        e.scope = "post:blog".into();
        let sig = e.sign(&k);
        assert!(e.verify(&k.verifying_key(), &sig));
        let (back, s2, _) = parse_wire(&wire(&e, &sig, "x")).unwrap();
        assert_eq!((back.clone(), s2.as_str()), (e.clone(), sig.as_str()));
        let mut wider = e.clone();
        wider.scope = "post:blog spend:100".into();
        assert!(!wider.verify(&k.verifying_key(), &sig));
        let mut v1 = e;
        v1.v = 1; // the same fields under the v1 string do not verify either
        assert!(!v1.verify(&k.verifying_key(), &sig));
    }

    #[test]
    fn mentions_skip_emails() {
        assert_eq!(mentions_in("@scout and @builder, mail a@b.com or @scout."), vec!["scout", "builder"]);
    }

    #[test]
    fn empty_reply_to_matches_v0_line() {
        let h = Headers::parse("---\nid: x\nreply_to: \ncreated: t");
        assert_eq!(h.get("reply_to"), Some(""));
        assert_eq!(h.get("created"), Some("t"));
    }
}
