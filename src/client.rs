//! A blocking client: the CLI and the bench use it. One connection, logged in as one agent.

use crate::msg::{Envelope, body_hash, wire};
use crate::server::AUTH_CONTEXT;
use crate::util::{hex, iso, now_unix, random, unhex};
use ed25519_dalek::{Signer, SigningKey};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// The socket itself, kept to set read timeouts.
enum Raw {
    Unix(UnixStream),
    Tcp(TcpStream),
}

pub struct Client {
    raw: Raw,
    r: BufReader<Box<dyn Read + Send>>,
    w: Box<dyn Write + Send>,
    pub agent: String,
    key: SigningKey,
}

#[derive(Debug)]
pub enum Reply {
    Ok(String),
    Data(String),
    Err(String, String),
}

fn proto(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

impl Client {
    /// `target` is a socket path, or `tcp:host:port`.
    pub fn connect(target: &str, agent: &str, key: SigningKey) -> io::Result<Client> {
        let (raw, r, w): (Raw, Box<dyn Read + Send>, Box<dyn Write + Send>) =
            match target.strip_prefix("tcp:") {
                Some(addr) => {
                    let s = TcpStream::connect(addr)?;
                    s.set_nodelay(true)?;
                    (Raw::Tcp(s.try_clone()?), Box::new(s.try_clone()?), Box::new(s))
                }
                None => {
                    let s = UnixStream::connect(Path::new(target)).map_err(|e| {
                        io::Error::new(e.kind(), format!("cannot reach the daemon at {target}: {e}"))
                    })?;
                    (Raw::Unix(s.try_clone()?), Box::new(s.try_clone()?), Box::new(s))
                }
            };
        let mut c = Client { raw, r: BufReader::new(r), w, agent: agent.to_string(), key };
        let greet = c.line()?;
        let ch = greet
            .strip_prefix("FLAGHOIST 1 ")
            .and_then(|h| unhex(h.trim()))
            .ok_or_else(|| proto("not a flaghoist daemon"))?;
        let mut m = AUTH_CONTEXT.to_vec();
        m.extend_from_slice(&ch);
        let sig = hex(&c.key.sign(&m).to_bytes());
        match c.call(format!("AUTH {agent} {sig}\n").as_bytes())? {
            Reply::Ok(_) => Ok(c),
            Reply::Err(code, msg) => {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{code}: {msg}")))
            }
            Reply::Data(_) => Err(proto("unexpected reply to AUTH")),
        }
    }

    /// Reads give up after `d` (None: wait forever). For a bounded wait on a WATCH stream.
    pub fn set_read_timeout(&self, d: Option<std::time::Duration>) -> io::Result<()> {
        match &self.raw {
            Raw::Unix(s) => s.set_read_timeout(d),
            Raw::Tcp(s) => s.set_read_timeout(d),
        }
    }

    /// Send a request without reading the answer (used to start a WATCH).
    pub fn write_raw(&mut self, req: &[u8]) -> io::Result<()> {
        self.w.write_all(req)?;
        self.w.flush()
    }

    pub fn line(&mut self) -> io::Result<String> {
        let mut s = String::new();
        if self.r.read_line(&mut s)? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "daemon closed the connection"));
        }
        Ok(s)
    }

    pub fn call(&mut self, req: &[u8]) -> io::Result<Reply> {
        self.w.write_all(req)?;
        self.w.flush()?;
        let l = self.line()?;
        let l = l.trim_end_matches('\n');
        if let Some(rest) = l.strip_prefix("DATA ") {
            let n: usize = rest.parse().map_err(|_| proto("bad DATA length"))?;
            let mut b = vec![0u8; n];
            self.r.read_exact(&mut b)?;
            return Ok(Reply::Data(String::from_utf8_lossy(&b).into_owned()));
        }
        if let Some(rest) = l.strip_prefix("ERR ") {
            let (c, m) = rest.split_once(' ').unwrap_or((rest, ""));
            return Ok(Reply::Err(c.into(), m.into()));
        }
        if l == "PONG" {
            return Ok(Reply::Ok(l.into()));
        }
        l.strip_prefix("OK").map(|s| Reply::Ok(s.trim().into())).ok_or_else(|| proto(l))
    }

    /// Send one request, then hand every line the daemon sends to `each` until it closes.
    pub fn stream(&mut self, req: &[u8], mut each: impl FnMut(&str)) -> io::Result<()> {
        self.w.write_all(req)?;
        self.w.flush()?;
        loop {
            let mut l = String::new();
            if self.r.read_line(&mut l)? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "daemon closed the stream"));
            }
            each(&l);
        }
    }

    pub fn envelope(&self, to: &str, subject: &str, reply_to: &str, idem: &str, body: &str) -> Envelope {
        let mut mentions = crate::msg::mentions_in(subject);
        for m in crate::msg::mentions_in(body) {
            if !mentions.contains(&m) {
                mentions.push(m);
            }
        }
        Envelope {
            v: 2,
            mentions: mentions.join(","),
            from: self.agent.clone(),
            to: to.into(),
            subject: subject.into(),
            reply_to: reply_to.into(),
            created: iso(now_unix()),
            nonce: hex(&random::<16>()),
            idem: idem.into(),
            body_hash: body_hash(body),
            ..Default::default()
        }
    }

    /// Send with the v2 fields set by `edit` (kind, auth, scope, grantee, expires, blocked_by).
    pub fn send_ext(
        &mut self,
        to: &str,
        subject: &str,
        reply_to: &str,
        idem: &str,
        body: &str,
        edit: impl FnOnce(&mut Envelope),
    ) -> io::Result<Reply> {
        let mut env = self.envelope(to, subject, reply_to, idem, body);
        edit(&mut env);
        let sig = env.sign(&self.key);
        self.send_env(&env, &sig, body)
    }

    pub fn send_env(&mut self, env: &Envelope, sig: &str, body: &str) -> io::Result<Reply> {
        let w = wire(env, sig, body);
        let mut req = format!("SEND {}\n", w.len()).into_bytes();
        req.extend_from_slice(w.as_bytes());
        self.call(&req)
    }

    pub fn send(
        &mut self,
        to: &str,
        subject: &str,
        reply_to: &str,
        idem: &str,
        body: &str,
    ) -> io::Result<Reply> {
        let env = self.envelope(to, subject, reply_to, idem, body);
        let sig = env.sign(&self.key);
        self.send_env(&env, &sig, body)
    }

    pub fn sign(&self, env: &Envelope) -> String {
        env.sign(&self.key)
    }
}
