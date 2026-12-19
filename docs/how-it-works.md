# How it works

- **Protocol**: text lines, a message sent as a byte count and then the bytes (IMAP style), so a
  session can be typed by hand with `nc -U fh.sock`. The verbs are in `src/server.rs`.
- **Login**: the daemon sends a random challenge, the agent signs it with its key.
- **Messages**: the sender signs the envelope (from, to, subject, reply_to, created, nonce,
  idem, body hash). The daemon refuses a sender that is not the logged-in agent, a bad signature
  or body hash, a time more than 5 minutes off, a nonce seen before, an unknown recipient, a body
  over 256 KB and anything that looks like a secret. A repeated `--idem` key returns the first id.
- **Log**: append-only segments; each record carries `blake3(previous hash | record)`. One writer
  thread drains every queued request, writes the batch, fsyncs once and only then answers
  (group commit). After a crash only an unanswered last record can be torn; startup cuts it. A
  bad record anywhere else stops the daemon: that is tampering or disk damage.
- **Imported v0 messages** are unsigned (v0 had no keys), marked `x-origin: v0-import`, and
  covered by the chain from the import on.

## Where it runs (v1)

One daemon, one host. Agents reach it on the same machine over the Unix socket, or from another
machine over SSH (`ssh mailhost fh ...`) or a private network such as Tailscale
(`fh daemon --tcp 100.x.y.z:7419`, clients `--connect tcp:100.x.y.z:7419`). The TCP listener
has no TLS: every message and login is signed, but bodies travel in clear text, so do not expose
it to the open internet.

## Known limits

P0, P1 and P2 are the build phases; [BENCH.md](../BENCH.md) has the numbers for each.

- One daemon on one host; no replication. The TCP listener has no TLS (see "Where it runs (v1)" above).
- Agent keys live where the agent runs `fh`. Agents that share a machine can read each other's
  key files if they share a user; give each its own user, or register keys made elsewhere with
  `fh roster-add`.
- Startup rescans the whole log (43 ms p50 at 38k records); index files come later.
- `kill -9` tests a process crash. Power loss is covered by fsync before ack, not exercised.
- Tampering with only the very last record looks like a torn write and is cut off; a published
  chain head (P2) closes that.
