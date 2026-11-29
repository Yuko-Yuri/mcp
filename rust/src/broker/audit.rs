//! Audit receipts: one JSON line per decision the broker makes, in `<root>/broker/audit.jsonl`.
//!
//! Each receipt carries the hash of the one before it (`prev`) and its own (`hash`, BLAKE3 over
//! `prev` and the receipt's canonical body), so a line edited, dropped or reordered breaks the
//! chain at that line and [`verify`] says where. Every text field passes through `redact` before
//! it is written: a receipt names what was asked and what was decided, never a credential.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Write;

use super::manifest::canonical;
use super::state::{now, Lock, Paths};
use hanzo_actions::redact::redact;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Receipt {
    pub seq: u64,
    pub at: String,
    /// `install`, `reject`, `request`, `approve`, `deny`, `revoke`, `call`, `connect`, `refresh`, `mode`, ...
    pub kind: String,
    pub agent: String,
    /// What it was about: a listing, `listing/tool`, a provider, a request id.
    pub subject: String,
    /// HIP-1335 permissions the decision was about.
    pub permissions: Vec<String>,
    /// `ok`, `denied` or `error`.
    pub outcome: String,
    pub reason: String,
    pub prev: String,
    pub hash: String,
}

/// What a caller says happened; [`append`] numbers, dates, redacts and chains it.
pub struct Event<'a> {
    pub kind: &'a str,
    pub agent: &'a str,
    pub subject: &'a str,
    pub permissions: &'a [String],
    pub outcome: &'a str,
    pub reason: &'a str,
}

fn body_hash(prev: &str, r: &Receipt) -> String {
    let mut v = serde_json::to_value(r).unwrap_or(Value::Null);
    if let Value::Object(m) = &mut v {
        m.remove("hash");
    }
    let mut h = blake3::Hasher::new();
    h.update(prev.as_bytes());
    h.update(canonical(&v).as_bytes());
    h.finalize().to_hex().to_string()
}

fn last(paths: &Paths) -> std::io::Result<Option<Receipt>> {
    let text = match std::fs::read_to_string(paths.audit()) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    match text.lines().rev().find(|l| !l.trim().is_empty()) {
        Some(line) => serde_json::from_str(line)
            .map(Some)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("audit tail: {e}"))),
        None => Ok(None),
    }
}

/// Appends a receipt for `event`. The caller holds the broker lock, which `_held` proves.
pub fn append(paths: &Paths, _held: &Lock, event: Event<'_>) -> std::io::Result<Receipt> {
    let tail = last(paths)?;
    let (seq, prev) = match &tail {
        Some(r) => (r.seq + 1, r.hash.clone()),
        None => (1, GENESIS.to_string()),
    };
    let mut r = Receipt {
        seq,
        at: now(),
        kind: redact(event.kind),
        agent: redact(event.agent),
        subject: redact(event.subject),
        permissions: event.permissions.iter().map(|s| redact(s)).collect(),
        outcome: redact(event.outcome),
        reason: redact(event.reason),
        prev: prev.clone(),
        hash: String::new(),
    };
    r.hash = body_hash(&prev, &r);
    std::fs::create_dir_all(paths.broker())?;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(paths.audit())?;
    let mut line = serde_json::to_vec(&r).map_err(std::io::Error::other)?;
    line.push(b'\n');
    f.write_all(&line)?;
    f.sync_data()?;
    Ok(r)
}

/// Reads the chain back. `Err((seq, why))` names the first receipt that does not hold.
pub fn verify(paths: &Paths) -> Result<Vec<Receipt>, (u64, String)> {
    let text = match std::fs::read_to_string(paths.audit()) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err((0, e.to_string())),
    };
    let mut out = Vec::new();
    let mut prev = GENESIS.to_string();
    let mut want_seq = 1u64;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let r: Receipt = serde_json::from_str(line).map_err(|e| (want_seq, format!("not a receipt: {e}")))?;
        if r.seq != want_seq {
            return Err((want_seq, format!("expected receipt {want_seq}, found {}", r.seq)));
        }
        if r.prev != prev {
            return Err((r.seq, "prev does not match the receipt before it".into()));
        }
        if body_hash(&prev, &r) != r.hash {
            return Err((r.seq, "hash does not match the receipt's contents".into()));
        }
        prev = r.hash.clone();
        want_seq += 1;
        out.push(r);
    }
    Ok(out)
}
