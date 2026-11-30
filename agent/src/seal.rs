// History seals: forward-secure checkpoints over the event chain
// ----------------------------------------------------------------------------
// The event chain (store.rs) is hash-linked but keyed by nothing, so anything
// that can write the database as you can also recompute every hash after an
// edit, and /api/chain/verify would still say ok. Seals close that gap for
// everything written before such an attacker arrived.
//
// Every SEAL_SECS the agent signs a seal: (epoch, time, the last event id, that
// event's hash, and the public key of the NEXT seal's key). It then replaces
// the key it signed with by the next one, in the same database transaction, so
// the old key no longer exists anywhere the agent wrote it. Each key signs
// exactly one seal.
//
// So an attacker who arrives later holds only the current key. They can write
// what they like into the current epoch (the events since the last seal), but
// changing, inserting or removing anything an earlier seal covers needs a key
// that was already thrown away. This is the forward-secure audit log of
// Bellare and Yee (1997) and Schneier and Kelsey (1998), with Ed25519 for the
// one signature each key makes; nothing here is a new construction.
//
// What it rests on, stated plainly:
//   * Erasure. A replaced key must really be gone. SQLite's secure_delete
//     zeroes freed pages, and the write-ahead log is truncated after each seal,
//     but an SSD can keep old copies of a block where no program can reach
//     them. Someone who images the disk with forensic tools may recover them.
//   * The fingerprint being kept somewhere else. The first seal (the genesis)
//     names the first key; its fingerprint is what a verifier starts from. An
//     attacker can delete every seal and start a new history with a new
//     fingerprint. Only a fingerprint you saved off this computer (or that ntfy
//     pushed to your phone) shows that happened.
//   * Ed25519 and SHA-256. A large quantum computer breaks Ed25519 and would
//     let someone forge seals; SHA-256 holds. Each key signs once, so a
//     hash-based one-time signature (Lamport, Winternitz) could replace Ed25519
//     and leave seals resting on SHA-256 alone. Not done yet.
//   * The current epoch is not protected. Events since the last seal can be
//     rewritten by whoever holds the current key; that is up to SEAL_SECS of
//     history plus whatever hasn't been sealed yet.
//
// If a seal can't be made (the key won't unseal, or the chain is now shorter
// than the last seal says it was), sealing stops and an alert is recorded. It
// never starts a fresh history by itself: that would quietly hide the break.

use crate::store::{now_event, ChainStatus, Store};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const SEAL_SECS: u64 = 600; // 10 min

const DOMAIN_SEAL: &[u8] = b"bastion seal v1";
const DOMAIN_GENESIS: &[u8] = b"bastion seal genesis v1";

pub const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS seals (
        epoch INTEGER PRIMARY KEY,
        sealed_at TEXT NOT NULL,
        upto_id INTEGER NOT NULL,
        head TEXT NOT NULL,
        next_pubkey TEXT NOT NULL,
        sig TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS seal_key (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        epoch INTEGER NOT NULL,
        sealed_key BLOB NOT NULL
    );";

/// One seal. Epoch 0 is the genesis: unsigned, it names the first key and
/// fixes the history that existed when sealing began.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SealRow {
    pub epoch: i64,
    pub sealed_at: String,
    pub upto_id: i64,
    pub head: String,
    pub next_pubkey: String,
    pub sig: String,
}

/// How a seal key is protected at rest: DPAPI on Windows. Tests use plain bytes.
pub struct KeyWrap {
    pub seal: fn(&[u8]) -> Result<Vec<u8>>,
    pub unseal: fn(&[u8]) -> Result<Vec<u8>>,
}

pub const DPAPI: KeyWrap = KeyWrap { seal: crate::dpapi::seal, unseal: crate::dpapi::unseal };

#[derive(Debug, PartialEq)]
pub enum Step {
    Genesis { fingerprint: String },
    Sealed { epoch: i64, upto_id: i64 },
    NothingNew,
}

fn put(m: &mut Vec<u8>, field: &[u8]) {
    m.extend_from_slice(&(field.len() as u64).to_le_bytes());
    m.extend_from_slice(field);
}

fn pubkey_bytes(hex_key: &str) -> Result<[u8; 32]> {
    hex::decode(hex_key)
        .ok()
        .and_then(|b| b.try_into().ok())
        .context("a seal's public key isn't 32 bytes of hex")
}

/// The exact bytes a seal's key signs. Every field is length-prefixed, after
/// a label that says what the bytes are for, so a seal can't be read as
/// anything else and no two different seals encode the same.
pub fn seal_message(row: &SealRow) -> Result<Vec<u8>> {
    let next = pubkey_bytes(&row.next_pubkey)?;
    let mut m = Vec::new();
    put(&mut m, DOMAIN_SEAL);
    put(&mut m, &row.epoch.to_le_bytes());
    put(&mut m, row.sealed_at.as_bytes());
    put(&mut m, &row.upto_id.to_le_bytes());
    put(&mut m, row.head.as_bytes());
    put(&mut m, &next);
    Ok(m)
}

/// The fingerprint of a history: SHA-256 over the genesis seal. Save it
/// somewhere off this computer; a verifier starts from it.
pub fn fingerprint(genesis: &SealRow) -> String {
    let mut m = Vec::new();
    put(&mut m, DOMAIN_GENESIS);
    put(&mut m, genesis.sealed_at.as_bytes());
    put(&mut m, &genesis.upto_id.to_le_bytes());
    put(&mut m, genesis.head.as_bytes());
    put(&mut m, genesis.next_pubkey.as_bytes());
    hex::encode(Sha256::digest(m))
}

/// The fingerprint grouped for reading aloud or writing down: the first 80
/// bits, which is still far beyond guessing (a match by chance is 1 in 2^80).
pub fn short_fingerprint(fp: &str) -> String {
    fp.chars()
        .take(20)
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

fn tip(conn: &Connection) -> Result<(i64, String)> {
    Ok(conn
        .query_row("SELECT id, hash FROM events ORDER BY id DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?
        .unwrap_or((0, String::new())))
}

fn insert_row(conn: &Connection, r: &SealRow) -> Result<()> {
    conn.execute(
        "INSERT INTO seals(epoch, sealed_at, upto_id, head, next_pubkey, sig) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![r.epoch, r.sealed_at, r.upto_id, r.head, r.next_pubkey, r.sig],
    )?;
    Ok(())
}

pub fn rows(conn: &Connection) -> Result<Vec<SealRow>> {
    let mut stmt = conn.prepare("SELECT epoch, sealed_at, upto_id, head, next_pubkey, sig FROM seals ORDER BY epoch ASC")?;
    let rows = stmt.query_map([], |r| {
        Ok(SealRow {
            epoch: r.get(0)?,
            sealed_at: r.get(1)?,
            upto_id: r.get(2)?,
            head: r.get(3)?,
            next_pubkey: r.get(4)?,
            sig: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn unwrap_key(wrap: &KeyWrap, sealed: &[u8]) -> Result<SigningKey> {
    let plain = Zeroizing::new((wrap.unseal)(sealed).context("the seal key couldn't be unsealed")?);
    let bytes: Zeroizing<[u8; 32]> =
        Zeroizing::new(plain.as_slice().try_into().context("the seal key isn't 32 bytes")?);
    Ok(SigningKey::from_bytes(&bytes))
}

fn wrap_key(wrap: &KeyWrap, key: &SigningKey) -> Result<Vec<u8>> {
    let bytes = Zeroizing::new(key.to_bytes());
    (wrap.seal)(bytes.as_slice()).context("the seal key couldn't be sealed")
}

/// Make the next seal (or the genesis, the first time). One transaction:
/// the seal is written and its key replaced together, or neither is.
pub fn step(conn: &mut Connection, wrap: &KeyWrap, now: &str) -> Result<Step> {
    let tx = conn.transaction()?;
    let (tip_id, tip_hash) = tip(&tx)?;
    let key_row: Option<(i64, Vec<u8>)> = tx
        .query_row("SELECT epoch, sealed_key FROM seal_key WHERE id = 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let last: Option<SealRow> = tx
        .query_row(
            "SELECT epoch, sealed_at, upto_id, head, next_pubkey, sig FROM seals ORDER BY epoch DESC LIMIT 1",
            [],
            |r| {
                Ok(SealRow {
                    epoch: r.get(0)?,
                    sealed_at: r.get(1)?,
                    upto_id: r.get(2)?,
                    head: r.get(3)?,
                    next_pubkey: r.get(4)?,
                    sig: r.get(5)?,
                })
            },
        )
        .optional()?;

    let out = match (key_row, last) {
        (None, None) => {
            let next = SigningKey::generate(&mut OsRng);
            let genesis = SealRow {
                epoch: 0,
                sealed_at: now.to_string(),
                upto_id: tip_id,
                head: tip_hash,
                next_pubkey: hex::encode(next.verifying_key().as_bytes()),
                sig: String::new(),
            };
            insert_row(&tx, &genesis)?;
            tx.execute(
                "INSERT INTO seal_key(id, epoch, sealed_key) VALUES (1, 1, ?1)",
                params![wrap_key(wrap, &next)?],
            )?;
            Step::Genesis { fingerprint: fingerprint(&genesis) }
        }
        (None, Some(_)) => bail!("the seal key is missing but seals exist; sealing has stopped"),
        (Some(_), None) => bail!("a seal key exists but no seals do; sealing has stopped"),
        (Some((epoch, sealed)), Some(last)) => {
            if epoch != last.epoch + 1 {
                bail!("the seal key is for epoch {epoch} but the last seal is epoch {}", last.epoch);
            }
            if tip_id < last.upto_id {
                bail!(
                    "the event chain ends at {tip_id} but seal {} covers up to {}: sealed events were removed",
                    last.epoch,
                    last.upto_id
                );
            }
            if tip_id == last.upto_id {
                return Ok(Step::NothingNew);
            }
            let key = unwrap_key(wrap, &sealed)?;
            if hex::encode(key.verifying_key().as_bytes()) != last.next_pubkey {
                bail!("the seal key isn't the one seal {} named", last.epoch);
            }
            let next = SigningKey::generate(&mut OsRng);
            let mut row = SealRow {
                epoch,
                sealed_at: now.to_string(),
                upto_id: tip_id,
                head: tip_hash,
                next_pubkey: hex::encode(next.verifying_key().as_bytes()),
                sig: String::new(),
            };
            row.sig = hex::encode(key.sign(&seal_message(&row)?).to_bytes());
            insert_row(&tx, &row)?;
            tx.execute(
                "UPDATE seal_key SET epoch = ?1, sealed_key = ?2 WHERE id = 1",
                params![epoch + 1, wrap_key(wrap, &next)?],
            )?;
            Step::Sealed { epoch, upto_id: tip_id }
        }
    };
    tx.commit()?;
    // Move the page that held the replaced key out of the write-ahead log and
    // into the main file, where secure_delete has zeroed it.
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    Ok(out)
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SealStatus {
    /// Whether sealing has begun (a genesis exists).
    pub started: bool,
    /// Every seal verified, and the chain is intact through what they cover.
    pub ok: bool,
    pub fingerprint: Option<String>,
    pub fingerprint_short: Option<String>,
    /// Signed seals that verified.
    pub epochs: i64,
    /// The last event id covered by a seal that verified (or the genesis).
    pub sealed_through: i64,
    pub broken_at_epoch: Option<i64>,
    pub problem: Option<String>,
}

/// Signatures already checked and found good, by SHA-256 of (public key,
/// message, signature). The console asks for verification every few seconds;
/// without this, each ask would recheck every seal ever made. Any change to a
/// seal changes its message or signature, so a changed seal is never found
/// here and is always checked afresh.
fn verified_cache() -> &'static Mutex<HashSet<[u8; 32]>> {
    static CACHE: OnceLock<Mutex<HashSet<[u8; 32]>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashSet::new()))
}

/// The key is passed as its 32 bytes: decoding them to a curve point costs
/// more than everything else here, so it's done only when the cache misses.
fn verify_sig(cache: &mut HashSet<[u8; 32]>, key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut h = Sha256::new();
    put_digest(&mut h, key);
    put_digest(&mut h, msg);
    put_digest(&mut h, sig);
    let id: [u8; 32] = h.finalize().into();
    if cache.contains(&id) {
        return true;
    }
    let ok = VerifyingKey::from_bytes(key)
        .map(|k| k.verify_strict(msg, &Signature::from_bytes(sig)).is_ok())
        .unwrap_or(false);
    if ok {
        cache.insert(id);
    }
    ok
}

fn put_digest(h: &mut Sha256, field: &[u8]) {
    h.update((field.len() as u64).to_le_bytes());
    h.update(field);
}

/// Check every seal against the one before, starting from the genesis.
/// `hash_of(id)` gives the stored hash of event `id` (None if there isn't one).
pub fn verify(rows: &[SealRow], hash_of: impl Fn(i64) -> Option<String>) -> SealStatus {
    let mut st = SealStatus {
        started: !rows.is_empty(),
        ok: true,
        fingerprint: None,
        fingerprint_short: None,
        epochs: 0,
        sealed_through: 0,
        broken_at_epoch: None,
        problem: None,
    };
    let Some(genesis) = rows.first() else { return st };
    let fp = fingerprint(genesis);
    st.fingerprint_short = Some(short_fingerprint(&fp));
    st.fingerprint = Some(fp);

    let head_matches = |r: &SealRow| -> bool {
        if r.upto_id == 0 {
            r.head.is_empty()
        } else {
            hash_of(r.upto_id).as_deref() == Some(r.head.as_str())
        }
    };
    let fail = |st: &mut SealStatus, epoch: i64, why: String| {
        st.ok = false;
        st.broken_at_epoch = Some(epoch);
        st.problem = Some(why);
    };

    if genesis.epoch != 0 || !genesis.sig.is_empty() {
        fail(&mut st, genesis.epoch, "the first seal isn't a genesis".into());
        return st;
    }
    if !head_matches(genesis) {
        fail(&mut st, 0, format!("event {} isn't the event the genesis fixed", genesis.upto_id));
        return st;
    }
    let mut key = match pubkey_bytes(&genesis.next_pubkey) {
        Ok(k) => k,
        Err(e) => {
            fail(&mut st, 0, e.to_string());
            return st;
        }
    };
    st.sealed_through = genesis.upto_id;
    let mut prev = genesis;
    let mut cache = verified_cache().lock().unwrap();

    for r in &rows[1..] {
        if r.epoch != prev.epoch + 1 {
            fail(&mut st, prev.epoch + 1, format!("seal {} is missing", prev.epoch + 1));
            return st;
        }
        let signed = match seal_message(r) {
            Ok(m) => m,
            Err(e) => {
                fail(&mut st, r.epoch, e.to_string());
                return st;
            }
        };
        let sig = hex::decode(&r.sig).ok().and_then(|b| <[u8; 64]>::try_from(b).ok());
        let Some(sig) = sig else {
            fail(&mut st, r.epoch, format!("seal {} has no valid signature", r.epoch));
            return st;
        };
        if !verify_sig(&mut cache, &key, &signed, &sig) {
            fail(&mut st, r.epoch, format!("seal {} wasn't signed by the key seal {} named", r.epoch, prev.epoch));
            return st;
        }
        if r.upto_id < prev.upto_id {
            fail(&mut st, r.epoch, format!("seal {} covers less than seal {}", r.epoch, prev.epoch));
            return st;
        }
        if !head_matches(r) {
            fail(&mut st, r.epoch, format!("event {} isn't the event seal {} covered", r.upto_id, r.epoch));
            return st;
        }
        key = pubkey_bytes(&r.next_pubkey).expect("checked by seal_message");
        st.epochs += 1;
        st.sealed_through = r.upto_id;
        prev = r;
    }
    st
}

/// The chain's own check (unchanged fields, for the console) and the seals'.
#[derive(Debug, Clone, Serialize)]
pub struct HistoryStatus {
    #[serde(flatten)]
    pub chain: ChainStatus,
    pub seal: SealStatus,
    /// When this check ran (the console's view can be up to CHECK_EVERY old).
    pub checked_at: String,
}

/// Seals and chain together: sealed history is intact only if every seal
/// verifies AND the chain recomputes cleanly through the last sealed event.
/// (A seal compares stored hashes; an event whose text was changed but whose
/// stored hash wasn't is caught by the chain's recomputation.)
pub fn combine(chain: ChainStatus, mut seal: SealStatus) -> HistoryStatus {
    if let Some(b) = chain.broken_at {
        if seal.started && b <= seal.sealed_through && seal.ok {
            seal.ok = false;
            seal.problem = Some(format!("event {b} is inside sealed history and doesn't match its hash"));
        }
    }
    HistoryStatus { chain, seal, checked_at: Utc::now().to_rfc3339() }
}

pub fn verify_history(store: &Store) -> Result<HistoryStatus> {
    let rows = store.with_conn(|c| rows(c))?;
    let wanted: HashSet<i64> = rows.iter().map(|r| r.upto_id).collect();
    let (chain, heads) = store.verify_chain_with_heads(&wanted)?;
    let seal = verify(&rows, |id| heads.get(&id).cloned());
    Ok(combine(chain, seal))
}

/// How often the console's view of history is checked in full. The console
/// asks every few seconds; a full check reads every event and every seal, and
/// after a year of history takes about 0.3 s even with signatures cached, so
/// it runs at most this often and the answer between is the last one. A change
/// to history shows in the console within this long.
pub const CHECK_EVERY: Duration = Duration::from_secs(30);

pub fn verify_history_recent(store: &Store) -> Result<HistoryStatus> {
    static LAST: OnceLock<Mutex<Option<(Instant, HistoryStatus)>>> = OnceLock::new();
    // Held while checking, so requests that arrive together share one check.
    let mut last = LAST.get_or_init(|| Mutex::new(None)).lock().unwrap();
    if let Some((at, st)) = last.as_ref() {
        if at.elapsed() < CHECK_EVERY {
            return Ok(st.clone());
        }
    }
    let st = verify_history(store)?;
    *last = Some((Instant::now(), st.clone()));
    Ok(st)
}

/// The fingerprint of this machine's history, once sealing has begun.
pub fn current_fingerprint(store: &Store) -> Option<String> {
    store
        .with_conn(|c| Ok(rows(c)?.first().map(fingerprint)))
        .ok()
        .flatten()
}

pub async fn run(store: Arc<Store>) {
    loop {
        let now = Utc::now().to_rfc3339();
        match store.with_conn(|c| step(c, &DPAPI, &now)) {
            Ok(Step::Genesis { fingerprint }) => {
                let _ = store.insert_event(&now_event(
                    "seal",
                    "info",
                    "seal_genesis",
                    format!(
                        "History sealing started. Fingerprint {}: keep it somewhere off this computer.",
                        short_fingerprint(&fingerprint)
                    ),
                    serde_json::json!({ "fingerprint": fingerprint }),
                ));
            }
            Ok(_) => {}
            Err(e) => {
                let why = format!("{e:#}");
                tracing::warn!("seal: {why}");
                if store.mark_seen("seal_stopped", &why).unwrap_or(false) {
                    let _ = store.insert_event(&now_event(
                        "seal",
                        "alert",
                        "seal_stopped",
                        "History sealing stopped: new events aren't being sealed".into(),
                        serde_json::json!({ "reason": why }),
                    ));
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(SEAL_SECS)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn plain_seal(b: &[u8]) -> Result<Vec<u8>> {
        Ok(b.to_vec())
    }
    fn plain_unseal(b: &[u8]) -> Result<Vec<u8>> {
        Ok(b.to_vec())
    }
    const PLAIN: KeyWrap = KeyWrap { seal: plain_seal, unseal: plain_unseal };

    struct TempDb(PathBuf);
    impl Drop for TempDb {
        fn drop(&mut self) {
            for ext in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{ext}", self.0.display()));
            }
        }
    }

    fn store() -> (Store, TempDb) {
        let name = format!("bastion-seal-test-{}.db", hex::encode(crate::crypto::os_random::<8>()));
        let path = std::env::temp_dir().join(name);
        let s = Store::open(&path).unwrap();
        s.init_schema().unwrap();
        (s, TempDb(path))
    }

    fn add(s: &Store, n: usize) {
        for i in 0..n {
            s.insert_event(&now_event("test", "info", "test", format!("event {i}"), serde_json::json!({ "i": i })))
                .unwrap();
        }
    }

    fn seal(s: &Store, now: &str) -> Step {
        s.with_conn(|c| step(c, &PLAIN, now)).unwrap()
    }

    /// The attacker's view: the current key, read the way the agent reads it.
    fn steal_current_key(s: &Store) -> (i64, SigningKey) {
        s.with_conn(|c| {
            let (epoch, sealed): (i64, Vec<u8>) =
                c.query_row("SELECT epoch, sealed_key FROM seal_key WHERE id = 1", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok((epoch, unwrap_key(&PLAIN, &sealed)?))
        })
        .unwrap()
    }

    /// Change an event's text and recompute every hash from there on, as an
    /// attacker who can write the database would.
    fn rewrite_event(s: &Store, id: i64, summary: &str) {
        s.with_conn(|c| {
            c.execute("UPDATE events SET summary = ?1 WHERE id = ?2", params![summary, id])?;
            let mut prev: String = c
                .query_row("SELECT hash FROM events WHERE id < ?1 ORDER BY id DESC LIMIT 1", params![id], |r| r.get(0))
                .optional()?
                .unwrap_or_default();
            let ids: Vec<i64> = {
                let mut st = c.prepare("SELECT id FROM events WHERE id >= ?1 ORDER BY id")?;
                let v = st.query_map(params![id], |r| r.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
                v
            };
            for i in ids {
                let (ts, src, sev, kind, sum, det): (String, String, String, String, String, String) = c.query_row(
                    "SELECT ts, source, severity, kind, summary, details_json FROM events WHERE id = ?1",
                    params![i],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )?;
                let h = crate::store::event_hash(&prev, &ts, &src, &sev, &kind, &sum, &det);
                c.execute("UPDATE events SET prev_hash = ?1, hash = ?2 WHERE id = ?3", params![prev, h, i])?;
                prev = h;
            }
            Ok(())
        })
        .unwrap();
    }

    /// Re-sign every seal from `from_epoch` on with `key` (which must be the
    /// key seal `from_epoch` was signed with), so they cover the rewritten chain.
    fn resign_from(s: &Store, from_epoch: i64, key: SigningKey) {
        s.with_conn(|c| {
            let all = rows(c)?;
            let mut key = key;
            for r in all.iter().filter(|r| r.epoch >= from_epoch) {
                let head: String = c.query_row("SELECT hash FROM events WHERE id = ?1", params![r.upto_id], |x| x.get(0))?;
                let next = SigningKey::generate(&mut OsRng);
                let mut nr = r.clone();
                nr.head = head;
                nr.next_pubkey = hex::encode(next.verifying_key().as_bytes());
                nr.sig = hex::encode(key.sign(&seal_message(&nr)?).to_bytes());
                c.execute(
                    "UPDATE seals SET head = ?1, next_pubkey = ?2, sig = ?3 WHERE epoch = ?4",
                    params![nr.head, nr.next_pubkey, nr.sig, nr.epoch],
                )?;
                key = next;
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn genesis_then_seals_verify() {
        let (s, _t) = store();
        add(&s, 3);
        let g = seal(&s, "2026-11-30T10:00:00Z");
        assert!(matches!(g, Step::Genesis { .. }));
        assert_eq!(seal(&s, "2026-11-30T10:05:00Z"), Step::NothingNew);
        add(&s, 2);
        assert_eq!(seal(&s, "2026-11-30T10:10:00Z"), Step::Sealed { epoch: 1, upto_id: 5 });
        add(&s, 1);
        assert_eq!(seal(&s, "2026-11-30T10:20:00Z"), Step::Sealed { epoch: 2, upto_id: 6 });
        let h = verify_history(&s).unwrap();
        assert!(h.chain.ok && h.seal.ok, "{h:?}");
        assert_eq!((h.seal.epochs, h.seal.sealed_through), (2, 6));
        let Step::Genesis { fingerprint } = g else { unreachable!() };
        assert_eq!(h.seal.fingerprint.as_deref(), Some(fingerprint.as_str()));
        assert_eq!(current_fingerprint(&s).as_deref(), Some(fingerprint.as_str()));
    }

    #[test]
    fn genesis_on_an_empty_chain() {
        let (s, _t) = store();
        assert!(matches!(seal(&s, "2026-11-30T10:00:00Z"), Step::Genesis { .. }));
        add(&s, 1);
        assert_eq!(seal(&s, "2026-11-30T10:10:00Z"), Step::Sealed { epoch: 1, upto_id: 1 });
        assert!(verify_history(&s).unwrap().seal.ok);
    }

    // The drill: hand the attacker the current key and a writable database,
    // and check what survives. KIN-1, stated as a test: what only the current
    // key protected (the open epoch) is lost; everything an earlier seal
    // covered is not.
    #[test]
    fn drill_attacker_with_the_current_key() {
        let (s, _t) = store();
        add(&s, 4);
        seal(&s, "t0"); // genesis over 1..4
        add(&s, 4);
        seal(&s, "t1"); // seal 1 over 5..8
        add(&s, 4);
        seal(&s, "t2"); // seal 2 over 9..12
        add(&s, 2); // 13..14, not sealed yet
        let fp = current_fingerprint(&s).unwrap();
        let (epoch, stolen) = steal_current_key(&s);
        assert_eq!(epoch, 3);

        // 1. Rewriting the open epoch and sealing it with the stolen key passes.
        //    That is the window, and the test says so rather than hide it.
        rewrite_event(&s, 13, "nothing happened here");
        let tip: (i64, String) = s.with_conn(|c| tip(c)).unwrap();
        s.with_conn(|c| {
            let next = SigningKey::generate(&mut OsRng);
            let mut r = SealRow {
                epoch: 3,
                sealed_at: "t3".into(),
                upto_id: tip.0,
                head: tip.1.clone(),
                next_pubkey: hex::encode(next.verifying_key().as_bytes()),
                sig: String::new(),
            };
            r.sig = hex::encode(stolen.sign(&seal_message(&r)?).to_bytes());
            insert_row(c, &r)
        })
        .unwrap();
        let h = verify_history(&s).unwrap();
        assert!(h.seal.ok, "the open epoch is the attacker's: {h:?}");

        // 2. Rewriting a sealed event, recomputing every hash after it, and
        //    re-signing what the stolen key can sign (seal 3): caught at
        //    seal 1, whose key is gone.
        rewrite_event(&s, 6, "nothing happened here either");
        resign_from(&s, 3, stolen.clone());
        let h = verify_history(&s).unwrap();
        assert!(h.chain.ok, "the attacker recomputed the chain");
        assert!(!h.seal.ok);
        assert_eq!(h.seal.broken_at_epoch, Some(1));
        assert_eq!(h.seal.fingerprint.as_deref(), Some(fp.as_str()), "the fingerprint is unchanged");

        // 3. Starting a whole new history passes on its own terms, but its
        //    fingerprint isn't the one that was saved.
        s.with_conn(|c| {
            c.execute_batch("DELETE FROM seals; DELETE FROM seal_key;")?;
            Ok(())
        })
        .unwrap();
        assert!(matches!(seal(&s, "t4"), Step::Genesis { .. }));
        let h = verify_history(&s).unwrap();
        assert!(h.seal.ok);
        assert_ne!(h.seal.fingerprint.as_deref(), Some(fp.as_str()));
    }

    // The planted bug: a key that wasn't thrown away. With seal 1's key kept,
    // the same rewrite as in the drill verifies. The guarantee is erasure.
    #[test]
    fn planted_kept_key_lets_history_be_rewritten() {
        let (s, _t) = store();
        add(&s, 4);
        seal(&s, "t0");
        let (_, kept) = steal_current_key(&s); // the key seal 1 will be signed with
        add(&s, 4);
        seal(&s, "t1");
        add(&s, 4);
        seal(&s, "t2");
        rewrite_event(&s, 6, "rewritten");
        resign_from(&s, 1, kept);
        let h = verify_history(&s).unwrap();
        assert!(h.chain.ok && h.seal.ok, "with an old key kept, history can be rewritten: {h:?}");
    }

    #[test]
    fn edited_text_inside_sealed_history_is_caught() {
        let (s, _t) = store();
        add(&s, 3);
        seal(&s, "t0");
        add(&s, 3);
        seal(&s, "t1");
        // Text changed, stored hash left alone: the seals still match the
        // stored hashes, so it's the chain's recomputation that catches it.
        s.with_conn(|c| {
            c.execute("UPDATE events SET summary = 'x' WHERE id = 5", [])?;
            Ok(())
        })
        .unwrap();
        let h = verify_history(&s).unwrap();
        assert_eq!(h.chain.broken_at, Some(5));
        assert!(!h.seal.ok);
    }

    #[test]
    fn removed_sealed_events_stop_sealing() {
        let (s, _t) = store();
        add(&s, 3);
        seal(&s, "t0");
        add(&s, 3);
        seal(&s, "t1");
        s.with_conn(|c| {
            c.execute("DELETE FROM events WHERE id >= 5", [])?;
            Ok(())
        })
        .unwrap();
        let err = s.with_conn(|c| step(c, &PLAIN, "t2")).unwrap_err();
        assert!(err.to_string().contains("sealed events were removed"), "{err}");
        let h = verify_history(&s).unwrap();
        assert!(!h.seal.ok);
        assert_eq!(h.seal.broken_at_epoch, Some(1));
    }

    #[test]
    fn a_missing_or_reordered_seal_is_caught() {
        let (s, _t) = store();
        for i in 0..4 {
            add(&s, 2);
            seal(&s, &format!("t{i}"));
        }
        s.with_conn(|c| {
            c.execute("DELETE FROM seals WHERE epoch = 2", [])?;
            Ok(())
        })
        .unwrap();
        let h = verify_history(&s).unwrap();
        assert_eq!(h.seal.broken_at_epoch, Some(2));
        assert!(!h.seal.ok);
    }

    #[test]
    fn a_seal_changed_in_any_field_fails() {
        let (s, _t) = store();
        add(&s, 2);
        seal(&s, "t0");
        add(&s, 2);
        seal(&s, "t1");
        add(&s, 2);
        seal(&s, "t2");
        let good = s.with_conn(|c| rows(c)).unwrap();
        let hash_of = |id: i64| s.with_conn(|c| Ok(c.query_row("SELECT hash FROM events WHERE id = ?1", params![id], |r| r.get(0)).ok())).unwrap();
        assert!(verify(&good, hash_of).ok);
        let other_key = hex::encode(SigningKey::generate(&mut OsRng).verifying_key().as_bytes());
        let changes: Vec<Box<dyn Fn(&mut SealRow)>> = vec![
            Box::new(|r| r.sealed_at.push('x')),
            Box::new(|r| r.upto_id -= 1),
            Box::new(|r| r.head = "00".repeat(32)),
            Box::new(move |r| r.next_pubkey = other_key.clone()),
            Box::new(|r| r.sig = "00".repeat(64)),
            Box::new(|r| r.sig.clear()),
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut bad = good.clone();
            change(&mut bad[1]);
            let st = verify(&bad, hash_of);
            assert!(!st.ok, "change {i} to seal 1 passed");
        }
    }

    #[test]
    fn a_key_that_wont_unseal_stops_sealing() {
        fn broken(_: &[u8]) -> Result<Vec<u8>> {
            anyhow::bail!("DPAPI refused")
        }
        let (s, _t) = store();
        add(&s, 1);
        seal(&s, "t0");
        add(&s, 1);
        let wrap = KeyWrap { seal: plain_seal, unseal: broken };
        let err = s.with_conn(|c| step(c, &wrap, "t1")).unwrap_err();
        assert!(format!("{err:#}").contains("couldn't be unsealed"));
        // Nothing was written: the next good attempt seals as epoch 1.
        assert_eq!(seal(&s, "t2"), Step::Sealed { epoch: 1, upto_id: 2 });
    }

    #[test]
    fn the_cache_never_excuses_a_changed_seal() {
        let (s, _t) = store();
        for i in 0..3 {
            add(&s, 1);
            seal(&s, &format!("t{i}"));
        }
        // Verified once, so every good signature is now in the cache.
        assert!(verify_history(&s).unwrap().seal.ok);
        assert!(verify_history(&s).unwrap().seal.ok);
        // Seal 1 signed again over a different time, by a key nobody named.
        let impostor = SigningKey::generate(&mut OsRng);
        s.with_conn(|c| {
            let mut r = rows(c)?.remove(1);
            r.sealed_at = "later".into();
            r.sig = hex::encode(impostor.sign(&seal_message(&r)?).to_bytes());
            c.execute("UPDATE seals SET sealed_at = ?1, sig = ?2 WHERE epoch = 1", params![r.sealed_at, r.sig])?;
            Ok(())
        })
        .unwrap();
        let h = verify_history(&s).unwrap();
        assert!(!h.seal.ok);
        assert_eq!(h.seal.broken_at_epoch, Some(1));
    }

    // A year at the agent's pace: a heartbeat every 5 minutes is ~105,000
    // events, a seal every 10 minutes is 52,560 seals. Times the check the
    // console asks for every few seconds, cold and then with the cache warm.
    // `cargo test --release bench_a_year -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_a_year() {
        let (s, _t) = store();
        let (events, seals) = (105_120i64, 52_560i64);
        s.with_conn(|c| {
            let tx = c.transaction()?;
            let mut prev = String::new();
            for i in 1..=events {
                let ts = format!("2026-01-01T00:00:{i:06}Z");
                let det = format!("{{\"i\":{i}}}");
                let h = crate::store::event_hash(&prev, &ts, "attestation", "info", "attestation_heartbeat", "attest", &det);
                tx.execute(
                    "INSERT INTO events(id, ts, source, severity, kind, summary, details_json, prev_hash, hash) VALUES (?1, ?2, 'attestation', 'info', 'attestation_heartbeat', 'attest', ?3, ?4, ?5)",
                    params![i, ts, det, prev, h],
                )?;
                prev = h;
            }
            let hash_at = |tx: &rusqlite::Transaction, id: i64| -> String {
                tx.query_row("SELECT hash FROM events WHERE id = ?1", params![id], |r| r.get(0)).unwrap()
            };
            let mut key = SigningKey::generate(&mut OsRng);
            insert_row(&tx, &SealRow { epoch: 0, sealed_at: "g".into(), upto_id: 1, head: hash_at(&tx, 1),
                next_pubkey: hex::encode(key.verifying_key().as_bytes()), sig: String::new() })?;
            for e in 1..=seals {
                let next = SigningKey::generate(&mut OsRng);
                let upto = e * 2;
                let mut r = SealRow { epoch: e, sealed_at: format!("t{e}"), upto_id: upto, head: hash_at(&tx, upto),
                    next_pubkey: hex::encode(next.verifying_key().as_bytes()), sig: String::new() };
                r.sig = hex::encode(key.sign(&seal_message(&r)?).to_bytes());
                insert_row(&tx, &r)?;
                key = next;
            }
            tx.commit()?;
            Ok(())
        })
        .unwrap();
        for label in ["cold", "warm", "warm"] {
            let t = std::time::Instant::now();
            let h = verify_history(&s).unwrap();
            assert!(h.chain.ok && h.seal.ok && h.seal.epochs == seals);
            println!("{label}: {:?}", t.elapsed());
        }
        let t = std::time::Instant::now();
        s.verify_chain().unwrap();
        println!("the chain's own walk alone: {:?}", t.elapsed());
    }

    #[test]
    fn short_fingerprint_is_grouped() {
        assert_eq!(short_fingerprint(&"0123456789abcdef".repeat(4)), "0123-4567-89ab-cdef-0123");
    }
}
