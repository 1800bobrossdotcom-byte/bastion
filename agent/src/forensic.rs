// Forensic export bundle.
//
// Builds a zip containing:
//   * events.jsonl       — every event exactly as stored, oldest first, one JSON
//                          object a line, with its prev_hash and hash. This is
//                          the file a verifier recomputes the chain from.
//   * events.csv         — the same events for reading in a spreadsheet
//   * seals.json         — every history seal (seal.rs)
//   * chain.json         — the agent's own verification at export time
//   * manifest.json      — counts, head hash, the history's fingerprint,
//                          generated_at, agent_version, and the SHA-256 of
//                          every other file in the bundle
//   * vault/*.json       — quarantine manifests (NOT the .bin payloads — those stay
//                          on disk; user can opt in to including them later)
//
// Saved to <data_dir>/exports/bastion-<utc>.zip and the path returned to
// the caller. We deliberately exclude:
//   * agent_key.dpapi (private key — never leave the box)
//   * token.txt (API bearer)
//   * vault/*.bin (raw quarantined bytes; could re-detonate malware on the
//      analyst's machine if they unzip carelessly)
//
// The bundle isn't signed, on purpose. The only key the agent could sign it
// with today is one an attacker on this machine could also use, so a
// signature would prove nothing. What an analyst can check is the seals:
// `bastion-agent verify-export <zip> --fingerprint <hex>` recomputes the
// chain from events.jsonl and checks every seal back to the genesis. With a
// fingerprint saved off this machine, history up to the last seal is shown
// unchanged or not; the manifest's hashes only show the files belong together.

use crate::seal::{self, SealRow, SealStatus};
use crate::store::{ChainWalker, RawEvent, Store};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use directories::ProjectDirs;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zip::write::SimpleFileOptions;

pub const FORMAT: u32 = 2;

/// Writes through to `inner` and hashes what passed.
struct Hashing<'a, W: Write> {
    inner: &'a mut W,
    h: Sha256,
}

impl<'a, W: Write> Write for Hashing<'a, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.h.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn add_file<W: Write + std::io::Seek>(
    zip: &mut zip::ZipWriter<W>,
    hashes: &mut BTreeMap<String, String>,
    name: &str,
    opts: SimpleFileOptions,
    body: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    zip.start_file(name, opts)?;
    let mut w = Hashing { inner: zip, h: Sha256::new() };
    body(&mut w)?;
    hashes.insert(name.to_string(), hex::encode(w.h.finalize()));
    Ok(())
}

pub fn export(store: &Arc<Store>) -> Result<PathBuf> {
    let proj = ProjectDirs::from("cam", "bastion", "bastion").context("ProjectDirs")?;
    let data_dir = proj.data_dir().to_path_buf();
    let exports = data_dir.join("exports");
    fs::create_dir_all(&exports)?;
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let zip_path = exports.join(format!("bastion-{}.zip", stamp));
    write_bundle(store, &zip_path, &data_dir.join("vault"))?;
    Ok(zip_path)
}

pub fn write_bundle(store: &Store, zip_path: &Path, vault: &Path) -> Result<()> {
    let f = fs::File::create(zip_path)?;
    let mut zip = zip::ZipWriter::new(f);
    let opts: SimpleFileOptions = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let mut hashes = BTreeMap::new();

    let mut events_total: u64 = 0;
    add_file(&mut zip, &mut hashes, "events.jsonl", opts, |w| {
        store.for_each_raw_event(|e| {
            serde_json::to_writer(&mut *w, &e)?;
            w.write_all(b"\n")?;
            events_total += 1;
            Ok(())
        })
    })?;

    add_file(&mut zip, &mut hashes, "events.csv", opts, |w| {
        writeln!(w, "id,ts,severity,source,kind,summary,details_json,prev_hash,hash")?;
        store.for_each_raw_event(|e| {
            writeln!(
                w,
                "{},{},{},{},{},{},{},{},{}",
                e.id,
                csv_field(&e.ts),
                csv_field(&e.severity),
                csv_field(&e.source),
                csv_field(&e.kind),
                csv_field(&e.summary),
                csv_field(&e.details_json),
                e.prev_hash,
                e.hash,
            )?;
            Ok(())
        })
    })?;

    let seals = store.with_conn(|c| seal::rows(c))?;
    add_file(&mut zip, &mut hashes, "seals.json", opts, |w| {
        serde_json::to_writer_pretty(&mut *w, &seals)?;
        Ok(())
    })?;

    let history = seal::verify_history(store)?;
    add_file(&mut zip, &mut hashes, "chain.json", opts, |w| {
        serde_json::to_writer_pretty(&mut *w, &history)?;
        Ok(())
    })?;

    if vault.exists() {
        let mut entries: Vec<PathBuf> = fs::read_dir(vault)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        entries.sort();
        for p in entries {
            if let (Ok(bytes), Some(name)) = (fs::read(&p), p.file_name().and_then(|n| n.to_str())) {
                add_file(&mut zip, &mut hashes, &format!("vault/{name}"), opts, |w| {
                    w.write_all(&bytes)?;
                    Ok(())
                })?;
            }
        }
    }

    let (tip_id, head) = store.chain_tip().unwrap_or((0, String::new()));
    let manifest = serde_json::json!({
        "format": FORMAT,
        "generated_at": Utc::now().to_rfc3339(),
        "agent_version": env!("CARGO_PKG_VERSION"),
        "events_total": events_total,
        "tip_event_id": tip_id,
        "chain_head": head,
        "chain_ok": history.chain.ok,
        "seal_ok": history.seal.ok,
        "sealed_through": history.seal.sealed_through,
        "fingerprint": history.seal.fingerprint,
        "files_sha256": hashes,
        "excluded": ["agent_key.dpapi", "token.txt", "vault/*.bin"],
    });
    zip.start_file("manifest.json", opts)?;
    zip.write_all(serde_json::to_string_pretty(&manifest)?.as_bytes())?;
    zip.finish()?;
    Ok(())
}

fn csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// What an offline check of a bundle found.
#[derive(Debug)]
pub struct ExportCheck {
    pub files_ok: bool,
    pub file_problems: Vec<String>,
    pub events: u64,
    pub chain_broken_at: Option<i64>,
    pub seal: SealStatus,
    /// None when no fingerprint was given to compare with.
    pub fingerprint_matches: Option<bool>,
}

impl ExportCheck {
    pub fn ok(&self) -> bool {
        self.files_ok && self.chain_broken_at.is_none() && self.seal.ok && self.fingerprint_matches != Some(false)
    }
}

fn read_entry(zip: &mut zip::ZipArchive<fs::File>, name: &str) -> Result<Vec<u8>> {
    let mut f = zip.by_name(name).with_context(|| format!("{name} is missing from the bundle"))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Check a bundle without the agent's database: the manifest's file hashes,
/// the chain recomputed from events.jsonl, and every seal back to the genesis.
pub fn verify_bundle(zip_path: &Path, expect_fingerprint: Option<&str>) -> Result<ExportCheck> {
    let mut zip = zip::ZipArchive::new(fs::File::open(zip_path)?)?;
    let manifest: serde_json::Value = serde_json::from_slice(&read_entry(&mut zip, "manifest.json")?)?;
    if manifest.get("format").and_then(|v| v.as_u64()) != Some(FORMAT as u64) {
        bail!("this bundle isn't format {FORMAT} (bundles from before 0.5.0 carry no hashes to check)");
    }

    let mut file_problems = Vec::new();
    let listed = manifest.get("files_sha256").and_then(|v| v.as_object()).context("manifest lists no files")?;
    for (name, want) in listed {
        match read_entry(&mut zip, name) {
            Ok(bytes) => {
                if Some(hex::encode(Sha256::digest(&bytes)).as_str()) != want.as_str() {
                    file_problems.push(format!("{name} doesn't match its hash in the manifest"));
                }
            }
            Err(e) => file_problems.push(e.to_string()),
        }
    }
    for i in 0..zip.len() {
        let name = zip.by_index(i)?.name()?.to_string();
        if name != "manifest.json" && !listed.contains_key(&name) {
            file_problems.push(format!("{name} isn't in the manifest"));
        }
    }

    let seals: Vec<SealRow> = serde_json::from_slice(&read_entry(&mut zip, "seals.json")?)?;
    let wanted: HashSet<i64> = seals.iter().map(|s| s.upto_id).collect();
    let mut heads: HashMap<i64, String> = HashMap::new();
    let mut walker = ChainWalker::default();
    let mut events = 0u64;
    {
        let f = zip.by_name("events.jsonl")?;
        for line in BufReader::new(f).lines() {
            let line = line?;
            if line.is_empty() {
                continue;
            }
            let e: RawEvent = serde_json::from_str(&line).context("events.jsonl has a line that isn't an event")?;
            events += 1;
            if wanted.contains(&e.id) {
                heads.insert(e.id, e.hash.clone());
            }
            walker.push(&e);
        }
    }
    let history = seal::combine(walker.status(), seal::verify(&seals, |id| heads.get(&id).cloned()));
    let fingerprint_matches = expect_fingerprint.map(|want| {
        let want = want.trim().replace('-', "").to_ascii_lowercase();
        // A short fingerprint (the first 80 bits, grouped) or the whole one.
        want.len() >= 20 && history.seal.fingerprint.as_deref().is_some_and(|fp| fp.starts_with(&want))
    });
    Ok(ExportCheck {
        files_ok: file_problems.is_empty(),
        file_problems,
        events,
        chain_broken_at: history.chain.broken_at,
        seal: history.seal,
        fingerprint_matches,
    })
}

/// `bastion-agent verify-export <bundle.zip> [--fingerprint <hex>]`
pub fn verify_export_cli(args: &[String]) -> Result<()> {
    let mut path = None;
    let mut fp = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--fingerprint" => fp = it.next().cloned(),
            other if path.is_none() => path = Some(PathBuf::from(other)),
            other => bail!("unexpected argument: {other}"),
        }
    }
    let path = path.context("usage: bastion-agent verify-export <bundle.zip> [--fingerprint <hex>]")?;
    let c = verify_bundle(&path, fp.as_deref())?;
    println!("events: {}", c.events);
    for p in &c.file_problems {
        println!("file: {p}");
    }
    match c.chain_broken_at {
        None => println!("chain: recomputes cleanly"),
        Some(id) => println!("chain: breaks at event {id}"),
    }
    if !c.seal.started {
        println!("seals: none (sealing hadn't begun)");
    } else if c.seal.ok {
        println!("seals: {} verified, history sealed through event {}", c.seal.epochs, c.seal.sealed_through);
    } else {
        println!(
            "seals: broken at seal {}: {}",
            c.seal.broken_at_epoch.unwrap_or(-1),
            c.seal.problem.as_deref().unwrap_or("")
        );
    }
    if let Some(fp) = &c.seal.fingerprint {
        println!("fingerprint: {fp}");
    }
    match c.fingerprint_matches {
        Some(true) => println!("fingerprint: matches the one given"),
        Some(false) => println!("fingerprint: DOES NOT match the one given"),
        None => println!("fingerprint: none given, so this only shows the bundle is consistent with itself"),
    }
    if c.ok() {
        println!("result: ok");
        Ok(())
    } else {
        bail!("result: the bundle doesn't verify")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::now_event;

    fn plain(b: &[u8]) -> Result<Vec<u8>> {
        Ok(b.to_vec())
    }
    const PLAIN: seal::KeyWrap = seal::KeyWrap { seal: plain, unseal: plain };

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn setup() -> (Store, Tmp) {
        let dir = std::env::temp_dir().join(format!("bastion-export-{}", hex::encode(crate::crypto::os_random::<8>())));
        fs::create_dir_all(dir.join("vault")).unwrap();
        fs::write(dir.join("vault").join("q1.json"), b"{\"sha256\":\"abc\"}").unwrap();
        let s = Store::open(&dir.join("b.db")).unwrap();
        s.init_schema().unwrap();
        for i in 0..5 {
            s.insert_event(&now_event("t", "info", "t", format!("e{i}, with \"quotes\"\r\nand lines"), serde_json::json!({ "i": i })))
                .unwrap();
            s.with_conn(|c| seal::step(c, &PLAIN, &format!("t{i}"))).unwrap();
        }
        (s, Tmp(dir))
    }

    fn rezip(src: &Path, dst: &Path, change: impl Fn(&str, Vec<u8>) -> Option<Vec<u8>>) {
        let mut a = zip::ZipArchive::new(fs::File::open(src).unwrap()).unwrap();
        let mut w = zip::ZipWriter::new(fs::File::create(dst).unwrap());
        for i in 0..a.len() {
            let mut f = a.by_index(i).unwrap();
            let name = f.name().unwrap().to_string();
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            if let Some(b) = change(&name, buf) {
                w.start_file(name, SimpleFileOptions::default()).unwrap();
                w.write_all(&b).unwrap();
            }
        }
        w.finish().unwrap();
    }

    #[test]
    fn a_bundle_verifies_offline() {
        let (s, t) = setup();
        let zip_path = t.0.join("x.zip");
        write_bundle(&s, &zip_path, &t.0.join("vault")).unwrap();
        let fp = seal::current_fingerprint(&s).unwrap();
        let c = verify_bundle(&zip_path, Some(&fp)).unwrap();
        assert!(c.ok(), "{c:?}");
        assert_eq!(c.events, 5);
        assert_eq!(c.seal.epochs, 4);
        // The short, grouped form is accepted too.
        let c = verify_bundle(&zip_path, Some(&seal::short_fingerprint(&fp))).unwrap();
        assert_eq!(c.fingerprint_matches, Some(true));
        // A different fingerprint isn't.
        let c = verify_bundle(&zip_path, Some(&"ab".repeat(32))).unwrap();
        assert_eq!(c.fingerprint_matches, Some(false));
        assert!(!c.ok());
    }

    #[test]
    fn a_changed_event_is_caught_even_with_the_manifest_redone() {
        let (s, t) = setup();
        let good = t.0.join("good.zip");
        write_bundle(&s, &good, &t.0.join("vault")).unwrap();
        // Change one event's text in events.jsonl, then fix the manifest's
        // hash for it, as someone tampering with the bundle would.
        let text = {
            let mut a = zip::ZipArchive::new(fs::File::open(&good).unwrap()).unwrap();
            String::from_utf8(read_entry(&mut a, "events.jsonl").unwrap()).unwrap()
        };
        let changed = text.replacen("e2,", "x2,", 1);
        assert_ne!(changed, text);
        let new_hash = hex::encode(Sha256::digest(changed.as_bytes()));
        let bad = t.0.join("bad.zip");
        rezip(&good, &bad, |name, b| match name {
            "events.jsonl" => Some(changed.clone().into_bytes()),
            "manifest.json" => {
                let mut m: serde_json::Value = serde_json::from_slice(&b).unwrap();
                m["files_sha256"]["events.jsonl"] = serde_json::Value::String(new_hash.clone());
                Some(serde_json::to_vec(&m).unwrap())
            }
            _ => Some(b),
        });
        let c = verify_bundle(&bad, None).unwrap();
        assert!(c.files_ok, "the manifest was redone, so the files agree with it");
        assert_eq!(c.chain_broken_at, Some(3));
        assert!(!c.seal.ok);
        assert!(!c.ok());
    }

    #[test]
    fn a_file_out_of_step_with_the_manifest_is_named() {
        let (s, t) = setup();
        let good = t.0.join("good.zip");
        write_bundle(&s, &good, &t.0.join("vault")).unwrap();
        let bad = t.0.join("bad.zip");
        rezip(&good, &bad, |name, b| match name {
            "vault/q1.json" => Some(b"{}".to_vec()),
            "chain.json" => None,
            _ => Some(b),
        });
        let c = verify_bundle(&bad, None).unwrap();
        assert!(!c.files_ok);
        assert!(c.file_problems.iter().any(|p| p.contains("vault/q1.json")));
        assert!(c.file_problems.iter().any(|p| p.contains("chain.json")));
    }

    #[test]
    fn csv_quotes_carriage_returns() {
        assert_eq!(csv_field("a\rb"), "\"a\rb\"");
        assert_eq!(csv_field("plain"), "plain");
    }
}
