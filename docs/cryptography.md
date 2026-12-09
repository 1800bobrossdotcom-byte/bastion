# Bastion's cryptography

What each cryptographic piece of Bastion does, what it rests on, and what changed in the review of 30 November 2026. That
review applied lessons from the same owner's other project, DEF (def.social, formerly irl.ing), whose security work had found the same kinds of
problem in its own code: secrets compared in a way that leaks timing, hand-rolled primitives checked only against
themselves, witnesses cut too short to bind anything, secrets in logs, and above all the question KINTSUGI asks: if
an attacker is handed the current key, what survives?

Nothing here is a new construction. Each piece is an established one, written down so it can be checked.

## What each piece rests on

| Piece | Construction | Rests on | A large quantum computer | Where |
| --- | --- | --- | --- | --- |
| Event chain | SHA-256 over length-prefixed fields and the previous hash | SHA-256 (no key) | holds | `store.rs` |
| History seals | Each Ed25519 key signs one seal and the next key's public key, then is erased | Ed25519, SHA-256, erasure | Ed25519 falls: seals could be forged | `seal.rs` |
| Heartbeats | Ed25519 over a label and the payload's exact bytes, key sealed with DPAPI | Ed25519, DPAPI | falls | `detectors/attestation.rs` |
| Canary and decoy tags | HMAC-SHA-256 under a per-install key, one key per purpose | HMAC-SHA-256 | holds (about 128 bits left) | `crypto.rs`, `detectors/canary.rs`, `detectors/registry_decoy.rs` |
| API token, connector secret | 256 random bits from the OS, compared in constant time | the OS generator, loopback only | holds | `config.rs`, `api.rs` |
| Release integrity | SHA256SUMS, Sigstore provenance | SHA-256, Sigstore's keys | provenance signatures fall | `.github/workflows/release.yml` |

## History seals (new in 0.5.0)

**The gap.** The event chain links every event to the one before by SHA-256 with no key. That catches a careless edit.
It doesn't catch malware running as you, which can change an event and then recompute every hash after it, or cut
events off the end; `/api/chain/verify` would still say ok. The heartbeat key doesn't help: it is sealed with DPAPI,
which any program running as you can unseal.

**The construction.** Every 10 minutes the agent signs a seal: its number, the time, the last event's id and hash, and
the public key of the next seal's key. In the same database transaction it replaces the key it signed with by the next
one, so each key signs exactly one seal and then no longer exists where the agent wrote it. The first seal, the
genesis, is unsigned: it names the first key and fixes the history that existed when sealing began. Its SHA-256 is the
history's **fingerprint**. This is the forward-secure audit log of Bellare and Yee (1997) and Schneier and Kelsey (1998).

**What it gives.** An attacker who arrives later holds only the current key. They can write anything into the current
epoch (the events since the last seal), but changing, inserting or removing an event an earlier seal covers needs a key
that was already thrown away. `/api/chain/verify` now returns `seal` beside the chain's own fields: whether every seal
verifies, how far history is sealed (`sealed_through`), and the fingerprint.

**What it rests on, plainly:**
- **Erasure.** A replaced key must really be gone. The database zeroes freed pages (`secure_delete`) and the write-ahead
  log is truncated after each seal, but an SSD can keep old copies of a block where no program can reach them; someone
  who images the disk with forensic tools may recover old keys.
- **The fingerprint kept somewhere else.** An attacker can delete every seal and start a new history. It verifies on its
  own terms, with a new fingerprint. Only a fingerprint saved off this computer shows that happened. Bastion pushes it
  to your phone over ntfy when sealing starts (if ntfy is set up), and shows it in the event that records the start.
  Anyone who knows your ntfy topic can post to it, so compare with the **first** fingerprint you received.
- **Ed25519.** A large quantum computer would let someone forge seals. Each key signs once, so a hash-based one-time
  signature (Lamport 1979; Winternitz) would do the same job resting on SHA-256 alone. Queued below.
- **The open epoch isn't protected.** Up to 10 minutes of events, plus any not yet sealed, can be rewritten by whoever
  holds the current key. The tests say so rather than hide it.

**What checking costs.** Measured with `cargo test --release bench_a_year -- --ignored` on a year of history at the
agent's pace (105,120 events, 52,560 seals), release build, on a shared cloud x86-64 machine: the first full check took
3.1 s, and each check after it 0.31 s, of which 0.10 s is the chain's own walk. Signatures that already verified are
remembered by the SHA-256 of key, message and signature, so a changed seal is always checked afresh. The console asks
every 4 seconds, so the agent checks history in full at most every 30 seconds and answers with the last result between
(`checked_at` says when). A change to history shows in the console within 30 seconds.

**If sealing can't continue** (the key won't unseal, or the chain is now shorter than the last seal said), the agent
records an alert and stops sealing. It never starts a fresh history by itself, because that would quietly hide the break.

**The drill** (`seal.rs` tests, after DEF's KINTSUGI): the attacker is handed the current key and a writable
database.
- Rewriting the open epoch and sealing it with the stolen key **passes**. That's the window, stated as a test.
- Rewriting an event under an earlier seal, recomputing every hash and re-signing what the stolen key can sign is
  **caught** at the earliest seal whose key is gone.
- Starting a whole new history passes, **with a different fingerprint**.
- **Planted bug:** with an old key kept instead of erased, the same rewrite verifies. The guarantee is erasure.
- Also caught: text changed with its stored hash left alone, sealed events removed, a seal missing, and any one field
  of a seal changed.

## Forensic export (format 2, new in 0.5.0)

Before 0.5.0 the bundle's `events.csv` carried no hashes and re-rendered timestamps, so the analyst it was made for
couldn't check it. Now it carries `events.jsonl` (every event exactly as stored, oldest first, with its hashes),
`seals.json`, and a manifest with the SHA-256 of every file and the fingerprint.

`bastion-agent verify-export <bundle.zip> --fingerprint <hex>` checks a bundle on any machine with no database and no
network: the manifest's hashes, the chain recomputed from `events.jsonl`, and every seal back to the genesis, compared
with the fingerprint you give it (the whole thing, or the grouped first 20 characters).

The bundle isn't signed, on purpose. The only key the agent could sign it with is one an attacker on the machine could
use too, so the signature would prove nothing. The seals and a fingerprint kept elsewhere do. The manifest's hashes
only show that the files belong together.

## Findings and fixes (30 November 2026)

| Finding | Where the lesson came from in DEF | Fix | Test |
| --- | --- | --- | --- |
| The event chain could be recomputed or cut by anything running as you | KINTSUGI: hand the attacker the key, check what survives; the Real Seal log's chained heads | History seals | `seal.rs` tests, the drill |
| The Sentinel ingest secret was compared with `!=` | DEF's refused-calls test found its Met in person code comparing a secret with `!==` | `crypto::ct_eq` | `tests/refused_calls.rs` (a mutation putting `!=` back fails it) |
| Two hand-rolled HMACs, checked against nothing | The recovery shares' field checked against FIPS-197, written again from the standard | One `crypto::hmac_sha256`, held to all seven RFC 4231 vectors (checked first against Python's hmac and OpenSSL) | `crypto.rs` tests |
| The ntfy witness carried 12 hex characters of the head: 48 bits, few enough to search for a rewritten chain that ends the same | The reviewer's `seen` code made the whole SHA-256 | The whole head, and the fingerprint | `notifier.rs` test |
| The API token was written to the log at startup | Safe logging: nothing secret in a log line | The log names the token file, not the token | `tests/refused_calls.rs` |
| Keys came from `thread_rng` in four places | Refused `Math.random`; keys from the OS generator | `crypto::os_random` (OsRng) everywhere | `tests/refused_calls.rs` |
| Heartbeats signed `payload.to_string()`, so a verifier had to reproduce serde_json's exact output, and nothing said what the signature was for | Labels on every signed thing; seal messages length-prefixed | A label (`bastion attest v1`) before the exact bytes, which are stored as `signed_payload` | `detectors/attestation.rs` test |
| The export couldn't be verified | — | Format 2 and `verify-export` | `forensic.rs` tests |
| The comparison's loop could in principle be turned back into an early exit by the compiler | The Rust MAC port's masks through `black_box` | `black_box` on the accumulator (a hint, not a guarantee) | `crypto.rs` tests |

**The refused-calls test** (`tests/refused_calls.rs`, after Palantir's go-nobadfuncs, written again from the idea) reads
every source file and refuses a secret compared with `==` or `!=`, a random generator other than the OS's, and a secret
in a log or terminal line. A line is let through only by a comment that *begins* `// OK: <reason>`. go-nobadfuncs
matches its exemption anywhere in a comment, so `/* ... // OK: x */` excuses a line; DEF's port had copied that,
and a reviewing session caught it. Here it is anchored from the start, and the planted examples include both forms.

## Dependencies (30 November 2026)

CI's `cargo audit` passed on 4 October and failed on this review's first push: 16 advisories published since, in crates
Bastion already used. Three are this document's business: the curve under the seals and heartbeats, the post-quantum
key exchange, and which certificates are trusted.

| Crate | Was | Now | What the advisory said |
| --- | --- | --- | --- |
| `curve25519-dalek` (under `ed25519-dalek`) | 4.1.3 | 5.1.0 (`ed25519-dalek` 3) | RUSTSEC-2026-0620: a scalar multiplication bug in the AVX-512 backend |
| `rustls` | 0.23.45 | 0.23.46 | RUSTSEC-2026-0349: an unauthenticated ServerHello could downgrade later connections to classical key exchange; 0346 to 0348 |
| `rustls-webpki`, `webpki-roots` | 0.103.15, 1.0.7 | 0.103.17, 1.0.12 | RUSTSEC-2026-0382 and 0381: distrusted intermediates could be accepted |
| `libsqlite3-sys` (under `rusqlite`) | 0.28.0 | 0.40 (`rusqlite` 0.43) | RUSTSEC-2026-0459: a C SQLite CVE |
| `zip` | 2.4.2 | 9 | RUSTSEC-2026-0367 to 0369, 0429, 0545, 0548: extraction and AES checks. Bastion writes bundles and reads its own, and never extracts or uses AES, so none applied; upgraded anyway |
| `tokio`, `quinn-udp`, `url` | 1.52.3, 0.5.14, 2.5.8 | 1.54.1, 0.5.16, 2.5.9 | RUSTSEC-2026-0386, 0538, 0592 |
| `chrono` | 0.4.44 | — | RUSTSEC-2026-0543: unmaintained, with nothing maintained to move to. Exempted with its reason in `agent/.cargo/audit.toml`; replacing it is queued |

`ed25519-dalek` 3 no longer makes keys from `rand_core` generators; keys now come from `crypto::new_signing_key`, from
the OS generator like every other secret. Ed25519 is deterministic and standard, so keys and seals made before still verify.

## Queue

1. **The console shows the fingerprint and seal status.** The API returns them; the console (`dashboard-site`) still
   reads only the chain's `ok`. It should show the fingerprint once with "write this down", and tell a broken seal from
   a broken open epoch.
2. **Seals on SHA-256 alone.** Each key signs exactly once, which is what one-time signatures are for. A Winternitz
   signature (about 2 KB a seal at w = 16) would take the quantum computer out of the history's threat model.
3. **Heartbeats checked.** Nothing verifies heartbeat signatures yet. With seals in place they matter less; either check
   them in `/api/chain/verify` against the first announced key or say plainly that they are for an outside verifier.
4. **The key off the disk.** The heartbeat key's own comment names the TPM (the Microsoft Platform Crypto Provider) as
   the next step; the seal key would gain the same. A TPM key can't be copied off, though malware as you can still
   ask the TPM to sign while it runs.
5. **What goes to ntfy.** Alerts send their summary to ntfy.sh in the clear: file paths with your user name in them, and
   for DNS alerts the domain. A redaction pass (user profile paths, addresses) before anything leaves the machine,
   like DEF's safe logging, is a product decision for the owner.
6. **A stale binary committed to `dashboard-site`.** That branch carries `src-tauri/binaries/bastion-agent-x86_64-pc-windows-msvc.exe`.
   Releases don't use it: the release workflow overwrites it with the agent built in the same run. But a desktop app
   built by hand from that branch would bundle whatever old agent is committed there. Removing it (and ignoring the
   folder) leaves the release run as the only way an agent gets into the app.
7. **The token at rest.** `token.txt` is a plain file. Sealing it with DPAPI keeps it from other users and from copies of
   the disk, not from malware running as you; worth doing only with a way for the console to get it that isn't
   "open this file".
8. **Replace `chrono`.** Marked unmaintained; exempted in the audit until it's replaced by a maintained crate (`jiff`,
   `time`). It touches event timestamps in twelve files, so it's a change of its own.
