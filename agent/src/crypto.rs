// The agent's shared cryptographic helpers: one HMAC-SHA-256, one comparison
// that takes the same time however much of a secret a guess got right, and
// one place where key material comes from.
//
// Each was written more than once in the tree before (two hand-rolled HMACs in
// the canary and registry-decoy detectors, a comparison in the API); now there
// is one of each, held to published test vectors (RFC 4231) rather than to
// itself. tests/refused_calls.rs keeps secrets from being compared any other way.

use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

/// HMAC-SHA-256 (RFC 2104). A key longer than the 64-byte block is hashed first.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = Sha256::new().chain_update(ipad).chain_update(msg).finalize();
    Sha256::new().chain_update(opad).chain_update(inner).finalize().into()
}

/// HMAC-SHA-256 as lowercase hex.
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    hex::encode(hmac_sha256(key, msg))
}

/// Compare two byte strings without an early exit, so the time taken doesn't
/// say how many leading bytes of a guess were right. Lengths are not secret
/// (every token and tag here has a fixed, public length), so a length mismatch
/// returns at once. The accumulator passes through `black_box` so the compiler
/// can't turn the loop back into a comparison that stops at the first
/// difference; that is a hint to the compiler, not a guarantee from it.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(acc) == 0
}

/// `n` bytes straight from the operating system's generator. Every key,
/// token and secret the agent makes comes from here.
pub fn os_random<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// A new Ed25519 signing key from the operating system's generator. The seed
/// is wiped from memory once the key is made (the key wipes itself on drop).
pub fn new_signing_key() -> ed25519_dalek::SigningKey {
    let seed = zeroize::Zeroizing::new(os_random::<32>());
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    // RFC 4231 section 4, HMAC-SHA-256 for every test case. Checked against
    // Python's hmac module and OpenSSL before they were written here.
    #[test]
    fn rfc4231_vectors() {
        let long_key = vec![0xaau8; 131];
        let cases: Vec<(Vec<u8>, Vec<u8>, &str)> = vec![
            (vec![0x0b; 20], b"Hi There".to_vec(),
             "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (b"Jefe".to_vec(), b"what do ya want for nothing?".to_vec(),
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (vec![0xaa; 20], vec![0xdd; 50],
             "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            ((1u8..=25).collect(), vec![0xcd; 50],
             "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
            // Case 5 is published truncated to 128 bits.
            (vec![0x0c; 20], b"Test With Truncation".to_vec(),
             "a3b6167473100ee06e0c796c2955552b"),
            (long_key.clone(), b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
             "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            (long_key, b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
             "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
        ];
        for (i, (key, msg, want)) in cases.iter().enumerate() {
            let got = hmac_sha256(key, msg);
            let want = unhex(want);
            assert_eq!(&got[..want.len()], &want[..], "RFC 4231 case {}", i + 1);
        }
    }

    // A key exactly one block long is used as it is, not hashed; one byte
    // longer is hashed. The two must give different tags.
    #[test]
    fn block_edge_keys() {
        let k64 = [0x11u8; 64];
        let k65 = [0x11u8; 65];
        assert_ne!(hmac_sha256(&k64, b"m"), hmac_sha256(&k65, b"m"));
        // A 65-byte key behaves as its SHA-256, padded.
        let hashed: [u8; 32] = Sha256::digest(k65).into();
        assert_eq!(hmac_sha256(&k65, b"m"), hmac_sha256(&hashed, b"m"));
    }

    #[test]
    fn ct_eq_answers() {
        assert!(ct_eq(b"Bearer abc", b"Bearer abc"));
        assert!(!ct_eq(b"Bearer abd", b"Bearer abc"));
        assert!(!ct_eq(b"Bearer ab", b"Bearer abc"));
        assert!(!ct_eq(b"", b"x"));
        assert!(ct_eq(b"", b""));
        // A difference in the first byte and in the last are both caught.
        assert!(!ct_eq(b"xbc", b"abc"));
        assert!(!ct_eq(b"abx", b"abc"));
    }

    #[test]
    fn os_random_is_not_constant() {
        let a: [u8; 32] = os_random();
        let b: [u8; 32] = os_random();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }
}
