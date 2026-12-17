//! A reference RFC 8554 LMS / HSS signer. **Not for shipping.**
//!
//! # What this is for
//!
//! Producing *fresh* signed test images on a workstation, so the device lanes
//! can be exercised on something other than the two RFC vectors. It is a direct
//! Rust port of `integration/mcuboot/tools/lms_ref.py`, which the repository
//! already carries for exactly this purpose, and it is here rather than there
//! so the whole Phase 3 signing path is one tool.
//!
//! # What this is NOT for
//!
//! Signing anything that ships, and this is a property of the scheme, not a
//! policy that could be relaxed:
//!
//! * **LMS is stateful.** Each one-time key inside the tree may sign exactly
//!   once; signing twice with the same leaf index leaks enough to forge. This
//!   module keeps its counter in a field in memory and will happily sign with
//!   an explicit index you hand it. It offers no protection against the one
//!   mistake that breaks the scheme.
//! * **The private key is a seed in RAM and, if serialised, a plain file.** A
//!   file that carries a counter invites being copied, which is how the counter
//!   gets reused.
//!
//! Production signing belongs in an HSM-backed service that owns the counter
//! durably and refuses to reissue an index. That service is deliberately not in
//! this repository, and this signer is not a substitute for it — it is a test
//! fixture labelled as one.
//!
//! # Why it is trusted to be correct
//!
//! It isn't, on its own. The argument for a signature it produces being valid
//! is that [`pqverify::hss::verify`] accepts it, and `pqverify` is the thing
//! that passes the RFC 8554 Appendix F vectors. This module implements no
//! verification of its own on purpose: a signer that checks its own work with
//! its own code proves only that it is self-consistent. The tool runs every
//! fresh signature through `pqverify` before writing it out.

use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};

// RFC 8554 §4.1 / §5.1 domain separators, big-endian 16-bit.
const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

/// LM-OTS parameters: `(n, w, p, ls)`. RFC 8554 §8 registry, typecodes 1..=4.
const fn lmots_params(typecode: u32) -> Option<(usize, u32, usize, u32)> {
    match typecode {
        1 => Some((32, 1, 265, 7)),
        2 => Some((32, 2, 133, 6)),
        3 => Some((32, 4, 67, 4)),
        4 => Some((32, 8, 34, 0)),
        _ => None,
    }
}

/// LMS parameters: `(m, h)`. RFC 8554 §8 registry, typecodes 5..=9.
const fn lms_params(typecode: u32) -> Option<(usize, u32)> {
    match typecode {
        5 => Some((32, 5)),
        6 => Some((32, 10)),
        7 => Some((32, 15)),
        8 => Some((32, 20)),
        9 => Some((32, 25)),
        _ => None,
    }
}

/// Exact LMS signature length for a parameter-set pair.
fn lms_signature_len(lms_type: u32, lmots_type: u32) -> Option<usize> {
    let (n, _w, p, _ls) = lmots_params(lmots_type)?;
    let (m, h) = lms_params(lms_type)?;
    // u32 q | (u32 type | C | y[p]) | u32 lms_type | path[h]
    Some(4 + (4 + n * (p + 1)) + 4 + m * (h as usize))
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    let out = h.finalize();
    let mut d = [0u8; 32];
    d.copy_from_slice(out.as_slice());
    d
}

/// RFC 8554 §3.1.3.
fn coef(s: &[u8], i: usize, w: u32) -> u32 {
    let per_byte = 8 / w as usize; // 8/w entries per byte
    let shift = 8u32 - (w * ((i % per_byte) as u32) + w);
    let byte = s[(i * w as usize) / 8];
    ((1u32 << w) - 1) & ((byte as u32) >> shift)
}

/// RFC 8554 §4.4: the 16-bit checksum.
fn cksm(s: &[u8], n: usize, w: u32, ls: u32) -> u16 {
    let mut total: u32 = 0;
    let upper = (n * 8) / w as usize;
    let max = (1u32 << w) - 1;
    for i in 0..upper {
        total += max - coef(s, i, w);
    }
    ((total << ls) & 0xFFFF) as u16
}

/// An LMS tree with a pseudorandom private key (RFC 8554 Appendix A) and an
/// in-memory one-time-key counter. See the module docs: this is a test fixture.
#[derive(Debug, Clone)]
pub struct LmsPrivateKey {
    lms_type: u32,
    lmots_type: u32,
    identifier: [u8; 16],
    seed: Vec<u8>,
    /// Next unused one-time-key index.
    q: u32,
    tree: Option<Vec<[u8; 32]>>,
}

impl LmsPrivateKey {
    /// Construct from explicit material. `seed` must be `n` bytes for the chosen
    /// LM-OTS typecode.
    ///
    /// # Errors
    ///
    /// Unknown typecodes or a wrong-length seed.
    pub fn new(
        lms_type: u32,
        lmots_type: u32,
        identifier: [u8; 16],
        seed: Vec<u8>,
    ) -> Result<Self> {
        let (n, _w, _p, _ls) = lmots_params(lmots_type)
            .ok_or_else(|| anyhow!("unknown LM-OTS typecode {lmots_type}"))?;
        lms_params(lms_type).ok_or_else(|| anyhow!("unknown LMS typecode {lms_type}"))?;
        if seed.len() != n {
            bail!(
                "seed must be {n} bytes for this LM-OTS set, got {}",
                seed.len()
            );
        }
        Ok(Self {
            lms_type,
            lmots_type,
            identifier,
            seed,
            q: 0,
            tree: None,
        })
    }

    /// Generate a key from OS entropy. Defaults to `LMS_SHA256_M32_H10` /
    /// `LMOTS_SHA256_N32_W8` (the Test Case 1 shape uses H5/W8; H10 gives 1024
    /// one-time keys for a longer-lived test key).
    ///
    /// # Errors
    ///
    /// If OS entropy cannot be read.
    pub fn generate(lms_type: u32, lmots_type: u32) -> Result<Self> {
        let (n, _w, _p, _ls) = lmots_params(lmots_type)
            .ok_or_else(|| anyhow!("unknown LM-OTS typecode {lmots_type}"))?;
        let id = os_random(16)?;
        let mut identifier = [0u8; 16];
        identifier.copy_from_slice(&id);
        let seed = os_random(n)?;
        Self::new(lms_type, lmots_type, identifier, seed)
    }

    fn n(&self) -> usize {
        lmots_params(self.lmots_type).map(|p| p.0).unwrap_or(32)
    }
    fn w(&self) -> u32 {
        lmots_params(self.lmots_type).map(|p| p.1).unwrap_or(8)
    }
    fn p(&self) -> usize {
        lmots_params(self.lmots_type).map(|p| p.2).unwrap_or(34)
    }
    fn ls(&self) -> u32 {
        lmots_params(self.lmots_type).map(|p| p.3).unwrap_or(0)
    }
    fn h(&self) -> u32 {
        lms_params(self.lms_type).map(|p| p.1).unwrap_or(10)
    }
    fn leaf_count(&self) -> u32 {
        1u32 << self.h()
    }

    /// RFC 8554 Appendix A pseudorandom private element `x[i]` for leaf `q`.
    fn x(&self, q: u32, i: u16) -> [u8; 32] {
        sha256(&[
            &self.identifier,
            &q.to_be_bytes(),
            &i.to_be_bytes(),
            &[0xFF],
            &self.seed,
        ])
    }

    /// The Winternitz hash chain, `times` iterations from `start`.
    fn chain(&self, q: u32, i: u16, start: [u8; 32], times: u32) -> [u8; 32] {
        let mut tmp = start;
        let mut j: u32 = 0;
        while j < times {
            tmp = sha256(&[
                &self.identifier,
                &q.to_be_bytes(),
                &i.to_be_bytes(),
                &[j as u8],
                &tmp,
            ]);
            j += 1;
        }
        tmp
    }

    /// `K`, the LM-OTS public key for leaf `q` (RFC 8554 §4.3).
    fn lmots_public(&self, q: u32) -> [u8; 32] {
        let top = (1u32 << self.w()) - 1;
        let mut h = Sha256::new();
        h.update(self.identifier);
        h.update(q.to_be_bytes());
        h.update(D_PBLC.to_be_bytes());
        for i in 0..self.p() {
            let y = self.chain(q, i as u16, self.x(q, i as u16), top);
            h.update(y);
        }
        let out = h.finalize();
        let mut d = [0u8; 32];
        d.copy_from_slice(out.as_slice());
        d
    }

    fn lmots_sign(&self, q: u32, message: &[u8], randomizer: &[u8]) -> Result<Vec<u8>> {
        if randomizer.len() != self.n() {
            bail!("randomizer C must be {} bytes", self.n());
        }
        let qdigest = sha256(&[
            &self.identifier,
            &q.to_be_bytes(),
            &D_MESG.to_be_bytes(),
            randomizer,
            message,
        ]);
        let mut full = qdigest.to_vec();
        full.extend_from_slice(&cksm(&qdigest, self.n(), self.w(), self.ls()).to_be_bytes());

        let mut out = Vec::new();
        out.extend_from_slice(&self.lmots_type.to_be_bytes());
        out.extend_from_slice(randomizer);
        for i in 0..self.p() {
            let a = coef(&full, i, self.w());
            let y = self.chain(q, i as u16, self.x(q, i as u16), a);
            out.extend_from_slice(&y);
        }
        Ok(out)
    }

    /// Build `T[1 .. 2^(h+1)-1]`, one-based; index 0 unused.
    fn build_tree(&mut self) -> &Vec<[u8; 32]> {
        if self.tree.is_none() {
            let h = self.h();
            let size = 1usize << (h + 1);
            let base = 1u32 << h;
            let mut tree = vec![[0u8; 32]; size];

            for leaf in 0..self.leaf_count() {
                let r = base + leaf;
                let k = self.lmots_public(leaf);
                tree[r as usize] = sha256(&[
                    &self.identifier,
                    &r.to_be_bytes(),
                    &D_LEAF.to_be_bytes(),
                    &k,
                ]);
            }
            let mut r = base - 1;
            while r >= 1 {
                let left = tree[(2 * r) as usize];
                let right = tree[(2 * r + 1) as usize];
                tree[r as usize] = sha256(&[
                    &self.identifier,
                    &r.to_be_bytes(),
                    &D_INTR.to_be_bytes(),
                    &left,
                    &right,
                ]);
                if r == 1 {
                    break;
                }
                r -= 1;
            }
            self.tree = Some(tree);
        }
        self.tree.as_ref().expect("tree just built")
    }

    /// The 56-byte RFC 8554 LMS public key.
    pub fn lms_public_key(&mut self) -> Vec<u8> {
        let root = self.build_tree()[1];
        let mut out = Vec::with_capacity(56);
        out.extend_from_slice(&self.lms_type.to_be_bytes());
        out.extend_from_slice(&self.lmots_type.to_be_bytes());
        out.extend_from_slice(&self.identifier);
        out.extend_from_slice(&root);
        out
    }

    /// The 60-byte HSS public key for a single-level hierarchy (`L = 1`).
    pub fn hss_public_key(&mut self) -> Vec<u8> {
        let mut out = Vec::with_capacity(60);
        out.extend_from_slice(&1u32.to_be_bytes()); // levels
        out.extend_from_slice(&self.lms_public_key());
        out
    }

    /// Sign `message` with a one-time key, consuming the next index (or the
    /// explicit `q` you supply — which bypasses the counter and is the mistake
    /// the scheme punishes; allowed here only because this signs nothing real).
    ///
    /// # Errors
    ///
    /// If `q` is outside the tree or the produced length is unexpected.
    pub fn sign(
        &mut self,
        message: &[u8],
        q: Option<u32>,
        randomizer: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let q = match q {
            Some(explicit) => explicit,
            None => {
                let next = self.q;
                self.q = self.q.saturating_add(1);
                next
            }
        };
        if q >= self.leaf_count() {
            bail!("q={q} outside the tree (0..{})", self.leaf_count() - 1);
        }
        let randomizer = match randomizer {
            Some(r) => r,
            None => os_random(self.n())?,
        };

        let ots = self.lmots_sign(q, message, &randomizer)?;

        let h = self.h();
        let tree = self.build_tree().clone();
        let mut path = Vec::new();
        let mut node = (1u32 << h) + q;
        while node > 1 {
            path.extend_from_slice(&tree[(node ^ 1) as usize]);
            node /= 2;
        }

        let mut sig = Vec::new();
        sig.extend_from_slice(&q.to_be_bytes());
        sig.extend_from_slice(&ots);
        sig.extend_from_slice(&self.lms_type.to_be_bytes());
        sig.extend_from_slice(&path);

        let expect = lms_signature_len(self.lms_type, self.lmots_type)
            .ok_or_else(|| anyhow!("unknown parameter set"))?;
        if sig.len() != expect {
            bail!(
                "produced {} byte LMS signature, expected {expect}",
                sig.len()
            );
        }
        Ok(sig)
    }

    /// HSS signature for a single-level hierarchy: `u32(0) || LMS signature`.
    ///
    /// # Errors
    ///
    /// As [`sign`](Self::sign).
    pub fn hss_sign(&mut self, message: &[u8], q: Option<u32>) -> Result<Vec<u8>> {
        let mut out = 0u32.to_be_bytes().to_vec();
        out.extend_from_slice(&self.sign(message, q, None)?);
        Ok(out)
    }

    /// The LMS typecode.
    #[must_use]
    pub fn lms_type(&self) -> u32 {
        self.lms_type
    }

    /// The LM-OTS typecode.
    #[must_use]
    pub fn lmots_type(&self) -> u32 {
        self.lmots_type
    }

    /// The next unused one-time-key index.
    #[must_use]
    pub fn next_index(&self) -> u32 {
        self.q
    }

    /// Serialise to a test private-key file. **Not an interchange format.**
    ///
    /// It carries the `q` counter, and a file that carries a counter invites
    /// being copied, which is how the counter gets reused and the scheme
    /// broken. It exists so a `keygen` then a later `sign` can share a key on a
    /// workstation, and for nothing else.
    #[must_use]
    pub fn to_key_file(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(PRIV_MAGIC);
        out.extend_from_slice(&self.lms_type.to_be_bytes());
        out.extend_from_slice(&self.lmots_type.to_be_bytes());
        out.extend_from_slice(&self.identifier);
        out.extend_from_slice(&(self.seed.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.seed);
        out.extend_from_slice(&self.q.to_be_bytes());
        out
    }

    /// Parse a test private-key file written by [`to_key_file`](Self::to_key_file).
    ///
    /// # Errors
    ///
    /// Bad magic, truncation, or unknown typecodes.
    pub fn from_key_file(raw: &[u8]) -> Result<Self> {
        if raw.len() < 8 || &raw[0..8] != PRIV_MAGIC {
            bail!("not a blockle-sign private key file");
        }
        let mut off = 8usize;
        let lms_type = u32::from_be_bytes(be4(take(raw, &mut off, 4)?));
        let lmots_type = u32::from_be_bytes(be4(take(raw, &mut off, 4)?));
        let mut identifier = [0u8; 16];
        identifier.copy_from_slice(take(raw, &mut off, 16)?);
        let seed_len = u32::from_be_bytes(be4(take(raw, &mut off, 4)?)) as usize;
        let seed = take(raw, &mut off, seed_len)?.to_vec();
        let q = u32::from_be_bytes(be4(take(raw, &mut off, 4)?));
        let mut key = Self::new(lms_type, lmots_type, identifier, seed)?;
        key.q = q;
        Ok(key)
    }
}

/// Magic for the not-for-shipping test private-key file.
pub const PRIV_MAGIC: &[u8; 8] = b"BLKLSGN1";

/// Take `n` bytes from `raw` at `*off`, advancing `off`.
fn take<'a>(raw: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = off
        .checked_add(n)
        .ok_or_else(|| anyhow!("length overflow"))?;
    if end > raw.len() {
        bail!("truncated private key file");
    }
    let s = &raw[*off..end];
    *off = end;
    Ok(s)
}

/// Interpret a 4-byte slice as an array. `take` always hands this exactly four
/// bytes; a short slice yields zeros rather than panicking.
fn be4(s: &[u8]) -> [u8; 4] {
    let mut a = [0u8; 4];
    for (dst, src) in a.iter_mut().zip(s.iter()) {
        *dst = *src;
    }
    a
}

/// Read `n` bytes of OS entropy. Host-only; this tool never runs on a device.
///
/// # Errors
///
/// If the OS random source cannot be opened or read.
pub fn os_random(n: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut f =
        std::fs::File::open("/dev/urandom").map_err(|e| anyhow!("open /dev/urandom: {e}"))?;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)
        .map_err(|e| anyhow!("read /dev/urandom: {e}"))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_lengths_match_rfc_table() {
        // tc1: H5/W8 -> 1292-byte LMS signature; tc2: H10/W4 -> 2508.
        assert_eq!(lms_signature_len(5, 4), Some(1292));
        assert_eq!(lms_signature_len(6, 3), Some(2508));
    }

    #[test]
    fn fresh_key_round_trips_through_pqverify() {
        // The only correctness argument this module has: pqverify accepts it.
        let seed = vec![7u8; 32];
        let id = [0x11u8; 16];
        let mut key = LmsPrivateKey::new(5, 4, id, seed).unwrap();
        let pk = key.hss_public_key();
        let msg = b"a fresh, not-for-shipping test image";
        let sig = key.hss_sign(msg, Some(0)).unwrap();
        assert!(pqverify::hss::verify(&pk, msg, &sig).is_ok());

        // A one-bit flip in the payload must be rejected.
        let mut bad = msg.to_vec();
        bad[0] ^= 1;
        assert!(pqverify::hss::verify(&pk, &bad, &sig).is_err());
    }
}
