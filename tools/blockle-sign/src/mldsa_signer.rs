//! A host-only ML-DSA (FIPS 204) signer for the Phase 4 kernel-module lane.
//! **Not for shipping.**
//!
//! # What this is for
//!
//! Producing ML-DSA-signed *kernel modules/drivers* (and the kernel trust-root
//! public key) on a workstation, so the Phase 4 kernel's PQ-verified module
//! loader can be exercised against real, correctly-signed artifacts and against
//! the negative controls that prove the gate refuses. The signed container is
//! the `BLKIMG1` format extended with a module-metadata record; see
//! [`crate::module`].
//!
//! # Where the crypto comes from
//!
//! ML-DSA itself comes from the `fips204` crate — the same crate and major
//! version `pqverify` wraps for *verification*, and the same one the Blockle
//! chain signs with (`chain/crates/core/src/keys.rs`). This module does not
//! reimplement any field arithmetic; it is key handling, tier dispatch, and a
//! thin signing call. The correctness argument for a signature it produces is
//! the same as the LMS signer's: `pqverify` — the code the device runs —
//! accepts it, and the tool runs every signature through `pqverify` before it
//! writes the artifact out.
//!
//! # What this is NOT for
//!
//! Signing anything that ships. Unlike LMS, ML-DSA is *stateless*, so the
//! one-time-key hazard does not apply here — but the private key is still a
//! value in host RAM (and, if persisted, a plain file), with none of the
//! custody, access control, or audit a real signing key needs. Production
//! ML-DSA signing is the chain's HSM-backed signer, which is deliberately not
//! in this repository. This is a test fixture labelled as one.
//!
//! # Determinism
//!
//! Keys are generated with FIPS 204 `keygen_from_seed`, so a fixed 32-byte
//! demo seed yields a fixed public key — which is what lets the kernel compile
//! in a stable trust root and lets CI diff the public-key and digest artifacts.
//! Signatures use the hedged `try_sign` (FIPS 204 includes a fresh random
//! `rnd`), so signature bytes vary run to run; they always verify, which is the
//! only property the demo needs. A signer bug surfaces at pack time as a
//! `pqverify` rejection, not as a bad artifact on a booting kernel.

use anyhow::{anyhow, bail, Result};

use crate::image::kind as image_kind;

/// An ML-DSA parameter set, as this signer selects it. Mirrors
/// [`pqverify::mldsa::Tier`]; kept as a local type so the CLI and the demo
/// builder do not have to name `pqverify`'s (non-exhaustive) enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaTier {
    /// ML-DSA-44 — NIST category 2. The kernel-module default.
    MlDsa44,
    /// ML-DSA-65 — NIST category 3.
    MlDsa65,
    /// ML-DSA-87 — NIST category 5.
    MlDsa87,
}

impl MlDsaTier {
    /// The `BLKIMG1` header `key_kind` code for this tier (see
    /// [`crate::image::kind`]).
    #[must_use]
    pub fn image_code(self) -> u8 {
        match self {
            MlDsaTier::MlDsa44 => image_kind::MLDSA44,
            MlDsaTier::MlDsa65 => image_kind::MLDSA65,
            MlDsaTier::MlDsa87 => image_kind::MLDSA87,
        }
    }

    /// The corresponding [`pqverify::mldsa::Tier`], for verification.
    #[must_use]
    pub fn verify_tier(self) -> pqverify::mldsa::Tier {
        match self {
            MlDsaTier::MlDsa44 => pqverify::mldsa::Tier::MlDsa44,
            MlDsaTier::MlDsa65 => pqverify::mldsa::Tier::MlDsa65,
            MlDsaTier::MlDsa87 => pqverify::mldsa::Tier::MlDsa87,
        }
    }

    /// Public-key length in bytes (FIPS 204 Table 1).
    #[must_use]
    pub fn public_key_len(self) -> usize {
        self.verify_tier().public_key_len()
    }

    /// Signature length in bytes (FIPS 204 Table 1).
    #[must_use]
    pub fn signature_len(self) -> usize {
        self.verify_tier().signature_len()
    }

    /// A short label for manifests and messages.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            MlDsaTier::MlDsa44 => "ML-DSA-44",
            MlDsaTier::MlDsa65 => "ML-DSA-65",
            MlDsaTier::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Map the header `key_kind` code back to a tier.
    ///
    /// # Errors
    ///
    /// If `code` is not one of the three ML-DSA codes.
    pub fn from_image_code(code: u8) -> Result<Self> {
        match code {
            image_kind::MLDSA44 => Ok(MlDsaTier::MlDsa44),
            image_kind::MLDSA65 => Ok(MlDsaTier::MlDsa65),
            image_kind::MLDSA87 => Ok(MlDsaTier::MlDsa87),
            other => bail!("key_kind {other} is not an ML-DSA tier (3=44, 4=65, 5=87)"),
        }
    }
}

/// A NOT-FOR-SHIPPING ML-DSA signing key: the tier plus the 32-byte FIPS 204
/// key-generation seed. Storing the seed (not the expanded secret key) keeps
/// the fixture small and makes the key reproducible.
#[derive(Debug, Clone)]
pub struct MlDsaSigningKey {
    tier: MlDsaTier,
    seed: [u8; 32],
}

/// Magic for the not-for-shipping ML-DSA signing-key file.
pub const MLDSA_KEY_MAGIC: &[u8; 8] = b"BLKMDSA1";

impl MlDsaSigningKey {
    /// Construct from an explicit tier and 32-byte seed. Deterministic.
    #[must_use]
    pub fn from_seed(tier: MlDsaTier, seed: [u8; 32]) -> Self {
        Self { tier, seed }
    }

    /// Generate a key from OS entropy.
    ///
    /// # Errors
    ///
    /// If the OS random source cannot be read.
    pub fn generate(tier: MlDsaTier) -> Result<Self> {
        let bytes = crate::signer::os_random(32)?;
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        Ok(Self { tier, seed })
    }

    /// The tier.
    #[must_use]
    pub fn tier(&self) -> MlDsaTier {
        self.tier
    }

    /// The FIPS 204 public key for this tier and seed.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        match self.tier {
            MlDsaTier::MlDsa44 => {
                use fips204::traits::{KeyGen, SerDes};
                let (pk, _sk) = fips204::ml_dsa_44::KG::keygen_from_seed(&self.seed);
                pk.into_bytes().to_vec()
            }
            MlDsaTier::MlDsa65 => {
                use fips204::traits::{KeyGen, SerDes};
                let (pk, _sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&self.seed);
                pk.into_bytes().to_vec()
            }
            MlDsaTier::MlDsa87 => {
                use fips204::traits::{KeyGen, SerDes};
                let (pk, _sk) = fips204::ml_dsa_87::KG::keygen_from_seed(&self.seed);
                pk.into_bytes().to_vec()
            }
        }
    }

    /// Sign `message` under `context`, returning a detached signature of
    /// exactly [`MlDsaTier::signature_len`] bytes.
    ///
    /// # Errors
    ///
    /// If `fips204` refuses to sign (e.g. a context longer than 255 bytes) or
    /// the produced signature is not the expected length.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        if context.len() > pqverify::mldsa::MAX_CONTEXT_LEN {
            bail!(
                "context is {} bytes; FIPS 204 allows at most {}",
                context.len(),
                pqverify::mldsa::MAX_CONTEXT_LEN
            );
        }
        let sig = match self.tier {
            MlDsaTier::MlDsa44 => {
                use fips204::traits::{KeyGen, Signer};
                let (_pk, sk) = fips204::ml_dsa_44::KG::keygen_from_seed(&self.seed);
                sk.try_sign(message, context)
                    .map_err(|e| anyhow!("ML-DSA-44 sign failed: {e}"))?
                    .to_vec()
            }
            MlDsaTier::MlDsa65 => {
                use fips204::traits::{KeyGen, Signer};
                let (_pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&self.seed);
                sk.try_sign(message, context)
                    .map_err(|e| anyhow!("ML-DSA-65 sign failed: {e}"))?
                    .to_vec()
            }
            MlDsaTier::MlDsa87 => {
                use fips204::traits::{KeyGen, Signer};
                let (_pk, sk) = fips204::ml_dsa_87::KG::keygen_from_seed(&self.seed);
                sk.try_sign(message, context)
                    .map_err(|e| anyhow!("ML-DSA-87 sign failed: {e}"))?
                    .to_vec()
            }
        };
        if sig.len() != self.tier.signature_len() {
            bail!(
                "{} produced a {}-byte signature, expected {}",
                self.tier.label(),
                sig.len(),
                self.tier.signature_len()
            );
        }
        Ok(sig)
    }

    /// Serialise to a NOT-FOR-SHIPPING signing-key file (magic, tier code,
    /// seed). Reproducible: the public key is a function of these bytes.
    #[must_use]
    pub fn to_key_file(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 1 + 32);
        out.extend_from_slice(MLDSA_KEY_MAGIC);
        out.push(self.tier.image_code());
        out.extend_from_slice(&self.seed);
        out
    }

    /// Parse a signing-key file written by [`to_key_file`](Self::to_key_file).
    ///
    /// # Errors
    ///
    /// Bad magic, truncation, or an unknown tier code.
    pub fn from_key_file(raw: &[u8]) -> Result<Self> {
        if raw.len() != 8 + 1 + 32 || &raw[0..8] != MLDSA_KEY_MAGIC {
            bail!("not a blockle-sign ML-DSA signing-key file");
        }
        let tier = MlDsaTier::from_image_code(raw[8])?;
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw[9..41]);
        Ok(Self { tier, seed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_from_seed_is_deterministic() {
        let a = MlDsaSigningKey::from_seed(MlDsaTier::MlDsa44, [0x42u8; 32]);
        let b = MlDsaSigningKey::from_seed(MlDsaTier::MlDsa44, [0x42u8; 32]);
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.public_key().len(), 1312);
    }

    #[test]
    fn signature_round_trips_through_pqverify() {
        // The only correctness argument: pqverify — the code the kernel runs —
        // accepts it.
        let key = MlDsaSigningKey::from_seed(MlDsaTier::MlDsa44, [7u8; 32]);
        let pk = key.public_key();
        let msg = b"a Phase 4 kernel module, signed on a workstation";
        let ctx = b"BlosMod1";
        let sig = key.sign(msg, ctx).unwrap();
        assert_eq!(sig.len(), 2420);

        let parsed = pqverify::mldsa::PublicKey::parse_as(key.tier().verify_tier(), &pk).unwrap();
        assert!(pqverify::mldsa::verify_with_context(&parsed, msg, &sig, ctx).is_ok());

        // Wrong context must not verify — the point of a context string.
        assert!(pqverify::mldsa::verify_with_context(&parsed, msg, &sig, b"other").is_err());

        // A one-bit flip in the message must be rejected.
        let mut bad = msg.to_vec();
        bad[0] ^= 1;
        assert!(pqverify::mldsa::verify_with_context(&parsed, &bad, &sig, ctx).is_err());
    }

    #[test]
    fn key_file_round_trips() {
        let key = MlDsaSigningKey::from_seed(MlDsaTier::MlDsa65, [0x9au8; 32]);
        let back = MlDsaSigningKey::from_key_file(&key.to_key_file()).unwrap();
        assert_eq!(back.tier(), MlDsaTier::MlDsa65);
        assert_eq!(back.public_key(), key.public_key());
    }
}
