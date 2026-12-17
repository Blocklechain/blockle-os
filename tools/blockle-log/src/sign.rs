//! STH signing, reusing the `blockle-sign` signer — no new signer, no key in
//! the repo.
//!
//! The device verifies an STH signature with [`translog::verify_sth`] (LMS,
//! RFC 8554) or [`translog::verify_sth_mldsa`] (ML-DSA-44, FIPS 204), each over
//! exactly the 88 canonical STH bytes. This module produces a signature those
//! functions accept by driving `blockle_sign::signer::LmsPrivateKey` /
//! `blockle_sign::mldsa_signer::MlDsaSigningKey` — the SAME tooling the repo
//! uses for image/module signing — and then **self-verifies** the result
//! through `translog` before handing it back.
//!
//! Keys are generated from a 32-byte seed at run time. Nothing persistent is
//! written and no private key is committed. These signers are labelled
//! not-for-shipping in `blockle-sign`; production STH signing is an HSM-backed
//! host service, outside this repo and outside the device TCB — exactly as the
//! spec states.

use anyhow::{anyhow, bail, Context, Result};
use blockle_sign::mldsa_signer::{MlDsaSigningKey, MlDsaTier};
use blockle_sign::signer::LmsPrivateKey;
use sha2::{Digest, Sha256};
use translog::SignedTreeHead;

/// Which post-quantum signature scheme signs the STH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// LMS (RFC 8554) — the default STH path, verified by [`translog::verify_sth`].
    Lms,
    /// ML-DSA-44 (FIPS 204) — verified by [`translog::verify_sth_mldsa`].
    MlDsa44,
}

impl Scheme {
    /// A short machine label used in manifests and filenames.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Scheme::Lms => "lms",
            Scheme::MlDsa44 => "ml-dsa-44",
        }
    }
}

/// A signed STH: the signing public key, the detached signature, and the
/// `log_id` the public key implies.
#[derive(Debug, Clone)]
pub struct SignedSth {
    /// The scheme used.
    pub scheme: Scheme,
    /// The signing public key bytes (56-byte LMS public key, or the FIPS 204
    /// ML-DSA-44 public key).
    pub public_key: Vec<u8>,
    /// The detached signature over the 88 canonical STH bytes.
    pub signature: Vec<u8>,
    /// `log_id` = `SHA-256(public_key)` — the host convention the STH carries.
    pub log_id: [u8; 32],
}

/// The host `log_id` convention: SHA-256 of the signing public key.
#[must_use]
pub fn log_id_for(public_key: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(public_key);
    let out = h.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&out);
    id
}

/// A not-for-shipping STH signer, holding a key generated from a seed.
///
/// `lms_otk_index` is the next LMS one-time-key leaf to use; it is independent
/// of the log's own tree and advances by one per LMS STH signed (ML-DSA is
/// stateless and ignores it).
pub struct SthSigner {
    scheme: Scheme,
    lms: Option<LmsPrivateKey>,
    mldsa: Option<MlDsaSigningKey>,
    seed: [u8; 32],
    lms_otk_index: u32,
}

impl SthSigner {
    /// Build a signer from a scheme and a 32-byte seed. Deterministic: the same
    /// seed yields the same signing key (and, for LMS with a fixed OTK index and
    /// randomizer, the same signature bytes).
    ///
    /// LMS uses the RFC 8554 `LMS_SHA256_M32_H5` / `LMOTS_SHA256_N32_W8`
    /// parameter set — the Test Case 1 shape, 32 one-time keys — which is plenty
    /// for a demo and keeps the signature at 1292 bytes.
    ///
    /// # Errors
    ///
    /// If `blockle-sign` rejects the parameters.
    pub fn from_seed(scheme: Scheme, seed: [u8; 32]) -> Result<Self> {
        let (lms, mldsa) = match scheme {
            Scheme::Lms => {
                // A fixed identifier derived from the seed keeps the LMS public
                // key reproducible across runs.
                let mut id = [0u8; 16];
                id.copy_from_slice(&log_id_for(&seed)[..16]);
                let key = LmsPrivateKey::new(5, 4, id, seed.to_vec())
                    .context("construct LMS signing key")?;
                (Some(key), None)
            }
            Scheme::MlDsa44 => {
                let key = MlDsaSigningKey::from_seed(MlDsaTier::MlDsa44, seed);
                (None, Some(key))
            }
        };
        Ok(Self {
            scheme,
            lms,
            mldsa,
            seed,
            lms_otk_index: 0,
        })
    }

    /// The scheme this signer uses.
    #[must_use]
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The signing public key bytes for this key.
    ///
    /// # Errors
    ///
    /// If key material is somehow missing (an internal invariant).
    pub fn public_key(&mut self) -> Result<Vec<u8>> {
        match self.scheme {
            Scheme::Lms => Ok(self
                .lms
                .as_mut()
                .ok_or_else(|| anyhow!("LMS key missing"))?
                .lms_public_key()),
            Scheme::MlDsa44 => Ok(self
                .mldsa
                .as_ref()
                .ok_or_else(|| anyhow!("ML-DSA key missing"))?
                .public_key()),
        }
    }

    /// Sign a Signed Tree Head, self-verifying through [`translog`] before
    /// returning. Advances the LMS one-time-key index for the LMS scheme.
    ///
    /// # Errors
    ///
    /// If signing fails, or — the important case — if the produced signature
    /// does not verify under `translog`'s verifier over the canonical STH bytes.
    pub fn sign(&mut self, sth: &SignedTreeHead) -> Result<SignedSth> {
        let mut message = [0u8; translog::STH_SIGNED_LEN];
        sth.serialize(&mut message);

        match self.scheme {
            Scheme::Lms => {
                let key = self
                    .lms
                    .as_mut()
                    .ok_or_else(|| anyhow!("LMS key missing"))?;
                let public_key = key.lms_public_key();
                let q = self.lms_otk_index;
                // Derive a deterministic 32-byte randomizer so the signature is
                // reproducible run to run; LMS needs an n-byte C value.
                let randomizer = derive_randomizer(&self.seed, q);
                let signature = key
                    .sign(&message, Some(q), Some(randomizer))
                    .context("LMS sign STH")?;
                self.lms_otk_index = self
                    .lms_otk_index
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("LMS one-time-key index exhausted"))?;

                // Self-verify with the device verifier before returning.
                let parsed = pqverify::lms::PublicKey::parse(&public_key)
                    .map_err(|e| anyhow!("parse own LMS public key: {e:?}"))?;
                if translog::verify_sth(&parsed, sth, &signature).is_err() {
                    bail!("self-verification of the LMS STH signature FAILED");
                }

                let log_id = log_id_for(&public_key);
                Ok(SignedSth {
                    scheme: Scheme::Lms,
                    public_key,
                    signature,
                    log_id,
                })
            }
            Scheme::MlDsa44 => {
                let key = self
                    .mldsa
                    .as_ref()
                    .ok_or_else(|| anyhow!("ML-DSA key missing"))?;
                let public_key = key.public_key();
                // STH signatures use an EMPTY FIPS 204 context; the domain
                // separation lives in STH_DOMAIN_TAG inside the message.
                let signature = key.sign(&message, &[]).context("ML-DSA sign STH")?;

                let parsed = pqverify::mldsa::PublicKey::parse(&public_key)
                    .map_err(|e| anyhow!("parse own ML-DSA public key: {e:?}"))?;
                if translog::verify_sth_mldsa(&parsed, sth, &signature).is_err() {
                    bail!("self-verification of the ML-DSA STH signature FAILED");
                }

                let log_id = log_id_for(&public_key);
                Ok(SignedSth {
                    scheme: Scheme::MlDsa44,
                    public_key,
                    signature,
                    log_id,
                })
            }
        }
    }
}

/// A deterministic LMS randomizer `C`: `SHA-256("blockle-log/C" || seed || q)`.
fn derive_randomizer(seed: &[u8; 32], q: u32) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"blockle-log/C");
    h.update(seed);
    h.update(q.to_be_bytes());
    h.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sth(root: [u8; 32], log_id: [u8; 32]) -> SignedTreeHead {
        SignedTreeHead {
            tree_size: 7,
            root_hash: root,
            timestamp: 1_765_000_000,
            log_id,
        }
    }

    #[test]
    fn lms_sign_self_verifies() {
        let mut signer = SthSigner::from_seed(Scheme::Lms, [0x2a; 32]).unwrap();
        let pk = signer.public_key().unwrap();
        let log_id = log_id_for(&pk);
        let sth = sample_sth([0x11; 32], log_id);
        let signed = signer.sign(&sth).unwrap();
        // sign() already self-verified; re-check from the outside too.
        let key = pqverify::lms::PublicKey::parse(&signed.public_key).unwrap();
        assert_eq!(translog::verify_sth(&key, &sth, &signed.signature), Ok(()));
        // Reproducible public key and signature for a fixed seed/index.
        let mut signer2 = SthSigner::from_seed(Scheme::Lms, [0x2a; 32]).unwrap();
        let signed2 = signer2.sign(&sth).unwrap();
        assert_eq!(signed.public_key, signed2.public_key);
        assert_eq!(signed.signature, signed2.signature);
    }

    #[test]
    fn lms_two_heads_use_distinct_otks() {
        let mut signer = SthSigner::from_seed(Scheme::Lms, [0x7u8; 32]).unwrap();
        let pk = signer.public_key().unwrap();
        let log_id = log_id_for(&pk);
        let a = signer.sign(&sample_sth([0x01; 32], log_id)).unwrap();
        let b = signer.sign(&sample_sth([0x02; 32], log_id)).unwrap();
        // Different OTK index and different message -> different signatures.
        assert_ne!(a.signature, b.signature);
    }

    #[test]
    fn mldsa_sign_self_verifies() {
        let mut signer = SthSigner::from_seed(Scheme::MlDsa44, [0x33; 32]).unwrap();
        let pk = signer.public_key().unwrap();
        let log_id = log_id_for(&pk);
        let sth = sample_sth([0x44; 32], log_id);
        let signed = signer.sign(&sth).unwrap();
        let key = pqverify::mldsa::PublicKey::parse(&signed.public_key).unwrap();
        assert_eq!(
            translog::verify_sth_mldsa(&key, &sth, &signed.signature),
            Ok(())
        );
    }
}
