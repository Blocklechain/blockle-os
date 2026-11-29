//! Signing a measurement, and being precise about what that is worth.
//!
//! [`crate::measure`] produces a digest. This module binds that digest to an
//! identity by signing a fixed-layout record with ML-DSA-44, and verifies the
//! result back through [`pqverify`] — the same verifier the microcontroller
//! firmware product uses, running on bare metal with no heap.
//!
//! # Read this before quoting anything this module produces
//!
//! **What comes out of here is a signed self-measurement. It is not a
//! hardware-rooted attestation, and the difference is the whole security
//! story.** [`TRUST_STATEMENT`] is printed verbatim at every boot so that the
//! claim and the artifact can never be separated. The short version:
//!
//! * The digest is computed by the code it describes. Code that was already
//!   modified before it ran can report whatever digest it likes. A measurement
//!   is only evidence against *later* corruption, or against an honest mistake.
//! * The signing seed is a compile-time constant in this image's `.rodata`
//!   ([`DEVELOPMENT_SEED`]). Anyone who can read the image can rederive the
//!   private key and produce a signature indistinguishable from this one. The
//!   signature proves the record was signed by whoever holds the seed, and the
//!   seed is public.
//! * There is no TPM, no secure element, no OTP, no immutable first-stage ROM,
//!   no PCR to extend, and no event log. Nothing measured this image before it
//!   ran.
//!
//! What it *is* good for, which is not nothing: it fixes the record format and
//! the signing and verification code paths; it demonstrates ML-DSA-44 signing
//! and verification in a `no_std`, no-allocator, pre-OS environment; and the
//! digest it reports is checkable against a build you have, which catches a
//! corrupted or substituted image in transit. The step that makes it an
//! attestation is replacing [`DEVELOPMENT_SEED`] with a key the device cannot
//! read, and that step needs hardware this build does not have.
//!
//! # Deterministic signing
//!
//! Signatures here come from FIPS 204's deterministic variant: the `rnd` input
//! to `ML-DSA.Sign_internal` is 32 zero bytes, which `fips204` exposes as
//! `try_sign_with_seed`. Two reasons.
//!
//! The first is that there is no random number generator. A PVH handover gives
//! a stack and a register; there is no entropy source, `getrandom` has no
//! implementation on a bare-metal target, and inventing one out of the
//! timestamp counter would be a worse answer than not needing one. The
//! deterministic variant is specified precisely so that a verifier does not
//! care which was used.
//!
//! The second is that it makes the boot output reproducible. The same image
//! prints the same signature on every run, so `make verify` can compare it
//! against a previous run and a human can tell at a glance that nothing moved.
//!
//! The trade is real and standard: hedged signing exists because a fault during
//! signing is harder to exploit when the nonce is unpredictable. For a stub
//! whose private key is printed in its own source, that is not the binding
//! constraint.

use crate::measure::Measurement;

/// The 32-byte seed this build derives its ML-DSA identity from.
///
/// It is ASCII, and it says what it is, because the one thing that must never
/// happen is this constant being mistaken for a key. It lives in `.rodata`,
/// inside the measured region, and the boot log prints its address so that the
/// claim "the private key is in this image" can be checked rather than taken on
/// faith.
///
/// A device with a secure element replaces this with a key generated inside
/// that element and never exported. A device without one has no way to keep a
/// secret from software that runs before it, and so has no attestation
/// identity — which is a conclusion to state rather than to paper over with a
/// seed hidden in a different section.
pub const DEVELOPMENT_SEED: [u8; 32] = *b"BLOCKLE-OS DEVELOPMENT SEED v1\0\0";

/// The `rnd` input to FIPS 204 signing: 32 zero bytes, the deterministic
/// variant. See the module docs.
///
/// Only reachable with `attest` on, because without `fips204` there is nothing
/// to sign with.
#[cfg(feature = "attest")]
const DETERMINISTIC_RND: [u8; 32] = [0_u8; 32];

/// FIPS 204 context string for boot measurements.
///
/// Domain separation, so that a signature over a boot measurement can never be
/// replayed as a signature over anything else this identity signs — a
/// transaction, a firmware blob, a certificate. ML-DSA takes the context as an
/// input to the message hash, so a verifier using a different context simply
/// does not verify.
pub const CONTEXT: &[u8] = b"blockle-os/boot-measurement/v1";

/// ML-DSA-44 public key length, from [`pqverify::mldsa`].
pub const PUBLIC_KEY_LEN: usize = pqverify::mldsa::ML_DSA_44_PUBLIC_KEY_LEN;
/// ML-DSA-44 signature length, from [`pqverify::mldsa`].
pub const SIGNATURE_LEN: usize = pqverify::mldsa::ML_DSA_44_SIGNATURE_LEN;

/// Length of the signed attestation record.
pub const RECORD_LEN: usize = 100;

/// Magic prefix of an attestation record. 16 bytes including the terminator.
const RECORD_MAGIC: [u8; 16] = *b"BLOCKLE-OS-MEAS\0";

/// Record format version. Bump on any layout change; a verifier must reject a
/// version it does not know rather than parse it optimistically.
const RECORD_VERSION: u16 = 1;

/// Measurement algorithm identifier: SHA-256.
const ALG_MEASURE_SHA256: u8 = 1;

/// Identity algorithm identifier: ML-DSA-44 (FIPS 204), deterministic variant,
/// with [`CONTEXT`].
const ALG_IDENTITY_ML_DSA_44: u8 = 1;

/// What went wrong.
///
/// Coarse, like [`pqverify::Error`], and for the same reason: a boot path has
/// nobody to read fine detail and an attacker should not be handed an oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// This build has no ML-DSA compiled in — the `attest` feature is off.
    /// Distinct from a failure, so a configuration mistake does not read as a
    /// rejected image.
    NotCompiledIn,
    /// A buffer was not the length its format requires.
    BadEncoding,
    /// `fips204` declined to produce a signature.
    SigningFailed,
    /// The signature did not verify. Carries the verifier's own error.
    NotVerified(pqverify::Error),
}

impl Error {
    /// A short, non-allocating description. Safe to print from a bootloader.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Error::NotCompiledIn => "ML-DSA not compiled into this build",
            Error::BadEncoding => "malformed encoding",
            Error::SigningFailed => "signing failed",
            Error::NotVerified(inner) => inner.as_str(),
        }
    }
}

/// A fixed-layout, domain-separated record binding a measurement to an
/// identity. This is the byte string that gets signed.
///
/// Layout, all integers big-endian:
///
/// | offset | len | field |
/// |---|---|---|
/// | 0  | 16 | `"BLOCKLE-OS-MEAS\0"` |
/// | 16 | 2  | format version (1) |
/// | 18 | 1  | measurement algorithm (1 = SHA-256) |
/// | 19 | 1  | identity algorithm (1 = ML-DSA-44) |
/// | 20 | 8  | image base address |
/// | 28 | 8  | image length in bytes |
/// | 36 | 32 | SHA-256 over the image |
/// | 68 | 32 | SHA-256 over the 1312-byte public key |
///
/// Three things about this layout are deliberate.
///
/// **It is fixed-size and self-describing.** 100 bytes with no length prefixes
/// and no optional fields, so parsing it needs no allocator and cannot be
/// confused by a length that disagrees with the data. The algorithm identifiers
/// are present so that a future record signed with a different scheme is
/// rejected by a verifier that does not know it, rather than silently
/// interpreted.
///
/// **The base address and length are inside the signature.** A digest on its
/// own is a digest of unknown bytes. Signing the range as well means a
/// signature over a 2 KiB fragment cannot be presented as a signature over the
/// whole image.
///
/// **The public key is bound in by digest.** Without it, a signature plus a
/// record says "someone signed this"; with it, the record names which identity
/// it was signed under, so a signature cannot be re-presented alongside a
/// different public key. The digest rather than the key itself keeps the signed
/// body at 100 bytes instead of 1380.
#[derive(Clone, Copy)]
pub struct Record([u8; RECORD_LEN]);

impl Record {
    /// Build a record from a measurement and the identity's public key.
    ///
    /// Takes the public key bytes, not a digest, so that the only place the
    /// binding is computed is here — a caller cannot pass the digest of a
    /// different key than the one it is about to sign with.
    ///
    /// # Errors
    ///
    /// [`Error::BadEncoding`] if `public_key` is not [`PUBLIC_KEY_LEN`] bytes.
    pub fn new(measurement: &Measurement, public_key: &[u8]) -> Result<Self, Error> {
        if public_key.len() != PUBLIC_KEY_LEN {
            return Err(Error::BadEncoding);
        }
        let key_digest = crate::measure::digest_of(public_key);

        let mut buffer = [0_u8; RECORD_LEN];
        let mut cursor = Cursor::new(&mut buffer);
        cursor.put(&RECORD_MAGIC)?;
        cursor.put(&RECORD_VERSION.to_be_bytes())?;
        cursor.put(&[ALG_MEASURE_SHA256])?;
        cursor.put(&[ALG_IDENTITY_ML_DSA_44])?;
        cursor.put(&measurement.base.to_be_bytes())?;
        cursor.put(&measurement.len.to_be_bytes())?;
        cursor.put(&measurement.digest)?;
        cursor.put(&key_digest)?;
        if !cursor.is_full() {
            // Only reachable if RECORD_LEN and the field list disagree, which
            // is a bug in this file rather than bad input.
            return Err(Error::BadEncoding);
        }
        Ok(Self(buffer))
    }

    /// The record as the bytes that are signed.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; RECORD_LEN] {
        &self.0
    }

    /// A copy with one bit flipped, for use as a negative control.
    ///
    /// A verifier that returns `Ok` unconditionally passes every positive test
    /// there is, including the official vectors. The only way to tell the
    /// difference from inside the boot path is to hand it something that must
    /// fail and check that it does — so the stub signs a record, verifies it,
    /// then verifies this against the same signature and requires a rejection.
    ///
    /// The flip is in the image digest (offset 36), the field an attacker would
    /// actually want to change.
    #[must_use]
    pub fn with_flipped_digest_bit(&self) -> Self {
        let mut copy = self.0;
        if let Some(byte) = copy.get_mut(36) {
            *byte ^= 0x01;
        }
        Self(copy)
    }
}

/// A bounds-checked forward writer.
///
/// Exists so that building the record needs no indexing and no arithmetic that
/// could overflow — `get_mut(range)` returns `None` instead of panicking, and
/// `checked_add` refuses to wrap. The record is 100 bytes and the fields are
/// constants, so none of these branches can be hit by a correct build; they are
/// here because the crate's rule is that panicking constructs do not appear,
/// not that they are unlikely to fire.
struct Cursor<'a> {
    buffer: &'a mut [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    const fn new(buffer: &'a mut [u8]) -> Self {
        Self { buffer, at: 0 }
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let end = self.at.checked_add(bytes.len()).ok_or(Error::BadEncoding)?;
        let slot = self
            .buffer
            .get_mut(self.at..end)
            .ok_or(Error::BadEncoding)?;
        slot.copy_from_slice(bytes);
        self.at = end;
        Ok(())
    }

    fn is_full(&self) -> bool {
        self.at == self.buffer.len()
    }
}

/// The statement printed at every boot, alongside the signature.
///
/// It is a constant in this module, not a line in a README, because the one
/// place a claim about an attestation needs to appear is next to the
/// attestation. A README can be skipped; the serial log cannot be, and anyone
/// who copies the signature out of it copies this with it.
pub const TRUST_STATEMENT: &str = "\
  This is a SELF-MEASUREMENT, not a hardware-rooted attestation.

  Not trusted, and not claimed:
    * The digest was computed by the code it measures. Modified code can
      report any digest it likes, so this detects accident and corruption
      in transit, not a compromise that was already present at entry.
    * The ML-DSA signing seed is a 32-byte ASCII constant in this image's
      .rodata (address printed above). Anyone who can read the image can
      rederive the private key and forge an identical attestation.
    * No TPM, no secure element, no OTP fuses, no immutable boot ROM, no
      PCRs, no measured-boot event log.
    * Nothing verified this image before it ran. QEMU's PVH loader placed
      it in RAM and jumped to it.
    * No next stage is verified. This stub measures itself and stops.

  Trusted, and demonstrated:
    * The bytes in [base, base+len) hashed to the digest above, at the
      point in execution where the log says so.
    * ML-DSA-44 signing (FIPS 204, deterministic) and verification run in
      a no_std, no-allocator, pre-OS environment, and the verifier rejects
      a one-bit change to the record.
    * The digest is reproducible from the ELF on a host, so a substituted
      or truncated image is detectable by comparison.";

// ---------------------------------------------------------------------------
// The identity. Only exists when ML-DSA is compiled in.
// ---------------------------------------------------------------------------

/// An ML-DSA-44 signing identity derived from a 32-byte seed.
///
/// Holds the expanded private key by value — `fips204` stores key material as
/// arrays of polynomial coefficients, so this struct is tens of kilobytes and
/// belongs on a stack sized for it. See the stack reservation in `src/arch.rs`
/// and the measured figure from [`crate::x86::stack`].
///
/// The public key is kept in its serialised 1312-byte form rather than as
/// `fips204`'s expanded type, because that is what gets printed, what gets
/// bound into the record, and what [`pqverify`] parses. Verification goes
/// through the wire format, which is the path a real verifier takes.
#[cfg(feature = "attest")]
pub struct Identity {
    private: fips204::ml_dsa_44::PrivateKey,
    public_bytes: [u8; PUBLIC_KEY_LEN],
}

#[cfg(feature = "attest")]
impl Identity {
    /// Derive an identity from a 32-byte seed.
    ///
    /// Deterministic: `ML-DSA.KeyGen_internal` is a function of the seed, so
    /// the same seed always gives the same key pair. That is what makes
    /// [`DEVELOPMENT_SEED`] a usable stand-in for a provisioned key, and also
    /// what makes it useless as a secret.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        use fips204::traits::{KeyGen, SerDes};

        let (public, private) = fips204::ml_dsa_44::KG::keygen_from_seed(seed);
        Self {
            private,
            public_bytes: public.into_bytes(),
        }
    }

    /// The serialised public key — [`PUBLIC_KEY_LEN`] bytes.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public_bytes
    }

    /// Sign a record, deterministically, under [`CONTEXT`].
    ///
    /// # Errors
    ///
    /// [`Error::SigningFailed`] if `fips204` declines. It can only do so for a
    /// context longer than 255 bytes or an internal failure; [`CONTEXT`] is a
    /// constant well under that, so this is an error that exists to be
    /// propagated rather than to occur.
    pub fn sign(&self, record: &Record) -> Result<[u8; SIGNATURE_LEN], Error> {
        use fips204::traits::Signer;

        self.private
            .try_sign_with_seed(&DETERMINISTIC_RND, record.as_bytes(), CONTEXT)
            .map_err(|_| Error::SigningFailed)
    }
}

/// Verify a record and signature the way a third party would: from the
/// serialised public key, through [`pqverify`].
///
/// Deliberately not a method on [`Identity`], and deliberately not going
/// through `fips204`'s own verifier. This is the function the microcontroller
/// product ships — the same `pqverify::mldsa` entry point, with the same inputs
/// it would get over a wire — so the boot log's "verified" line exercises the
/// code that matters rather than a convenience path that happens to agree with
/// the signer.
///
/// # Errors
///
/// [`Error::NotVerified`] with the verifier's own error, which distinguishes a
/// bad signature from a malformed input and from a build with ML-DSA left out.
pub fn verify(public_key: &[u8], record: &Record, signature: &[u8]) -> Result<(), Error> {
    pqverify::mldsa::verify_ml_dsa_44_with_context(
        public_key,
        record.as_bytes(),
        signature,
        CONTEXT,
    )
    .map_err(Error::NotVerified)
}

/// Whether this build can sign at all.
#[must_use]
pub const fn can_sign() -> bool {
    cfg!(feature = "attest")
}
