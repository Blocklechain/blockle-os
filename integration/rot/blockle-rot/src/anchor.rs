//! Root-of-trust provisioning: the key anchor in OTP, and the boot-time check
//! against it.
//!
//! # Where chains of trust are usually lost
//!
//! Not in the cryptography. In the factory.
//!
//! The root public key's integrity *is* the chain of trust — a device that can
//! be made to verify against an attacker's key has no verified boot, whatever
//! algorithm it verifies with. And the moment that integrity is established is
//! a step on a production line, performed by a tool nobody audited, on a part
//! that a minute earlier had nothing in it.
//!
//! The failures are mundane and they are all common:
//!
//! * the key is written to flash and the OTP step is skipped, so the anchor is
//!   whatever flash currently holds;
//! * the digest is programmed but the lock bit is not, so the anchor is
//!   writable by anything that gets a foothold;
//! * the key is right and the *slot index* is wrong, so the device trusts a
//!   slot the vendor considers spare;
//! * a part is re-provisioned during rework and the second key silently
//!   coexists with the first;
//! * the programming is interrupted and the part ships with half a digest.
//!
//! Every one of those produces a device that boots, passes a signature check,
//! and has no root of trust. So this module's design criterion is not "is the
//! comparison correct" — it is "which of these states can a device distinguish,
//! and does each one fail closed". The status word's fixed patterns, the
//! all-zero/all-ones digest sentinels, the lock-required policy flag and the
//! refusal to re-provision are all answers to that list.
//!
//! # The shape
//!
//! * the **digest** of the root key record lives in OTP (32 bytes per slot);
//! * the **key** lives in flash, where there is room for it;
//! * at boot the key is hashed and compared against the digest through
//!   `pqverify::fi::checked_bytes_eq`, producing a verdict that is combined
//!   with the signature's.
//!
//! `crate::layout` has the argument for the digest rather than the key, and the
//! byte map.
//!
//! # Why the digest is domain-separated and bound to the slot
//!
//! The preimage is not the key bytes. It is
//!
//! ```text
//! "BlockleOS/rot/root-key/v1" || slot_index(u32 BE) || kind(u8) || 0x00 || key_len(u32 BE) || key
//! ```
//!
//! Each field is there to stop a specific substitution:
//!
//! * **the domain tag** — a SHA-256 digest computed elsewhere in this system
//!   (an image hash, a measurement, an attestation record) can never equal a
//!   key anchor, so a value an attacker can get published through one mechanism
//!   is not usable in the other.
//! * **the slot index** — a key provisioned into slot 1 does not match slot 0's
//!   anchor even if the bytes are copied there. Without it, a digest is
//!   slot-independent and a revoked key's digest, re-presented as the other
//!   slot, verifies.
//! * **the kind** — the same bytes parsed as LMS and as the first 56 bytes of
//!   an ML-DSA key are two different public keys. Binding the kind means the
//!   anchor commits to how the key will be interpreted, not only to its bytes.
//! * **the length prefix** — without it, `kind=1,key=AB` and `kind=1,key=A`
//!   followed by a `B` from somewhere else are the same byte string.
//!   Length-prefixing makes the encoding injective, which is the property a
//!   hash input needs and the one that concatenation alone does not have.

use sha2::{Digest as _, Sha256};

use pqverify::fi::{FaultEntropy, VerifyVerdict};

use crate::layout::{Digest, Layout, Policy, DIGEST_LEN, POLICY_REQUIRE_SLOT_LOCK, STATUS_LEN};
use crate::otp::{BackendClass, OtpBackend, Region};
use crate::RotError;

/// The domain tag that starts every key-anchor preimage.
pub const DOMAIN_TAG: &[u8] = b"BlockleOS/rot/root-key/v1";

/// Longest root public key this crate will hash, in bytes.
///
/// Above every key length in play — ML-DSA-87's is 2592 — and far below
/// anything that could make the length arithmetic wrap. A bound exists because
/// the key length is read out of flash before anything has been verified, and
/// an unbounded length there is an unbounded loop in a bootloader.
pub const MAX_KEY_LEN: usize = 8192;

/// What scheme a provisioned key is for.
///
/// Burned into the slot's status word at provisioning time and bound into the
/// digest, so a device knows which verifier to hand the key to and an attacker
/// cannot make it hand the bytes to a different one.
///
/// Discriminants are stable and are what appears in OTP. Append; never
/// renumber — a renumbered variant means every part already in the field is
/// now provisioned for a scheme nobody intended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum KeyKind {
    /// A bare LMS public key, RFC 8554 §5.3. 56 bytes.
    Lms = 1,
    /// An HSS public key, RFC 8554 §6.1. 60 bytes.
    Hss = 2,
    /// ML-DSA-44, FIPS 204. 1312 bytes.
    MlDsa44 = 3,
    /// ML-DSA-65, FIPS 204. 1952 bytes.
    MlDsa65 = 4,
    /// ML-DSA-87, FIPS 204. 2592 bytes.
    MlDsa87 = 5,
}

impl KeyKind {
    /// The stored byte.
    // The only `as` in this module, on a fieldless `#[repr(u8)]` enum whose
    // discriminants are all written out above: it reads a value that is
    // already a `u8`. Stable Rust has no non-cast way to read a discriminant.
    #[allow(clippy::as_conversions)]
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decode a stored byte.
    ///
    /// # Errors
    ///
    /// [`RotError::Malformed`] for a value this build does not define. Not
    /// "unsupported": a status word naming a kind this firmware does not know
    /// is a device whose anchor this firmware cannot interpret, and guessing is
    /// how a key gets handed to the wrong verifier.
    pub const fn from_code(code: u8) -> Result<Self, RotError> {
        match code {
            1 => Ok(KeyKind::Lms),
            2 => Ok(KeyKind::Hss),
            3 => Ok(KeyKind::MlDsa44),
            4 => Ok(KeyKind::MlDsa65),
            5 => Ok(KeyKind::MlDsa87),
            _ => Err(RotError::Malformed),
        }
    }

    /// The exact public-key length this kind requires, in bytes.
    ///
    /// Checked before hashing, so a truncated or padded key in flash is a
    /// clear error rather than a digest that happens not to match.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            // RFC 8554 §5.3: u32 lms_type, u32 lmots_type, I[16], T[1][32].
            // The same for every parameter set in the registry.
            KeyKind::Lms => 56,
            // §6.1: u32 levels, then an LMS public key.
            KeyKind::Hss => 60,
            // FIPS 204.
            KeyKind::MlDsa44 => 1312,
            KeyKind::MlDsa65 => 1952,
            KeyKind::MlDsa87 => 2592,
        }
    }

    /// A short label for a boot log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            KeyKind::Lms => "LMS",
            KeyKind::Hss => "HSS",
            KeyKind::MlDsa44 => "ML-DSA-44",
            KeyKind::MlDsa65 => "ML-DSA-65",
            KeyKind::MlDsa87 => "ML-DSA-87",
        }
    }
}

/// A root public key as it sits in flash, with the scheme it is for.
#[derive(Debug, Clone, Copy)]
pub struct RootKeyRecord<'a> {
    kind: KeyKind,
    bytes: &'a [u8],
}

impl<'a> RootKeyRecord<'a> {
    /// Name a key.
    ///
    /// # Errors
    ///
    /// [`RotError::BufferSize`] if `bytes` is not exactly
    /// [`KeyKind::key_len`] for `kind`, or longer than [`MAX_KEY_LEN`].
    pub const fn new(kind: KeyKind, bytes: &'a [u8]) -> Result<Self, RotError> {
        if bytes.len() != kind.key_len() || bytes.len() > MAX_KEY_LEN {
            return Err(RotError::BufferSize);
        }
        Ok(Self { kind, bytes })
    }

    /// The scheme.
    #[must_use]
    pub const fn kind(self) -> KeyKind {
        self.kind
    }

    /// The key bytes.
    #[must_use]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }
}

/// Compute a slot's anchor digest for a key record.
///
/// The preimage is the one in the module documentation. This is the function a
/// factory provisioning tool and a booting device both run, and the only reason
/// they agree is that it is one function in one place.
#[must_use]
pub fn anchor_digest(slot: u32, record: RootKeyRecord<'_>) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_TAG);
    hasher.update(slot.to_be_bytes());
    hasher.update([record.kind().code(), 0x00]);
    // The length is prefixed as a u32 even though `RootKeyRecord::new` has
    // already pinned it to the kind's fixed length. Belt and braces, and it
    // means the encoding stays injective if a future kind has a variable
    // length.
    let len = u32::try_from(record.bytes().len()).unwrap_or(u32::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(record.bytes());

    let out = hasher.finalize();
    let mut digest = [0u8; 32];
    // `finalize` returns exactly 32 bytes for SHA-256, so the copy is
    // total. Written as a zip rather than an indexed copy because
    // `clippy::indexing_slicing` is denied and a bootloader has no business
    // panicking on a slice length.
    for (dst, src) in digest.iter_mut().zip(&out) {
        *dst = *src;
    }
    digest
}

// ---------------------------------------------------------------------------
// The slot status word
// ---------------------------------------------------------------------------

/// Low byte of a provisioned slot's status word.
///
/// `0xA5` — four of eight bits set. The weight matters: an erased byte (`0x00`)
/// and a stuck-at-ones byte (`0xFF`) are both wrong, and so is any single bit
/// flip in either direction.
pub const STATUS_TAG_LO: u8 = 0xA5;

/// High byte of a provisioned slot's status word. `0xC3`, a different four-bit
/// pattern, so the two tag bytes cannot be confused with each other.
pub const STATUS_TAG_HI: u8 = 0xC3;

/// The revocation byte before revocation: erased.
pub const STATUS_UNREVOKED: u8 = 0x00;

/// The revocation byte, once revoked. `0x5A`.
///
/// Zero until revoked. `0x00 -> 0x5A` only sets bits, which is the only
/// transition one-time-programmable memory can make — so revocation is
/// expressible, and irreversible, which is what revocation should be.
pub const STATUS_REVOKED: u8 = 0x5A;

/// What a slot's status word says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotState {
    /// Erased. No key has been provisioned here.
    ///
    /// The expected state of a part that came off the reel, and of every slot
    /// a product has not used yet. Never trusted, and distinguished from
    /// [`SlotState::Malformed`] so that a factory tool can tell "provision me"
    /// from "scrap me".
    Empty,
    /// Provisioned and trusted, for the named scheme.
    Active(KeyKind),
    /// Provisioned and revoked. The key may be genuine; it is not trusted.
    Revoked(KeyKind),
    /// Not a legal status word.
    ///
    /// A stuck-at-ones read, a partially programmed word, a wrong-polarity
    /// port, or a kind byte this build does not define. Fails closed.
    Malformed,
}

impl SlotState {
    /// Whether a key in this slot may be used to verify an image.
    ///
    /// `true` for exactly [`SlotState::Active`]. One function, so a reader can
    /// check by eye that `Revoked`, `Empty` and `Malformed` are all on the deny
    /// side.
    #[must_use]
    pub const fn is_trusted(self) -> bool {
        matches!(self, SlotState::Active(_))
    }

    /// The scheme, where the slot names one.
    #[must_use]
    pub const fn kind(self) -> Option<KeyKind> {
        match self {
            SlotState::Active(kind) | SlotState::Revoked(kind) => Some(kind),
            SlotState::Empty | SlotState::Malformed => None,
        }
    }
}

/// Decode a status word.
///
/// Byte order is big-endian, like everything else here: `[TAG_HI, kind,
/// revoked, TAG_LO]`.
///
/// Returns [`SlotState::Malformed`] rather than an error, because "this slot is
/// not usable" is a state a caller has to handle alongside empty and revoked,
/// and three of the four states are denials anyway.
#[must_use]
pub fn decode_status(word: [u8; 4]) -> SlotState {
    let [tag_hi, kind_byte, revoked, tag_lo] = word;

    if tag_hi == 0 && kind_byte == 0 && revoked == 0 && tag_lo == 0 {
        return SlotState::Empty;
    }
    if tag_hi != STATUS_TAG_HI || tag_lo != STATUS_TAG_LO {
        return SlotState::Malformed;
    }
    let Ok(kind) = KeyKind::from_code(kind_byte) else {
        return SlotState::Malformed;
    };
    match revoked {
        0x00 => SlotState::Active(kind),
        STATUS_REVOKED => SlotState::Revoked(kind),
        // Anything else in the revocation byte is a partially programmed
        // revocation or a disturbed bit. A half-revoked slot is not an active
        // slot.
        _ => SlotState::Malformed,
    }
}

/// The status word for a freshly provisioned slot.
#[must_use]
pub fn encode_status(kind: KeyKind) -> [u8; 4] {
    [STATUS_TAG_HI, kind.code(), 0x00, STATUS_TAG_LO]
}

/// The status word for a revoked slot.
#[must_use]
pub fn encode_status_revoked(kind: KeyKind) -> [u8; 4] {
    [STATUS_TAG_HI, kind.code(), STATUS_REVOKED, STATUS_TAG_LO]
}

/// Whether a digest is one of the two reserved sentinels.
///
/// All-zero is an erased region; all-ones is a stuck bus. Neither can be a real
/// anchor, and checking is free.
///
/// Finding a key whose record hashes to either value would be a second-preimage
/// break of SHA-256, so this check is not what stands between an attacker and
/// the anchor. What it does is stop an *unprovisioned or broken* device from
/// ever reaching the comparison, so that "the digest matched" cannot be
/// satisfied by a region that holds no digest.
#[must_use]
pub fn is_sentinel_digest(digest: &Digest) -> bool {
    let mut zeros: u32 = 0;
    let mut ones: u32 = 0;
    for byte in digest {
        zeros = zeros.wrapping_add(u32::from(*byte == 0x00));
        ones = ones.wrapping_add(u32::from(*byte == 0xFF));
    }
    zeros == DIGEST_LEN || ones == DIGEST_LEN
}

/// One key slot, as read from the anchor store.
#[derive(Debug, Clone, Copy)]
pub struct SlotRecord {
    index: u32,
    digest: Digest,
    state: SlotState,
    locked: Option<bool>,
}

impl SlotRecord {
    /// Build a record. For backends that are not this crate's OTP adapter —
    /// a secure element with its own slot storage, say.
    #[must_use]
    pub const fn new(index: u32, digest: Digest, state: SlotState, locked: Option<bool>) -> Self {
        Self {
            index,
            digest,
            state,
            locked,
        }
    }

    /// Which slot.
    #[must_use]
    pub const fn index(self) -> u32 {
        self.index
    }

    /// The provisioned digest.
    #[must_use]
    pub const fn digest(self) -> Digest {
        self.digest
    }

    /// What the status word says.
    #[must_use]
    pub const fn state(self) -> SlotState {
        self.state
    }

    /// Whether the slot is locked against further programming, where the
    /// backend can tell. `None` means the part has no lock mechanism, which is
    /// a true answer and a fact about the product's security posture.
    #[must_use]
    pub const fn locked(self) -> Option<bool> {
        self.locked
    }
}

/// Reading provisioned key anchors.
///
/// The read half, like [`crate::SecurityCounter`]: a bootloader handed one of
/// these cannot provision, revoke or lock anything.
pub trait KeyAnchors {
    /// What is storing the anchors. See [`BackendClass`].
    const CLASS: BackendClass;

    /// What is storing the anchors, as answered at runtime. Defaults to
    /// [`KeyAnchors::CLASS`]; see [`crate::OtpBackend::class`] for the one case
    /// that overrides it.
    fn class(&self) -> BackendClass {
        Self::CLASS
    }

    /// How many slots this store has.
    fn slot_count(&self) -> u32;

    /// Read slot `index`.
    ///
    /// # Errors
    ///
    /// [`RotError::IndexOutOfRange`] for an index outside the store,
    /// [`RotError::Fault`] if a double read disagreed, [`RotError::Backend`]
    /// for a hardware failure.
    fn slot(&self, index: u32, entropy: &mut dyn FaultEntropy) -> Result<SlotRecord, RotError>;
}

/// Provisioning key anchors. The factory half.
pub trait KeyAnchorsWrite: KeyAnchors {
    /// Program slot `index` with `digest` for `kind`.
    ///
    /// # Errors
    ///
    /// [`RotError::AlreadyProvisioned`] if the slot is not empty,
    /// [`RotError::Locked`] if it is locked, [`RotError::Backend`] for a
    /// programming failure.
    fn provision(&mut self, index: u32, digest: &Digest, kind: KeyKind) -> Result<(), RotError>;

    /// Revoke slot `index`, irreversibly.
    ///
    /// # Errors
    ///
    /// [`RotError::NotProvisioned`] if the slot is empty, [`RotError::Locked`]
    /// if the status word can no longer be programmed, [`RotError::Backend`]
    /// for a failure.
    fn revoke(&mut self, index: u32) -> Result<(), RotError>;

    /// Lock slot `index` against further programming.
    ///
    /// # Errors
    ///
    /// [`RotError::Unsupported`] on a part with no lock mechanism,
    /// [`RotError::Backend`] for a failure.
    fn lock(&mut self, index: u32) -> Result<(), RotError>;
}

/// Key anchors in an OTP region, read-only.
#[derive(Debug)]
pub struct OtpAnchors<'a, B> {
    backend: &'a B,
    layout: Layout,
}

impl<'a, B: OtpBackend> OtpAnchors<'a, B> {
    /// Open the anchors in `backend` under `layout`.
    ///
    /// # Errors
    ///
    /// [`RotError::IndexOutOfRange`] if the backend is smaller than the layout
    /// needs.
    pub fn open(backend: &'a B, layout: Layout) -> Result<Self, RotError> {
        layout.check_capacity(backend.capacity())?;
        Ok(Self { backend, layout })
    }

    fn read_slot(
        &self,
        index: u32,
        entropy: &mut dyn FaultEntropy,
    ) -> Result<SlotRecord, RotError> {
        let digest_offset = self.layout.slot_digest_offset(index)?;
        let status_offset = self.layout.slot_status_offset(index)?;

        let mut digest = [0u8; 32];
        let mut digest_again = [0u8; 32];
        crate::otp::read_twice(
            self.backend,
            digest_offset,
            &mut digest,
            &mut digest_again,
            entropy,
        )?;

        let mut status = [0u8; 4];
        let mut status_again = [0u8; 4];
        crate::otp::read_twice(
            self.backend,
            status_offset,
            &mut status,
            &mut status_again,
            entropy,
        )?;

        let state = decode_status(status);

        // A slot that claims to hold a key must hold something that could be
        // one. An active status over an erased or stuck digest is a broken
        // provisioning run, and it must not reach the comparison: the compare
        // would be against 32 bytes of 0x00, and the only thing standing
        // between that and an accept would be SHA-256's second-preimage
        // resistance. That is a strong guarantee to be relying on for a
        // condition that is trivially detectable.
        let state = match state {
            SlotState::Active(_) | SlotState::Revoked(_) if is_sentinel_digest(&digest) => {
                SlotState::Malformed
            }
            other => other,
        };

        let locked = match self.backend.is_locked(Region::KeySlot(index)) {
            Ok(value) => Some(value),
            Err(RotError::Unsupported) => None,
            Err(err) => return Err(err),
        };

        Ok(SlotRecord::new(index, digest, state, locked))
    }
}

impl<B: OtpBackend> KeyAnchors for OtpAnchors<'_, B> {
    const CLASS: BackendClass = B::CLASS;

    fn class(&self) -> BackendClass {
        self.backend.class()
    }

    fn slot_count(&self) -> u32 {
        self.layout.slots()
    }

    fn slot(&self, index: u32, entropy: &mut dyn FaultEntropy) -> Result<SlotRecord, RotError> {
        self.read_slot(index, entropy)
    }
}

/// Key anchors in an OTP region, with the provisioning capability.
#[derive(Debug)]
pub struct OtpAnchorsMut<'a, B> {
    backend: &'a mut B,
    layout: Layout,
}

impl<'a, B: OtpBackend> OtpAnchorsMut<'a, B> {
    /// Open the anchors in `backend` under `layout`, for programming.
    ///
    /// # Errors
    ///
    /// As [`OtpAnchors::open`].
    pub fn open(backend: &'a mut B, layout: Layout) -> Result<Self, RotError> {
        layout.check_capacity(backend.capacity())?;
        Ok(Self { backend, layout })
    }

    /// Borrow the read-only view.
    #[must_use]
    pub fn as_read(&self) -> OtpAnchors<'_, B> {
        OtpAnchors {
            backend: self.backend,
            layout: self.layout,
        }
    }
}

impl<B: OtpBackend> KeyAnchors for OtpAnchorsMut<'_, B> {
    const CLASS: BackendClass = B::CLASS;

    fn class(&self) -> BackendClass {
        self.backend.class()
    }

    fn slot_count(&self) -> u32 {
        self.layout.slots()
    }

    fn slot(&self, index: u32, entropy: &mut dyn FaultEntropy) -> Result<SlotRecord, RotError> {
        self.as_read().read_slot(index, entropy)
    }
}

impl<B: OtpBackend> KeyAnchorsWrite for OtpAnchorsMut<'_, B> {
    fn provision(&mut self, index: u32, digest: &Digest, kind: KeyKind) -> Result<(), RotError> {
        let digest_offset = self.layout.slot_digest_offset(index)?;
        let status_offset = self.layout.slot_status_offset(index)?;

        if is_sentinel_digest(digest) {
            // Refusing to program a sentinel is not about an attacker: it is
            // about a provisioning tool that handed us a zeroed buffer because
            // its own key read failed. That bug ships devices with no anchor
            // and no error, and it is the single most likely way this file's
            // promises get broken in practice.
            return Err(RotError::Malformed);
        }

        // Read without the double-read helper: provisioning runs in a factory
        // on a bench, the failure mode is a tool bug rather than a glitch, and
        // a mismatch here is caught by the verify-after-program step below.
        let mut existing = [0u8; 4];
        self.backend.read(status_offset, &mut existing)?;
        match decode_status(existing) {
            SlotState::Empty => {}
            SlotState::Active(_) | SlotState::Revoked(_) => {
                return Err(RotError::AlreadyProvisioned)
            }
            SlotState::Malformed => return Err(RotError::Malformed),
        }

        // Digest first, status last. The status word is what makes the slot
        // trusted, so if programming is interrupted the part is left with a
        // digest and an empty status — which decodes as `Empty`, is not
        // trusted, and can be provisioned again only after the digest bits
        // already burned are accounted for. The reverse order would leave a
        // trusted status over a partial digest, and that part would fail every
        // boot for the rest of its life.
        self.backend
            .program(Region::KeySlot(index), digest_offset, digest)?;
        self.backend
            .program(Region::KeySlot(index), status_offset, &encode_status(kind))?;

        // Verify after programming. A fuse that did not take is the classic
        // factory escape, and reading back is the only way to know.
        let mut written = [0u8; 32];
        self.backend.read(digest_offset, &mut written)?;
        let mut status = [0u8; 4];
        self.backend.read(status_offset, &mut status)?;

        let digest_ok = pqverify::fi::checked_bytes_eq(digest, &written).classify()
            == pqverify::fi::Verdict3::Accept;
        let status_ok = decode_status(status) == SlotState::Active(kind);
        if !digest_ok || !status_ok {
            return Err(RotError::Backend);
        }
        Ok(())
    }

    fn revoke(&mut self, index: u32) -> Result<(), RotError> {
        let status_offset = self.layout.slot_status_offset(index)?;
        let mut existing = [0u8; 4];
        self.backend.read(status_offset, &mut existing)?;
        let kind = match decode_status(existing) {
            SlotState::Active(kind) => kind,
            // Already revoked: idempotent on purpose. A revocation campaign
            // across a fleet will be run twice by somebody.
            SlotState::Revoked(_) => return Ok(()),
            SlotState::Empty => return Err(RotError::NotProvisioned),
            SlotState::Malformed => return Err(RotError::Malformed),
        };
        self.backend.program(
            Region::KeySlot(index),
            status_offset,
            &encode_status_revoked(kind),
        )?;

        let mut after = [0u8; 4];
        self.backend.read(status_offset, &mut after)?;
        if decode_status(after) != SlotState::Revoked(kind) {
            return Err(RotError::Backend);
        }
        Ok(())
    }

    fn lock(&mut self, index: u32) -> Result<(), RotError> {
        // Bounds-check through the layout before touching the hardware, so a
        // lock on a slot that does not exist cannot be a lock on something
        // else.
        let _ = self.layout.slot_status_offset(index)?;
        self.backend.lock(Region::KeySlot(index))
    }
}

// ---------------------------------------------------------------------------
// The boot-time check
// ---------------------------------------------------------------------------

/// A root key that has been compared against its OTP anchor.
///
/// Carries the verdict, not a decision. Holding one of these does **not** mean
/// the key is trusted — the verdict inside may be a reject or a fault, and it
/// is combined with the signature's verdict in [`crate::authorize_boot`]
/// before anything is authorised.
///
/// The reason the key bytes travel inside this type is sequencing: the only way
/// to get a key out of it is [`AnchoredKey::key`], which is reachable from a
/// signature-verification closure that [`crate::authorize_boot`] calls, so a
/// caller following the intended shape cannot verify a signature against a key
/// that was never checked against the anchor. A caller can of course verify
/// against any bytes it likes by not using this crate; the type makes the right
/// thing the easy thing, which is all a type can do.
#[derive(Debug, Clone, Copy)]
pub struct AnchoredKey<'a> {
    verdict: VerifyVerdict,
    record: RootKeyRecord<'a>,
    slot: u32,
    state: SlotState,
    locked: Option<bool>,
}

impl<'a> AnchoredKey<'a> {
    /// The verdict from comparing the key's digest against the OTP anchor.
    pub const fn verdict(self) -> VerifyVerdict {
        self.verdict
    }

    /// The key record.
    #[must_use]
    pub const fn key(self) -> RootKeyRecord<'a> {
        self.record
    }

    /// Which slot it was checked against.
    #[must_use]
    pub const fn slot(self) -> u32 {
        self.slot
    }

    /// What the slot's status word said.
    #[must_use]
    pub const fn state(self) -> SlotState {
        self.state
    }

    /// Whether the slot is locked, where the backend can tell.
    #[must_use]
    pub const fn locked(self) -> Option<bool> {
        self.locked
    }

    /// The verdict as a result.
    ///
    /// # Errors
    ///
    /// [`RotError::AnchorMismatch`] for an honest mismatch,
    /// [`RotError::Fault`] for a verdict that is not one of the two legal
    /// encodings.
    pub fn to_result(self) -> Result<(), RotError> {
        crate::verdict::to_result(self.verdict, RotError::AnchorMismatch)
    }
}

/// Hash the in-flash root key and compare it against the slot's OTP anchor.
///
/// The order of operations, and why:
///
/// 1. **read the slot**, through a double read;
/// 2. **check the slot state** — empty, revoked and malformed are all refused
///    here, as errors, because a caller cannot do anything useful with a
///    verdict about a slot that holds nothing;
/// 3. **check the lock**, if [`POLICY_REQUIRE_SLOT_LOCK`] is set;
/// 4. **check the kind** — the key the caller presents must be for the scheme
///    the slot was provisioned for, or the digest would not match anyway and
///    the error would be a mismatch rather than the configuration error it is;
/// 5. **hash and compare**, through `pqverify::fi::checked_bytes_eq`, producing
///    the verdict.
///
/// Steps 2 to 4 are errors rather than reject verdicts because they are
/// conditions under which the comparison is meaningless, not conditions the
/// comparison decides. A reject verdict means "I compared, and they differ".
///
/// # Errors
///
/// [`RotError::NotProvisioned`], [`RotError::Revoked`], [`RotError::Malformed`],
/// [`RotError::Locked`] (when the policy requires a lock and the slot is not
/// locked), [`RotError::Unsupported`] (kind mismatch), plus whatever the
/// backend returns.
pub fn verify_root_key<'a, A>(
    anchors: &A,
    slot: u32,
    record: RootKeyRecord<'a>,
    policy: Policy,
    entropy: &mut dyn FaultEntropy,
) -> Result<AnchoredKey<'a>, RotError>
where
    A: KeyAnchors + ?Sized,
{
    if slot >= anchors.slot_count() {
        return Err(RotError::IndexOutOfRange);
    }

    let stored = anchors.slot(slot, entropy)?;
    let kind = match stored.state() {
        SlotState::Active(kind) => kind,
        SlotState::Empty => return Err(RotError::NotProvisioned),
        SlotState::Revoked(_) => return Err(RotError::Revoked),
        SlotState::Malformed => return Err(RotError::Malformed),
    };

    if policy.has(POLICY_REQUIRE_SLOT_LOCK) {
        match stored.locked() {
            Some(true) => {}
            // Provisioned but not locked: the anchor is correct and writable.
            // The policy bit exists because this is the most common factory
            // escape there is, and a device provisioned to care about it should
            // refuse rather than report.
            Some(false) => return Err(RotError::Locked),
            // The policy demands a property the hardware cannot report. That is
            // a configuration error — the bit should not have been burned on
            // this part — and guessing either way is worse than saying so.
            None => return Err(RotError::Unsupported),
        }
    }

    if kind != record.kind() {
        return Err(RotError::Unsupported);
    }

    let computed = anchor_digest(slot, record);
    let stored_digest = stored.digest();

    // The hardened comparison, not `==`. Two independent folds, a reference
    // pass and a positional witness over 32 bytes, assembled into a redundant
    // verdict with no accept fall-through.
    let verdict = pqverify::fi::checked_bytes_eq(&computed, &stored_digest);

    Ok(AnchoredKey {
        verdict,
        record,
        slot,
        state: stored.state(),
        locked: stored.locked(),
    })
}

/// Find the first active slot whose anchor matches `record`.
///
/// For a device with more than one provisioned slot and a firmware signed under
/// one of them. Slots are tried in order and the first **active** slot whose
/// digest matches wins; revoked, empty and malformed slots are skipped rather
/// than failing the search, because a device mid-rotation legitimately has one
/// of each.
///
/// ## Why this is not the default path
///
/// Trying every slot turns a mismatch into a search, and a search's cost
/// depends on which slot matched, which is a timing signal. More importantly, a
/// bootloader that accepts a key from "whichever slot works" has a weaker
/// policy than one that names a slot: the image should say which key signed it,
/// and the device should check that one. Use [`verify_root_key`] with the slot
/// from the image header where the format carries it, and this only where it
/// does not.
///
/// # Errors
///
/// [`RotError::AnchorMismatch`] if no active slot matches,
/// [`RotError::NotProvisioned`] if no slot is active at all, plus whatever the
/// backend returns. A fault in any individual comparison aborts the search with
/// [`RotError::Fault`] rather than moving on to the next slot: a glitch during
/// a search must not be retryable.
pub fn find_root_key<'a, A>(
    anchors: &A,
    record: RootKeyRecord<'a>,
    policy: Policy,
    entropy: &mut dyn FaultEntropy,
) -> Result<AnchoredKey<'a>, RotError>
where
    A: KeyAnchors + ?Sized,
{
    let mut saw_active = false;
    for slot in 0..anchors.slot_count() {
        match verify_root_key(anchors, slot, record, policy, entropy) {
            Ok(anchored) => {
                saw_active = true;
                match anchored.verdict().classify() {
                    pqverify::fi::Verdict3::Accept => return Ok(anchored),
                    pqverify::fi::Verdict3::Reject => {}
                    pqverify::fi::Verdict3::Fault => return Err(RotError::Fault),
                }
            }
            // A slot that is not usable is not a failure of the search, and
            // neither is one provisioned for another scheme — `Unsupported` is
            // what a kind mismatch comes back as.
            Err(
                RotError::NotProvisioned
                | RotError::Revoked
                | RotError::Malformed
                | RotError::Unsupported,
            ) => {}
            Err(err) => return Err(err),
        }
    }
    if saw_active {
        Err(RotError::AnchorMismatch)
    } else {
        Err(RotError::NotProvisioned)
    }
}

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

/// Read and validate the OTP header, returning the device's policy.
///
/// Checks, in order: the magic, the layout version, the reserved word, and the
/// policy flags. Every one of them is a fail-closed check on a fixed value, and
/// together they are what distinguishes an unprovisioned part, a stuck read
/// path and a wrong-polarity port from a device with a trust anchor. See
/// `crate::layout` for what each one catches.
///
/// # Errors
///
/// [`RotError::NotProvisioned`] if the magic is absent (an all-zero header),
/// [`RotError::Malformed`] for a wrong magic, an unimplemented layout version,
/// a non-zero reserved word, or an unknown policy flag, plus whatever the
/// backend returns.
pub fn validate_header<B>(
    backend: &B,
    layout: Layout,
    entropy: &mut dyn FaultEntropy,
) -> Result<Policy, RotError>
where
    B: OtpBackend + ?Sized,
{
    layout.check_capacity(backend.capacity())?;

    let mut header = [0u8; 16];
    let mut header_again = [0u8; 16];
    crate::otp::read_twice(
        backend,
        layout.magic_offset(),
        &mut header,
        &mut header_again,
        entropy,
    )?;

    let magic = be_u32(&header, 0)?;
    let version = be_u32(&header, 4)?;
    let policy_word = be_u32(&header, 8)?;
    let reserved = be_u32(&header, 12)?;

    if magic == 0 && version == 0 && policy_word == 0 && reserved == 0 {
        return Err(RotError::NotProvisioned);
    }
    if magic != crate::layout::MAGIC {
        return Err(RotError::Malformed);
    }
    if version != crate::layout::LAYOUT_VERSION {
        return Err(RotError::Malformed);
    }
    if reserved != 0 {
        return Err(RotError::Malformed);
    }
    Policy::from_word(policy_word)
}

/// Program the OTP header.
///
/// # Errors
///
/// [`RotError::AlreadyProvisioned`] if the header is already programmed,
/// [`RotError::Locked`], [`RotError::Backend`].
pub fn provision_header<B>(backend: &mut B, layout: Layout, policy: Policy) -> Result<(), RotError>
where
    B: OtpBackend + ?Sized,
{
    layout.check_capacity(backend.capacity())?;

    let mut existing = [0u8; 16];
    backend.read(layout.magic_offset(), &mut existing)?;
    if existing.iter().any(|byte| *byte != 0) {
        return Err(RotError::AlreadyProvisioned);
    }

    let mut header = [0u8; 16];
    write_be_u32(&mut header, 0, crate::layout::MAGIC)?;
    write_be_u32(&mut header, 4, crate::layout::LAYOUT_VERSION)?;
    write_be_u32(&mut header, 8, policy.to_word())?;
    // The reserved word stays zero. It is the stuck-at-ones detector; see
    // `crate::layout`.
    backend.program(Region::Header, layout.magic_offset(), &header)?;

    let mut written = [0u8; 16];
    backend.read(layout.magic_offset(), &mut written)?;
    match pqverify::fi::checked_bytes_eq(&header, &written).classify() {
        pqverify::fi::Verdict3::Accept => Ok(()),
        _ => Err(RotError::Backend),
    }
}

/// Big-endian `u32` at `offset`, without indexing.
fn be_u32(bytes: &[u8], offset: usize) -> Result<u32, RotError> {
    let Some(end) = offset.checked_add(4) else {
        return Err(RotError::BufferSize);
    };
    let Some(window) = bytes.get(offset..end) else {
        return Err(RotError::BufferSize);
    };
    let mut word = [0u8; 4];
    for (dst, src) in word.iter_mut().zip(window.iter()) {
        *dst = *src;
    }
    Ok(u32::from_be_bytes(word))
}

fn write_be_u32(bytes: &mut [u8], offset: usize, value: u32) -> Result<(), RotError> {
    let Some(end) = offset.checked_add(4) else {
        return Err(RotError::BufferSize);
    };
    let Some(window) = bytes.get_mut(offset..end) else {
        return Err(RotError::BufferSize);
    };
    for (dst, src) in window.iter_mut().zip(value.to_be_bytes().iter()) {
        *dst = *src;
    }
    Ok(())
}

#[allow(clippy::panic)]
const _: () = {
    // The two tag bytes must be distinct and must each differ from both
    // sentinels, or the status word stops being able to tell an erased or stuck
    // region from a provisioned one.
    assert!(STATUS_TAG_LO != STATUS_TAG_HI);
    assert!(STATUS_TAG_LO != 0x00 && STATUS_TAG_LO != 0xFF);
    assert!(STATUS_TAG_HI != 0x00 && STATUS_TAG_HI != 0xFF);
    assert!(STATUS_REVOKED != 0x00 && STATUS_REVOKED != 0xFF);
    // Revocation must be expressible by setting bits only: no bit that is set
    // in the unrevoked value may be clear in the revoked one, because clearing
    // it is the transition one-time-programmable memory cannot make. This is
    // the assertion that fails if anyone gives the unrevoked state a non-zero
    // pattern without checking it against the revoked one.
    assert!(STATUS_UNREVOKED & !STATUS_REVOKED == 0);
    assert!(STATUS_LEN == 4);
};
