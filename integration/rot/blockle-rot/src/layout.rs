//! The OTP layout: what is stored, where, and why it is that size.
//!
//! # The decision this module encodes
//!
//! The root public key's **hash** goes in OTP. The key itself goes in flash.
//! At boot the key is hashed and compared against the OTP digest.
//!
//! ## Why the hash and not the key
//!
//! An ML-DSA-44 public key is 1312 bytes (FIPS 204). The user-OTP regions on
//! the parts this project targets are measured in tens to a few hundred bytes —
//! on the smallest, the entire region is smaller than the key's *signature*
//! length field would suggest it needs to be. There is no arrangement in which
//! 1312 bytes of key fits a part with 64 bytes of fuses. A SHA-256 digest is 32
//! bytes and fits, and it fits identically for every scheme: LMS, HSS, ML-DSA,
//! and whatever is registered next.
//!
//! The honest footnote: a **bare LMS** public key is 56 bytes (RFC 8554 §5.3 —
//! `lms_type`, `lmots_type`, `I[16]`, `T[1][32]`), and an HSS key is 60. On a
//! part with a 128-byte region, that key could be stored directly and the hash
//! step skipped. This layout stores the digest anyway, for three reasons that
//! are each worth more than the 24 bytes saved:
//!
//! 1. One layout works for every scheme, so a product line that starts on LMS
//!    and adds ML-DSA on a bigger part does not get a second OTP map and a
//!    second provisioning procedure.
//! 2. Two 32-byte digests plus the counters fit in 104 bytes. Two 60-byte keys
//!    plus the counters do not fit in 128, which would mean one key slot, which
//!    means **no key rotation**, which means one compromised signing key ends a
//!    product line.
//! 3. The comparison is a fixed 32 bytes regardless of scheme, so the
//!    fault-hardened compare has one length and one code path.
//!
//! ## What storing the hash does not cost
//!
//! Confidentiality: it is a *public* key, and the requirement on it is integrity
//! only. An attacker who reads the key out of flash learns nothing they could
//! not have got from the firmware update file. An attacker who *changes* it has
//! to produce a second preimage of a SHA-256 digest.
//!
//! The compute cost is one SHA-256 over the key record per boot. For a 56-byte
//! LMS key the record is 91 bytes (a 25-byte domain tag, 4 bytes of slot index,
//! a kind byte, a reserved byte, a 4-byte length and the key), which is two
//! SHA-256 compression blocks — a
//! rounding error next to the tens of millions of instructions an LMS
//! verification takes (`bench/RESULTS.md` has the measured counts for the
//! verification). The block count is arithmetic from the record's length, not a
//! measurement: the digest step has not been timed on any target and no figure
//! is published for it.
//!
//! # The map
//!
//! Offsets for the default profile — two key slots, four images, one 32-bit
//! counter word per image. All multi-byte integers are big-endian, matching
//! RFC 8554's encoding so there is one byte order in the project.
//!
//! ```text
//! offset  size  field
//! ------  ----  --------------------------------------------------------------
//! 0x00       4  magic            0x42526F54, "BRoT"
//! 0x04       4  layout version   1
//! 0x08       4  policy flags     see `Policy`
//! 0x0C       4  reserved         must read as zero
//! 0x10       4  security counter, image 0   (thermometer, 32 bits)
//! 0x14       4  security counter, image 1
//! 0x18       4  security counter, image 2
//! 0x1C       4  security counter, image 3
//! 0x20      32  key slot 0 digest
//! 0x40       4  key slot 0 status
//! 0x44      32  key slot 1 digest
//! 0x64       4  key slot 1 status
//! ------  ----  --------------------------------------------------------------
//! 0x68 = 104 bytes total
//! ```
//!
//! ## Why a magic and a reserved-zero word
//!
//! They are the two cheapest hardware-fault detectors available, and they catch
//! the two failure modes that otherwise look like valid data.
//!
//! * A region that reads as **all zeros** is an unprovisioned part, and the
//!   magic being absent says so. Without the magic, an all-zero region is a
//!   counter of 0 and an empty key slot, and the device would proceed to a
//!   signature check against a zero digest.
//! * A region that reads as **all ones** is a stuck bus, a wrong-polarity port
//!   (see [`crate::otp::InvertedPolarity`]), or an unpowered OTP controller.
//!   The reserved word is the detector: all-ones is not zero, so the layout is
//!   malformed and the device stops. Without it, all-ones is a fully-burned
//!   counter and a digest of `0xFF…FF`, and the failure mode is "every update
//!   is refused forever" with no diagnostic.
//!
//! Both checks cost four bytes of OTP and one comparison.
//!
//! ## Why the counters come before the key slots
//!
//! Byte offsets in OTP are forever. Putting the fixed-size, every-device fields
//! at the bottom means a product that needs a third key slot extends the region
//! upward without moving anything a previously provisioned part already has
//! burned in. A layout that grows from the middle cannot be extended at all.
//!
//! ## Why four images
//!
//! One counter per independently signed image, which is how MCUboot counts
//! them: `boot_nv_security_counter_get()` takes an `image_index`. A part with a
//! single image burns 12 bytes it does not use; four is the point where the
//! wasted space (12 bytes) is cheaper than maintaining two layouts. A
//! single-image product that cannot spare those bytes can build a
//! [`Layout`] with `images: 1` and lose nothing but the ability to add a second
//! image later without re-provisioning.

use crate::RotError;

/// `"BRoT"`, big-endian, at offset 0.
///
/// Four printable ASCII bytes rather than a random constant: a technician
/// dumping an OTP region sees what it is. The value is neither all-zeros nor
/// all-ones, which is the property the check depends on.
pub const MAGIC: u32 = 0x4252_6F54;

/// The layout version this build implements.
///
/// Read, checked, and refused if it is anything else. A device provisioned
/// under a layout a firmware does not implement must fail closed, not guess:
/// the alternative is reading a digest from where a counter now lives.
pub const LAYOUT_VERSION: u32 = 1;

/// Length of a key-slot digest, in bytes. SHA-256.
///
/// Typed `u32` like every other length here, because every one of them is used
/// in offset arithmetic and a `usize`/`u32` boundary in the middle of that
/// arithmetic means a cast, and this crate denies `clippy::as_conversions`.
/// [`Digest`] is the array type, and the const assertion below ties the two
/// together without a cast.
pub const DIGEST_LEN: u32 = 32;

/// A key-slot digest.
pub type Digest = [u8; 32];

/// Length of a key-slot status word, in bytes.
pub const STATUS_LEN: u32 = 4;

/// Bytes per key slot: digest plus status.
pub const SLOT_LEN: u32 = DIGEST_LEN.saturating_add(STATUS_LEN);

/// Bytes of header: magic, layout version, policy flags, reserved.
pub const HEADER_LEN: u32 = 16;

/// Default key slots. Two, and the reasoning is in the module docs: one slot is
/// no rotation, and no rotation means one compromised signing key is the end of
/// a product line.
pub const DEFAULT_SLOTS: u32 = 2;

/// Default independently-counted images. Four, matching the shape of MCUboot's
/// `image_index` parameter.
pub const DEFAULT_IMAGES: u32 = 4;

/// Default counter width in 32-bit words: one, giving 32 thermometer bits and
/// therefore 32 advances. See [`crate::thermometer`] for why the encoding is
/// thermometer and not binary, and [`Layout::max_counter`] for what the bound
/// means in service life.
pub const DEFAULT_COUNTER_WORDS: u32 = 1;

/// Where everything is.
///
/// Constructed `const`, so a port can compute its offsets at build time and a
/// factory tool and a bootloader cannot disagree about them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    slots: u32,
    images: u32,
    counter_words: u32,
}

impl Layout {
    /// The default profile: 2 key slots, 4 images, 1 counter word each, 104
    /// bytes total.
    pub const DEFAULT: Self = Self {
        slots: DEFAULT_SLOTS,
        images: DEFAULT_IMAGES,
        counter_words: DEFAULT_COUNTER_WORDS,
    };

    /// The smallest useful profile: 1 key slot, 1 image, 1 counter word — 56
    /// bytes.
    ///
    /// For a part whose user OTP genuinely will not hold 104 bytes. Note what
    /// is given up: a single slot cannot be rotated, so a signing-key
    /// compromise on a fleet provisioned this way is unrecoverable in the
    /// field. That is a product decision, not a technical detail, and it should
    /// be made by someone who knows they are making it.
    pub const MINIMAL: Self = Self {
        slots: 1,
        images: 1,
        counter_words: 1,
    };

    /// Build a layout.
    ///
    /// # Errors
    ///
    /// [`RotError::Unsupported`] for zero slots, zero images, zero counter
    /// words, or a profile whose total size exceeds [`MAX_REGION_LEN`]. The
    /// bounds exist so that every offset this type computes fits in a `u32`
    /// without a checked-arithmetic path at each use.
    pub const fn new(slots: u32, images: u32, counter_words: u32) -> Result<Self, RotError> {
        if slots == 0 || images == 0 || counter_words == 0 {
            return Err(RotError::Unsupported);
        }
        if slots > MAX_SLOTS || images > MAX_IMAGES || counter_words > MAX_COUNTER_WORDS {
            return Err(RotError::Unsupported);
        }
        Ok(Self {
            slots,
            images,
            counter_words,
        })
    }

    /// How many key slots.
    #[must_use]
    pub const fn slots(self) -> u32 {
        self.slots
    }

    /// How many independently counted images.
    #[must_use]
    pub const fn images(self) -> u32 {
        self.images
    }

    /// Counter width, in 32-bit words.
    #[must_use]
    pub const fn counter_words(self) -> u32 {
        self.counter_words
    }

    /// Counter width, in bytes.
    #[must_use]
    pub const fn counter_len(self) -> u32 {
        // `counter_words <= MAX_COUNTER_WORDS` (checked in `new`), so this
        // cannot overflow. `saturating_mul` rather than `*` because the lint
        // that forbids unchecked arithmetic is on, and `saturating` is the form
        // whose failure mode is a too-large offset that the bounds checks below
        // then refuse — not a wrapped offset that lands inside the region.
        self.counter_words.saturating_mul(4)
    }

    /// Offset of the magic. Zero, by definition.
    #[must_use]
    pub const fn magic_offset(self) -> u32 {
        0
    }

    /// Offset of the layout-version word.
    #[must_use]
    pub const fn version_offset(self) -> u32 {
        4
    }

    /// Offset of the policy-flags word.
    #[must_use]
    pub const fn policy_offset(self) -> u32 {
        8
    }

    /// Offset of the reserved word, which must read as zero.
    #[must_use]
    pub const fn reserved_offset(self) -> u32 {
        12
    }

    /// Offset of image `index`'s security counter.
    ///
    /// # Errors
    ///
    /// [`RotError::IndexOutOfRange`] if `index >= images()`. Bounds-checked
    /// rather than wrapped, because the index can come from an image header and
    /// is therefore attacker-controlled until the signature has verified.
    pub const fn counter_offset(self, index: u32) -> Result<u32, RotError> {
        if index >= self.images {
            return Err(RotError::IndexOutOfRange);
        }
        let Some(step) = index.checked_mul(self.counter_len()) else {
            return Err(RotError::IndexOutOfRange);
        };
        let Some(offset) = HEADER_LEN.checked_add(step) else {
            return Err(RotError::IndexOutOfRange);
        };
        Ok(offset)
    }

    /// Offset of the first key slot.
    #[must_use]
    pub const fn slots_offset(self) -> u32 {
        let counters = self.images.saturating_mul(self.counter_len());
        HEADER_LEN.saturating_add(counters)
    }

    /// Offset of key slot `index`'s digest.
    ///
    /// # Errors
    ///
    /// [`RotError::IndexOutOfRange`] if `index >= slots()`.
    pub const fn slot_digest_offset(self, index: u32) -> Result<u32, RotError> {
        if index >= self.slots {
            return Err(RotError::IndexOutOfRange);
        }
        let Some(step) = index.checked_mul(SLOT_LEN) else {
            return Err(RotError::IndexOutOfRange);
        };
        let Some(offset) = self.slots_offset().checked_add(step) else {
            return Err(RotError::IndexOutOfRange);
        };
        Ok(offset)
    }

    /// Offset of key slot `index`'s status word.
    ///
    /// # Errors
    ///
    /// [`RotError::IndexOutOfRange`] if `index >= slots()`.
    pub const fn slot_status_offset(self, index: u32) -> Result<u32, RotError> {
        let digest = match self.slot_digest_offset(index) {
            Ok(offset) => offset,
            Err(err) => return Err(err),
        };
        let Some(offset) = digest.checked_add(DIGEST_LEN) else {
            return Err(RotError::IndexOutOfRange);
        };
        Ok(offset)
    }

    /// Total bytes this layout occupies.
    #[must_use]
    pub const fn total_len(self) -> u32 {
        let slots = self.slots.saturating_mul(SLOT_LEN);
        self.slots_offset().saturating_add(slots)
    }

    /// The largest counter value this layout's thermometer field can represent:
    /// eight per byte.
    ///
    /// ## What 32 means in service life
    ///
    /// A security counter advances when a *security-relevant* release goes out
    /// and the fleet is to be prevented from going back past it — not on every
    /// release. Thirty-two such events is roughly one and a half per year over
    /// a twenty-year product life. A product that expects more should build a
    /// [`Layout`] with `counter_words: 4`, which costs 12 more bytes of OTP per
    /// image and gives 128.
    ///
    /// A device that runs out does not stop booting and does not stop refusing
    /// rollbacks: it stops being able to raise the floor again, and
    /// [`crate::SecurityCounter::advance`] reports
    /// [`RotError::CounterExhausted`]. That is a fleet-management event, and
    /// `remaining_advances()` exists so it can be seen coming rather than
    /// discovered.
    #[must_use]
    pub const fn max_counter(self) -> u32 {
        self.counter_len().saturating_mul(8)
    }

    /// Check this layout against a backend's capacity.
    ///
    /// # Errors
    ///
    /// [`RotError::IndexOutOfRange`] if the backend is smaller than the layout
    /// needs. Called once before the first read, so a layout too big for the
    /// silicon is a clear error at boot rather than a digest comparison against
    /// whatever a short read left in the buffer.
    pub const fn check_capacity(self, capacity: u32) -> Result<(), RotError> {
        if capacity < self.total_len() {
            return Err(RotError::IndexOutOfRange);
        }
        Ok(())
    }
}

impl Default for Layout {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Upper bound on key slots in one layout.
pub const MAX_SLOTS: u32 = 16;

/// Upper bound on independently counted images in one layout.
pub const MAX_IMAGES: u32 = 16;

/// Upper bound on counter width, in 32-bit words. Eight words is 256 advances.
pub const MAX_COUNTER_WORDS: u32 = 8;

/// Upper bound on the region a layout may describe, in bytes.
///
/// Not a limit of any part — a limit on this crate's arithmetic. Every offset
/// is a `u32` and every one is derived by multiplication from an index, so a
/// ceiling this far below `u32::MAX` means no offset computation can be made to
/// wrap by a configuration value, and the `checked_*` calls above are a
/// belt-and-braces measure rather than the only thing standing between a bad
/// `Layout` and a read at a wrapped address.
pub const MAX_REGION_LEN: u32 = 1 << 16;

// Compile-time checks on the default profile. These are the numbers quoted in
// the module docs and in `README.md`; if an edit moves them, the build fails
// rather than the documentation quietly becoming wrong.
#[allow(clippy::panic)]
const _: () = {
    let default = Layout::DEFAULT;
    assert!(default.total_len() == 104);
    assert!(default.slots_offset() == 0x20);
    assert!(default.max_counter() == 32);
    match default.counter_offset(0) {
        Ok(offset) => assert!(offset == 0x10),
        Err(_) => panic!("default layout must have an image 0"),
    }
    match default.slot_digest_offset(1) {
        Ok(offset) => assert!(offset == 0x44),
        Err(_) => panic!("default layout must have a slot 1"),
    }
    match default.slot_status_offset(1) {
        Ok(offset) => assert!(offset == 0x64),
        Err(_) => panic!("default layout must have a slot 1"),
    }

    let minimal = Layout::MINIMAL;
    assert!(minimal.total_len() == 56);

    // Every layout this crate will build fits the arithmetic bound.
    let largest = Layout {
        slots: MAX_SLOTS,
        images: MAX_IMAGES,
        counter_words: MAX_COUNTER_WORDS,
    };
    assert!(largest.total_len() < MAX_REGION_LEN);

    // `Digest` is the array form of `DIGEST_LEN`. Tied here so that widening
    // one without the other is a build failure.
    assert!(DIGEST_LEN == 32);
    assert!(core::mem::size_of::<Digest>() == 32);
};

/// Policy flags, stored in the header's third word and burned at provisioning
/// time.
///
/// ## Why policy lives in OTP rather than in firmware
///
/// A policy a firmware image carries is a policy the next firmware image can
/// change, and the next firmware image is the thing being authorised. Putting
/// the strict-mode bits in the same one-time-programmable region as the digests
/// means a device provisioned strict stays strict for its whole life, including
/// across a firmware downgrade that an attacker arranged.
///
/// Bits only ever go from 0 to 1, so every flag is defined so that **set is the
/// stricter meaning**. An unprogrammed policy word is the permissive default,
/// which is the state a part arrives in; strictness is something a factory adds
/// and nothing removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy(u32);

/// Require a clean thermometer prefix when decoding a security counter, instead
/// of the conservative highest-set-bit reading.
///
/// See [`crate::thermometer`] for the difference and for why the conservative
/// reading is the default. Setting this bit makes a partially-burned counter —
/// the state a power failure during an advance can leave — a hard
/// [`RotError::Malformed`] and the device will not boot. That is the right
/// choice for a device where a refusal is cheaper than a rollback window, and
/// the wrong choice for one that cannot be recovered on a bench.
pub const POLICY_STRICT_COUNTER: u32 = 1 << 0;

/// Require the image's security counter to be strictly greater than the
/// device's, rather than greater-or-equal.
///
/// **Do not set this for a boot path.** The installed image's counter equals
/// the device counter, so a device provisioned with this bit refuses to boot
/// what is installed on it. It is here for a *staging* policy where the only
/// thing being authorised is an incoming update; see
/// [`crate::CounterPolicy`], which is where that distinction belongs at
/// runtime. The bit exists so a product can make the stricter staging rule
/// unalterable, and the bootloader must still apply the boot rule.
pub const POLICY_UPDATE_STRICTLY_GREATER: u32 = 1 << 1;

/// Require every key slot to be locked before a boot is authorised.
///
/// Catches the most common factory escape: a device programmed correctly and
/// shipped with the lock step skipped, so the digests are right and also still
/// writable by any code that gets a foothold.
pub const POLICY_REQUIRE_SLOT_LOCK: u32 = 1 << 2;

/// Mask of every flag this build understands.
pub const POLICY_KNOWN_MASK: u32 =
    POLICY_STRICT_COUNTER | POLICY_UPDATE_STRICTLY_GREATER | POLICY_REQUIRE_SLOT_LOCK;

impl Policy {
    /// The permissive default: no flags set, which is also what an
    /// unprogrammed policy word decodes to.
    pub const PERMISSIVE: Self = Self(0);

    /// Build a policy from a raw word.
    ///
    /// # Errors
    ///
    /// [`RotError::Malformed`] if any bit outside [`POLICY_KNOWN_MASK`] is set.
    ///
    /// ## Why an unknown flag is fatal
    ///
    /// The alternative — ignore bits you do not recognise — means a device
    /// provisioned strict under a later layout boots permissively under an
    /// earlier firmware. Forward compatibility in a trust anchor is the same
    /// thing as a downgrade path. A device whose policy word names a rule this
    /// firmware cannot enforce stops.
    pub const fn from_word(word: u32) -> Result<Self, RotError> {
        if word & !POLICY_KNOWN_MASK != 0 {
            return Err(RotError::Malformed);
        }
        Ok(Self(word))
    }

    /// The raw word.
    #[must_use]
    pub const fn to_word(self) -> u32 {
        self.0
    }

    /// Whether a flag is set.
    #[must_use]
    pub const fn has(self, flag: u32) -> bool {
        self.0 & flag == flag && flag != 0
    }

    /// Add a flag. Returns a new value; OTP semantics mean only this direction
    /// is expressible.
    #[must_use]
    pub const fn with(self, flag: u32) -> Self {
        Self(self.0 | flag)
    }
}
