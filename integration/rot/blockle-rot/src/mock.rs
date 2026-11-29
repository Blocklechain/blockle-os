//! A software OTP backend, for testing the logic without hardware.
//!
//! # THIS IS NOT A ROOT OF TRUST
//!
//! It is a byte array in RAM with write-once bookkeeping on top. Specifically,
//! and completely:
//!
//! * **Anything can write it.** The bytes live in normal memory, in the same
//!   address space as the code that is supposed to be constrained by them. A
//!   buffer overflow, a stray DMA descriptor, a debugger, or one line of
//!   `unsafe` reaches them. One-time-programmable memory is not a convention
//!   about who writes; it is a physical property of a fuse, and this has none.
//! * **Nothing is irreversible.** `program` refuses to clear a bit because the
//!   *model* refuses, and a model is a few lines of Rust. Dropping the struct
//!   and making a new one resets every counter and every anchor. A real
//!   security counter cannot be reset by anything, which is the entire reason
//!   it stops rollbacks.
//! * **It does not survive a reset**, so a counter kept here is not monotonic
//!   across the only event that matters — a reboot — which is when an attacker
//!   reflashes an old image.
//! * **It has no glitch resistance of any kind.** No redundant storage, no
//!   parity, no sense-amplifier margin, no tamper detection. The mitigations in
//!   this crate still run on top of it, and testing that they *behave*
//!   correctly is the whole point of the mock, but a single fault landing on
//!   the mock's array changes the device's trust anchor.
//! * **A device booting against it has no verified boot**, however green the
//!   test suite is.
//!
//! [`OtpBackend::CLASS`] on this type is [`BackendClass::SoftwareMock`], which
//! propagates into [`crate::BootAuthorization::backend_class`], so a product
//! can and should fail a release test on seeing it. `tests.rs` asserts that
//! constant, so flipping the label to make an integration test look better
//! breaks the build.
//!
//! # What the mock does prove
//!
//! It is not decoration. It models the parts of OTP behaviour that the logic
//! above it has to be correct about, and models them strictly enough to catch
//! real bugs:
//!
//! * **Write-once bits.** [`MockOtp::program`] is a bitwise OR, and an attempt
//!   to clear a programmed bit is [`RotError::Malformed`] rather than a silent
//!   success. That is what proves this crate's provisioning and counter paths
//!   only ever add bits — a property that is easy to assert in a comment and
//!   easy to break with one `=` instead of `|=`.
//! * **Lock bits**, per region, irreversible within the mock's lifetime.
//! * **Partial burns**, so the thermometer decoder's damaged-field paths are
//!   exercised against the patterns a power failure actually produces rather
//!   than against hand-written constants.
//! * **Inconsistent reads**, so the double-read cross-check is tested by
//!   something that really does return two different values.
//! * **Stuck bits**, high and low, so the all-ones and all-zero sentinel
//!   handling is reachable.
//!
//! That is a test of this crate's logic. It is not evidence about any device.

use core::cell::Cell;

use crate::otp::{BackendClass, OtpBackend, Region};
use crate::RotError;

/// How the mock should misbehave.
///
/// Every field is off by default, so a plainly-constructed mock behaves like
/// working hardware. The faults exist so the failure paths are reachable from a
/// test rather than argued about in a review.
#[derive(Debug, Clone, Copy, Default)]
pub struct FaultPlan {
    /// Force bits high on every read of this byte: `(offset, mask)`.
    ///
    /// A stuck-at-ones sense path, a wrong-polarity port, or an unpowered OTP
    /// controller. With `mask = 0xFF` across a field, this is what the layout's
    /// reserved-word and sentinel-digest checks exist to catch.
    pub stuck_high: Option<(u32, u8)>,

    /// Force bits low on every read of this byte: `(offset, mask)`.
    pub stuck_low: Option<(u32, u8)>,

    /// Flip bits on exactly one read: `(offset, mask, read_index)`.
    ///
    /// `read_index` counts every call to [`MockOtp::read`] from construction.
    /// This is the fault the double-read cross-check is for: the value is
    /// correct once and wrong once, which no single read can detect and two can.
    pub flip_on_read: Option<(u32, u8, u32)>,

    /// Program only the first `n` set bits of any pattern, counting from the
    /// low bit of the first byte.
    ///
    /// A power failure mid-burn. Combined with the thermometer encoding this
    /// produces exactly the damaged fields [`crate::thermometer`] has to
    /// decode: a short prefix, and — when the pattern spans bytes — a
    /// non-prefix hole.
    pub partial_burn_bits: Option<u32>,

    /// Program nothing and report [`RotError::Backend`].
    pub fail_program: bool,

    /// Read nothing and report [`RotError::Backend`].
    pub fail_read: bool,

    /// Program the requested bits, then silently clear one of them.
    ///
    /// A fuse that did not take — the classic factory escape, and what the
    /// read-back-after-program step in [`crate::anchor`] exists to catch.
    /// `(offset, mask)`: the bits to drop after the write.
    pub drop_after_program: Option<(u32, u8)>,
}

/// A software OTP region, `N` bytes long.
///
/// Read the module documentation before using this for anything that is not a
/// test. It is not a root of trust.
// Four lock flags plus two capability flags. clippy would rather this were a
// state machine; it is not a state machine, it is six independent facts about a
// simulated part — which lock bits are blown, and which lock mechanisms the
// simulated part has at all. Collapsing them into enums would make the model
// less like the hardware it models.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug)]
pub struct MockOtp<const N: usize> {
    bytes: [u8; N],
    locked_header: bool,
    locked_counters: bool,
    locked_slots: [bool; MAX_MOCK_SLOTS],
    supports_lock: bool,
    single_lock: bool,
    reads: Cell<u32>,
    plan: FaultPlan,
}

/// How many per-slot lock bits the mock models.
pub const MAX_MOCK_SLOTS: usize = 16;

impl<const N: usize> Default for MockOtp<N> {
    fn default() -> Self {
        Self::erased()
    }
}

impl<const N: usize> MockOtp<N> {
    /// An erased region: every byte zero, nothing locked.
    ///
    /// Zero is the erased state in this crate's logical polarity; see
    /// [`OtpBackend`]. A part that reads erased as `0xFF` is modelled by
    /// wrapping a backend in [`crate::otp::InvertedPolarity`], not by changing
    /// this.
    #[must_use]
    pub const fn erased() -> Self {
        Self {
            bytes: [0u8; N],
            locked_header: false,
            locked_counters: false,
            locked_slots: [false; MAX_MOCK_SLOTS],
            supports_lock: true,
            single_lock: false,
            reads: Cell::new(0),
            plan: FaultPlan {
                stuck_high: None,
                stuck_low: None,
                flip_on_read: None,
                partial_burn_bits: None,
                fail_program: false,
                fail_read: false,
                drop_after_program: None,
            },
        }
    }

    /// An erased region on a part with **no lock mechanism**, so every lock
    /// query returns [`RotError::Unsupported`].
    ///
    /// Not a hypothetical: plenty of parts have a user OTP region and no way to
    /// lock it. A product on such a part cannot satisfy
    /// [`crate::layout::POLICY_REQUIRE_SLOT_LOCK`], and this constructor is how
    /// that combination is tested.
    #[must_use]
    pub const fn erased_without_lock() -> Self {
        let mut mock = Self::erased();
        mock.supports_lock = false;
        mock
    }

    /// An erased region on a part with **one lock bit for the whole user OTP**,
    /// so locking any region blocks every write.
    ///
    /// Common, and it has a consequence a product has to decide about: the
    /// security counter lives in that region, so locking it ends the device's
    /// ability to raise its own rollback floor. This constructor is how that
    /// combination is tested rather than discovered.
    #[must_use]
    pub const fn erased_single_lock() -> Self {
        let mut mock = Self::erased();
        mock.single_lock = true;
        mock
    }

    /// Install a fault plan.
    pub fn set_faults(&mut self, plan: FaultPlan) {
        self.plan = plan;
    }

    /// The raw bytes, for a test that wants to inspect or corrupt them
    /// directly.
    ///
    /// This method is the mock's honesty in one signature: the trust anchor is
    /// a `&mut [u8]` away. No hardware backend can offer this, and that
    /// difference is the whole of what [`BackendClass`] is reporting.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// The raw bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// How many reads have been served since construction.
    #[must_use]
    pub fn read_count(&self) -> u32 {
        self.reads.get()
    }

    fn window(&self, offset: u32, len: usize) -> Result<&[u8], RotError> {
        let Ok(offset) = usize::try_from(offset) else {
            return Err(RotError::IndexOutOfRange);
        };
        let Some(end) = offset.checked_add(len) else {
            return Err(RotError::IndexOutOfRange);
        };
        self.bytes.get(offset..end).ok_or(RotError::IndexOutOfRange)
    }

    fn window_mut(&mut self, offset: u32, len: usize) -> Result<&mut [u8], RotError> {
        let Ok(offset) = usize::try_from(offset) else {
            return Err(RotError::IndexOutOfRange);
        };
        let Some(end) = offset.checked_add(len) else {
            return Err(RotError::IndexOutOfRange);
        };
        self.bytes
            .get_mut(offset..end)
            .ok_or(RotError::IndexOutOfRange)
    }

    fn region_locked(&self, region: Region) -> Result<bool, RotError> {
        if !self.supports_lock {
            return Err(RotError::Unsupported);
        }
        match region {
            Region::Header => Ok(self.locked_header),
            Region::Counters => Ok(self.locked_counters),
            Region::KeySlot(index) => {
                let Ok(index) = usize::try_from(index) else {
                    return Err(RotError::IndexOutOfRange);
                };
                self.locked_slots
                    .get(index)
                    .copied()
                    .ok_or(RotError::IndexOutOfRange)
            }
            Region::All => Ok(self.locked_header
                && self.locked_counters
                && self.locked_slots.iter().all(|locked| *locked)),
        }
    }

    /// Whether a write to `region` is blocked by a lock.
    ///
    /// Per region, which is what [`OtpBackend::program`]'s `region` parameter
    /// makes possible: the mock does not have to map an offset back to a
    /// region, because it is told. A part with one lock bit for the whole user
    /// OTP would answer every region from that bit instead, and
    /// [`MockOtp::erased_single_lock`] models that part.
    fn write_blocked(&self, region: Region) -> bool {
        if !self.supports_lock {
            return false;
        }
        if self.single_lock {
            return self.locked_header
                || self.locked_counters
                || self.locked_slots.iter().any(|locked| *locked);
        }
        self.region_locked(region).unwrap_or(true)
    }
}

impl<const N: usize> OtpBackend for MockOtp<N> {
    /// **Not a trust anchor.** See the module documentation.
    const CLASS: BackendClass = BackendClass::SoftwareMock;

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), RotError> {
        if self.plan.fail_read {
            return Err(RotError::Backend);
        }
        let index = self.reads.get();
        self.reads.set(index.wrapping_add(1));

        let window = self.window(offset, out.len())?;
        for (dst, src) in out.iter_mut().zip(window.iter()) {
            *dst = *src;
        }

        // Faults are applied to the copy that leaves the backend, not to the
        // stored array: a stuck sense path does not change what is in the
        // fuses.
        for (position, byte) in out.iter_mut().enumerate() {
            let Ok(position) = u32::try_from(position) else {
                return Err(RotError::IndexOutOfRange);
            };
            let Some(address) = offset.checked_add(position) else {
                return Err(RotError::IndexOutOfRange);
            };

            if let Some((at, mask)) = self.plan.stuck_high {
                if at == address {
                    *byte |= mask;
                }
            }
            if let Some((at, mask)) = self.plan.stuck_low {
                if at == address {
                    *byte &= !mask;
                }
            }
            if let Some((at, mask, which)) = self.plan.flip_on_read {
                if at == address && which == index {
                    *byte ^= mask;
                }
            }
        }
        Ok(())
    }

    fn program(&mut self, region: Region, offset: u32, bits: &[u8]) -> Result<(), RotError> {
        if self.plan.fail_program {
            return Err(RotError::Backend);
        }
        if self.write_blocked(region) {
            return Err(RotError::Locked);
        }

        // The write-once rule, enforced before anything is written: a pattern
        // that would require clearing a programmed bit is impossible in OTP and
        // is reported as such, not quietly ORed.
        //
        // Note the direction of the check. `program` is an OR, so it can never
        // clear a bit by accident; what it can do is be *handed* a pattern
        // whose zeros the caller believed would clear something. Catching that
        // here is what makes the mock prove the claim that this crate's write
        // paths only add bits.
        let plan = self.plan;
        {
            let existing = self.window(offset, bits.len())?;
            for (current, wanted) in existing.iter().zip(bits.iter()) {
                if current & !wanted != 0 {
                    return Err(RotError::Malformed);
                }
            }
        }

        let mut budget = plan.partial_burn_bits;
        let window = self.window_mut(offset, bits.len())?;
        for (cell, wanted) in window.iter_mut().zip(bits.iter()) {
            let mut applied: u8 = 0;
            for bit in 0u32..8 {
                let Some(shifted) = 1u8.checked_shl(bit) else {
                    break;
                };
                if wanted & shifted == 0 {
                    continue;
                }
                match budget {
                    Some(0) => {}
                    Some(remaining) => {
                        applied |= shifted;
                        budget = Some(remaining.saturating_sub(1));
                    }
                    None => applied |= shifted,
                }
            }
            *cell |= applied;
        }

        if let Some((at, mask)) = plan.drop_after_program {
            let window = self.window_mut(at, 1)?;
            for cell in window.iter_mut() {
                *cell &= !mask;
            }
        }
        Ok(())
    }

    fn is_locked(&self, region: Region) -> Result<bool, RotError> {
        self.region_locked(region)
    }

    fn lock(&mut self, region: Region) -> Result<(), RotError> {
        if !self.supports_lock {
            return Err(RotError::Unsupported);
        }
        match region {
            Region::Header => self.locked_header = true,
            Region::Counters => self.locked_counters = true,
            Region::KeySlot(index) => {
                let Ok(index) = usize::try_from(index) else {
                    return Err(RotError::IndexOutOfRange);
                };
                let Some(slot) = self.locked_slots.get_mut(index) else {
                    return Err(RotError::IndexOutOfRange);
                };
                *slot = true;
            }
            Region::All => {
                self.locked_header = true;
                self.locked_counters = true;
                self.locked_slots.fill(true);
            }
        }
        Ok(())
    }

    fn capacity(&self) -> u32 {
        u32::try_from(N).unwrap_or(u32::MAX)
    }
}

/// A mock sized for the default layout, with room to spare.
///
/// 128 bytes against the default layout's 104, so a test can also prove that a
/// backend larger than the layout is fine and that nothing is written past
/// [`crate::Layout::total_len`].
pub type DefaultMockOtp = MockOtp<128>;
