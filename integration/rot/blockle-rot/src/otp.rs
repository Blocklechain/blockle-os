//! The one trait a vendor with byte-addressable OTP has to implement.
//!
//! See `PORTING.md` for the step-by-step version of this module. What follows
//! is the contract, stated where the compiler can see it.

use crate::RotError;

/// What kind of thing is answering reads.
///
/// Carried on every backend as an associated constant and propagated into
/// [`crate::BootAuthorization`], so that a caller — or a log line, or a test —
/// can tell a hardware anchor from the software mock without inspecting types.
///
/// This exists because the mock is genuinely useful and therefore genuinely
/// dangerous: it makes every path in this crate testable on a laptop, which
/// means it will end up linked into demos, CI, and somebody's first port. A
/// device that cannot say which one it is running is a device whose security
/// claim cannot be checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BackendClass {
    /// One-time-programmable memory, fuses, or a region a hardware lock bit has
    /// made immutable, on the part that is booting.
    ///
    /// The claim a backend makes by using this value: **once programmed and
    /// locked, no code running on this device can change these bytes.** If the
    /// region can be rewritten by firmware, by a debug probe, or by a bootROM
    /// command, it is not this.
    OneTimeProgrammable,

    /// A separate security chip — secure element, TPM, secure enclave — reached
    /// over a bus.
    ///
    /// Distinct from [`BackendClass::OneTimeProgrammable`] because the threat
    /// model is different, not weaker: the bytes are better protected, and the
    /// *bus* is now in scope. A port using this value is asserting that the
    /// link is authenticated, or accepting that an attacker with a logic probe
    /// can answer reads. Both are defensible; only one of them is usually true.
    SecureElement,

    /// The software mock. **Not a root of trust.** See [`crate::mock`].
    ///
    /// Any backend that keeps its state in RAM, in a file, in a flash page the
    /// application can erase, or anywhere else writable by the code it is
    /// supposed to be constraining, must report this value. A port that reports
    /// anything else for such a backend has not been made more secure by the
    /// label.
    SoftwareMock,
}

impl BackendClass {
    /// Whether this class of backend can serve as a trust anchor.
    ///
    /// `false` for exactly [`BackendClass::SoftwareMock`]. Written as one
    /// function so there is one place in the codebase that answers the
    /// question and a reader can check by eye which side the mock is on.
    #[must_use]
    pub const fn is_trust_anchor(self) -> bool {
        matches!(
            self,
            BackendClass::OneTimeProgrammable | BackendClass::SecureElement
        )
    }

    /// A short label for a boot log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            BackendClass::OneTimeProgrammable => "OTP",
            BackendClass::SecureElement => "secure-element",
            BackendClass::SoftwareMock => "SOFTWARE MOCK (not a root of trust)",
        }
    }
}

/// Which part of the OTP region an operation addresses.
///
/// Parts differ in what they can lock: some have one lock bit for the whole
/// user OTP, some have per-word or per-page locks, and some have none. The
/// enum lets a port express what it actually has instead of pretending to a
/// granularity it does not support — a port with a single lock bit answers
/// every variant from the same bit, and a port with no lock bit returns
/// [`RotError::Unsupported`], which is a true answer and far better than a
/// silent success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Region {
    /// The header: magic, layout version, policy flags.
    Header,
    /// The security counters. Never locked on a device that still takes
    /// updates — locking this field is what makes the counter unable to
    /// advance, which is to say it ends anti-rollback for that device.
    Counters,
    /// One key slot's digest and status.
    KeySlot(u32),
    /// Everything this layout covers.
    All,
}

/// Byte-addressable one-time-programmable memory.
///
/// ## The polarity contract, which is the part ports get wrong
///
/// This trait is defined in **logical** terms:
///
/// * an erased bit reads as `0`;
/// * [`OtpBackend::program`] may turn `0` bits into `1` bits and nothing else;
/// * a programmed bit never returns to `0`.
///
/// Real silicon goes both ways. Many fuse arrays read erased as `0` and burn to
/// `1`, which matches directly. Others — most NOR-flash-backed "OTP" regions,
/// and several vendors' information blocks — read erased as `0xFF` and program
/// to `0`. **A port on such a part must invert on the way through**, and
/// [`InvertedPolarity`] does it so nobody has to write that loop twice.
///
/// Getting this wrong is not a cosmetic bug. An erased region on an
/// unconverted inverted part reads as all-ones, which this crate's layout
/// treats as [`RotError::Malformed`] — a fixed pattern that cannot be erased,
/// a must-be-zero word that is not zero, and a counter field that looks fully
/// burned. The device fails closed and refuses to boot, which is the correct
/// direction to fail but is an expensive way to discover a polarity error. The
/// porting checklist's first test is exactly this.
///
/// ## What `program` is allowed to assume
///
/// Nothing about alignment, and nothing about being called once. A port may be
/// handed a one-byte program at an odd offset. If the hardware's programming
/// granularity is a word, the port must read-modify-write within that word; it
/// must **not** widen the write to bytes the caller did not name, because a
/// neighbouring byte may already hold a programmed digest.
///
/// ## What this trait is not
///
/// It is not a filesystem and not a general key-value store. There is no erase,
/// because there is no erase. A caller that wants to change a provisioned value
/// provisions the next slot; see [`crate::anchor`].
pub trait OtpBackend {
    /// What kind of storage this is, as a compile-time constant. See
    /// [`BackendClass`] — the honesty of every claim this crate makes rests on
    /// this being right.
    const CLASS: BackendClass;

    /// What kind of storage this is, as answered at runtime.
    ///
    /// Defaults to [`OtpBackend::CLASS`] and that is the right answer for a
    /// port written in Rust against one specific part. It is overridable for
    /// one case: a backend reached over the C ABI, where the vendor's board
    /// support declares its class in a struct field and the Rust side cannot
    /// know it at compile time.
    ///
    /// Such a backend sets `CLASS` to [`BackendClass::SoftwareMock`] and
    /// overrides this, so that **forgetting to override it reports the
    /// conservative answer** rather than claiming a trust anchor the port never
    /// asserted.
    fn class(&self) -> BackendClass {
        Self::CLASS
    }

    /// Fill `out` from `offset`.
    ///
    /// Must be side-effect free and repeatable: this crate reads the same bytes
    /// twice and compares the results, and a backend that returns different
    /// bytes for the same offset — because it is really a counter peripheral
    /// with a read-and-increment behaviour, say — will be reported as a fault.
    /// That is the correct outcome for such a backend behind this trait; it
    /// should implement [`crate::SecurityCounter`] directly instead.
    ///
    /// # Errors
    ///
    /// [`RotError::IndexOutOfRange`] if `offset + out.len()` leaves the region,
    /// [`RotError::Backend`] for a hardware failure.
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), RotError>;

    /// Program the `1` bits of `bits` at `offset`, within `region`.
    ///
    /// The operation is a bitwise OR into what is already there, in logical
    /// polarity. A `0` bit in `bits` means "leave this bit alone", **not** "set
    /// it to zero": there is no way to express the latter in one-time-
    /// programmable memory and a port must not invent one.
    ///
    /// ## Why `region` is a parameter and not something the port derives
    ///
    /// A port has to refuse a write to a locked region, and it only has an
    /// offset to go on. Mapping an offset back to a region means replicating
    /// [`crate::Layout`]'s arithmetic inside the port, in every port, and
    /// getting it wrong there means either a lock that does not hold or a write
    /// refused against the wrong bit. So the library says which region it is
    /// writing — it knows, at every call site — and the port checks that
    /// region's lock bit and nothing else.
    ///
    /// A part with one lock bit for the whole user OTP answers every region
    /// from that bit. That is a legitimate port and it has a consequence worth
    /// stating: locking it locks [`Region::Counters`] too, and a device whose
    /// counter field cannot be programmed cannot raise its rollback floor
    /// again. On such a part, lock the region at end-of-life or not at all, and
    /// rely on [`crate::layout::POLICY_REQUIRE_SLOT_LOCK`] staying unset.
    ///
    /// A port that can detect the attempt should return
    /// [`RotError::Malformed`] if a caller asks to program a pattern that would
    /// require clearing a programmed bit. The mock does detect it, which is how
    /// the tests prove this crate's provisioning sequence only ever adds bits.
    ///
    /// # Errors
    ///
    /// [`RotError::Locked`] if the region is locked, [`RotError::IndexOutOfRange`]
    /// if the write leaves the region, [`RotError::Backend`] for a programming
    /// failure, [`RotError::Malformed`] for an impossible transition.
    fn program(&mut self, region: Region, offset: u32, bits: &[u8]) -> Result<(), RotError>;

    /// Whether `region` is locked against further programming.
    ///
    /// # Errors
    ///
    /// [`RotError::Unsupported`] on a part with no lock mechanism —
    /// a true answer, which the caller can act on. Do not return `Ok(false)`
    /// to mean "I cannot tell".
    fn is_locked(&self, region: Region) -> Result<bool, RotError>;

    /// Lock `region` against further programming, irreversibly.
    ///
    /// # Errors
    ///
    /// [`RotError::Unsupported`] on a part with no lock mechanism,
    /// [`RotError::Backend`] for a failure.
    fn lock(&mut self, region: Region) -> Result<(), RotError>;

    /// How many bytes this backend addresses, from offset 0.
    ///
    /// Used to check a [`crate::Layout`] against the part before the first
    /// read, so that a layout too big for the silicon is a configuration error
    /// at boot rather than a truncated digest comparison.
    fn capacity(&self) -> u32;
}

/// Hardware whose OTP reads erased as ones and programs bits to zero.
///
/// A separate trait from [`OtpBackend`], with method names that state their own
/// polarity, because the alternative — reusing `OtpBackend` and documenting
/// that `program` means AND here and OR there — is the kind of ambiguity that
/// produces a port which reads correctly and programs the complement of what it
/// was asked to. Implement this one, wrap it in [`InvertedPolarity`], and the
/// rest of the crate sees the logical polarity it requires.
pub trait InvertedOtp {
    /// What kind of storage this is. Forwarded unchanged by
    /// [`InvertedPolarity`]: complementing bits does not alter what the bits
    /// are kept in.
    const CLASS: BackendClass;

    /// Fill `out` from `offset` with **raw hardware bytes** — erased reads as
    /// `0xFF`.
    ///
    /// # Errors
    ///
    /// As [`OtpBackend::read`].
    fn read_raw(&self, offset: u32, out: &mut [u8]) -> Result<(), RotError>;

    /// Program (drive to zero) every bit that is **zero** in `mask`, leaving
    /// every bit that is one alone, within `region`.
    ///
    /// In other words: `cell &= mask`, applied to the hardware bytes. A port
    /// whose programming granularity is wider than a byte must read-modify-write
    /// within its granule and must not disturb bytes outside `mask`'s range.
    ///
    /// # Errors
    ///
    /// As [`OtpBackend::program`].
    fn program_zeros(&mut self, region: Region, offset: u32, mask: &[u8]) -> Result<(), RotError>;

    /// As [`OtpBackend::is_locked`].
    ///
    /// # Errors
    ///
    /// As [`OtpBackend::is_locked`].
    fn is_locked(&self, region: Region) -> Result<bool, RotError>;

    /// As [`OtpBackend::lock`].
    ///
    /// # Errors
    ///
    /// As [`OtpBackend::lock`].
    fn lock(&mut self, region: Region) -> Result<(), RotError>;

    /// As [`OtpBackend::capacity`].
    fn capacity(&self) -> u32;
}

/// Presents an [`InvertedOtp`] part in the logical polarity [`OtpBackend`]
/// requires: erased reads as zero, programming sets bits to one.
///
/// Every byte is complemented on the way in and on the way out. That is the
/// whole of it, and it is here because writing that complement at each port is
/// how half of them end up with it in only one direction.
#[derive(Debug, Clone, Copy)]
pub struct InvertedPolarity<B>(pub B);

impl<B: InvertedOtp> OtpBackend for InvertedPolarity<B> {
    const CLASS: BackendClass = B::CLASS;

    fn class(&self) -> BackendClass {
        // Complementing bits does not change what the bits are kept in, so the
        // wrapper is transparent here. `InvertedOtp` has no runtime form of
        // this, because the only backend that needs one is the C-ABI adapter
        // and that implements `OtpBackend` directly.
        B::CLASS
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), RotError> {
        self.0.read_raw(offset, out)?;
        for byte in out.iter_mut() {
            *byte = !*byte;
        }
        Ok(())
    }

    fn program(&mut self, region: Region, offset: u32, bits: &[u8]) -> Result<(), RotError> {
        // A logical `1` means "program this bit", which on this hardware means
        // driving it to zero. `program_zeros` programs the zero bits of its
        // mask, so the mask is the complement of the logical pattern: logical
        // ones become mask zeros (program them), logical zeros become mask ones
        // (leave them).
        let mut buffer = [0u8; PROGRAM_CHUNK];
        let mut done: usize = 0;
        while done < bits.len() {
            let Some(remaining) = bits.get(done..) else {
                return Err(RotError::IndexOutOfRange);
            };
            let take = core::cmp::min(remaining.len(), PROGRAM_CHUNK);
            let Some(source) = remaining.get(..take) else {
                return Err(RotError::IndexOutOfRange);
            };
            let Some(scratch) = buffer.get_mut(..take) else {
                return Err(RotError::IndexOutOfRange);
            };
            for (dst, src) in scratch.iter_mut().zip(source.iter()) {
                *dst = !*src;
            }
            let Ok(step) = u32::try_from(done) else {
                return Err(RotError::IndexOutOfRange);
            };
            let Some(at) = offset.checked_add(step) else {
                return Err(RotError::IndexOutOfRange);
            };
            self.0.program_zeros(region, at, scratch)?;
            let Some(next) = done.checked_add(take) else {
                return Err(RotError::IndexOutOfRange);
            };
            done = next;
        }
        Ok(())
    }

    fn is_locked(&self, region: Region) -> Result<bool, RotError> {
        self.0.is_locked(region)
    }

    fn lock(&mut self, region: Region) -> Result<(), RotError> {
        self.0.lock(region)
    }

    fn capacity(&self) -> u32 {
        self.0.capacity()
    }
}

/// Chunk size [`InvertedPolarity::program`] complements in, in bytes.
///
/// A stack buffer, because this crate has no allocator. 36 bytes is a key
/// slot's digest plus its status word, which is the largest single program this
/// crate issues; anything larger is chunked.
const PROGRAM_CHUNK: usize = 36;

/// Read the same bytes twice and require the two reads to agree.
///
/// ## Why a double read is not paranoia here
///
/// Everything downstream of this function treats what it returns as the
/// device's immutable truth. A single read of an OTP region crosses a bus, a
/// controller, a sense amplifier and a shift register, and a glitch landing
/// anywhere along it produces bytes that look exactly like provisioned data.
/// The counter comparison that follows cannot distinguish "the device counter
/// is 7" from "the device counter is 7 because a fault cleared the top bit of
/// 0x47" — the second is a silent rollback window, and the compare is perfect
/// in both cases.
///
/// Two reads do not make that impossible. They make a *single* disturbance
/// detectable, which is the same bargain the rest of the stack strikes.
///
/// ## What it does not do
///
/// It does not defend against a backend that lies consistently, a bus attacker
/// who can answer both reads the same way, or a part whose OTP has genuinely
/// been reprogrammed. No amount of reading detects any of those; they are the
/// reason [`BackendClass`] exists and the reason the lock bits in
/// [`crate::provision`] matter.
///
/// The two reads are separated by [`pqverify::fi::jitter`], so they are not a
/// fixed number of cycles apart. With [`pqverify::fi::NoEntropy`] — which is
/// what an early boot stage has — the jitter is a no-op and that separation is
/// absent; the comparison still happens.
///
/// # Errors
///
/// [`RotError::Fault`] if the two reads differ, plus whatever the backend
/// returns.
pub fn read_twice<B, E>(
    backend: &B,
    offset: u32,
    first: &mut [u8],
    second: &mut [u8],
    entropy: &mut E,
) -> Result<(), RotError>
where
    B: OtpBackend + ?Sized,
    E: pqverify::fi::FaultEntropy + ?Sized,
{
    if first.len() != second.len() || first.is_empty() {
        return Err(RotError::BufferSize);
    }
    backend.read(offset, first)?;
    pqverify::fi::jitter(entropy);
    backend.read(offset, second)?;

    // The verifier core's hardened comparison, not `==`. Two independent folds
    // plus a reference pass, with a positional witness that a shortened loop
    // cannot forge. An empty slice is rejected above, because
    // `checked_bytes_eq` returns a reject for empty inputs and a caller
    // reading "reject" here would see a fault, which is a confusing way to
    // report "you asked me to compare nothing".
    let verdict = pqverify::fi::checked_bytes_eq(first, second);
    match verdict.classify() {
        pqverify::fi::Verdict3::Accept => Ok(()),
        // The two reads differed, or the comparison itself faulted. Both are
        // faults: there is no legitimate reason for one OTP offset to hold two
        // values a few microseconds apart.
        _ => Err(RotError::Fault),
    }
}
