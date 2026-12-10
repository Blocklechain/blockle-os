//! Declared module capabilities — what kernel surface a module may touch.
//!
//! A loadable module declares, in its signed metadata, the set of kernel
//! surfaces it intends to use. The kernel loads it only if every declared
//! capability is in the set the policy grants (see [`crate::gate::Policy`]). A
//! module that declares a capability the kernel does not grant is refused
//! *before* it is mapped executable — the declaration is part of the signed
//! bytes, so it cannot be widened after signing without breaking the signature.
//!
//! This is a coarse, allowlist-shaped control, not a sandbox: it decides
//! whether a module may be loaded at all, and real confinement of what a loaded
//! driver can reach (IOMMU, ring separation) is a hardware property this
//! emulated build does not enforce. See the crate-level honesty note.

/// A bitset of capability flags, as it appears in a module's signed metadata.
///
/// A newtype rather than a bare `u64` so a capability set cannot be confused
/// with any other 64-bit field in the format, and so the "is this subset
/// granted" question has exactly one implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capabilities(u64);

/// Serial console output.
pub const CONSOLE: u64 = 1 << 0;
/// A periodic timer / tick source.
pub const TIMER: u64 = 1 << 1;
/// Block storage I/O.
pub const BLOCK_IO: u64 = 1 << 2;
/// Network I/O.
pub const NET_IO: u64 = 1 << 3;
/// Raw memory-mapped-I/O access to a device region.
pub const MMIO: u64 = 1 << 4;

/// Every capability bit this build understands. A module declaring a bit
/// outside this mask is using a reserved capability and is refused, because a
/// kernel must not grant a surface it has no name for.
pub const KNOWN: u64 = CONSOLE | TIMER | BLOCK_IO | NET_IO | MMIO;

impl Capabilities {
    /// Wrap a raw capability bitset.
    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// The raw bits.
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Whether every declared bit is a capability this build understands.
    #[must_use]
    pub const fn all_known(self) -> bool {
        self.0 & !KNOWN == 0
    }

    /// Whether every capability in `self` is also present in `granted`.
    ///
    /// The load test: `module.capabilities().subset_of(policy.granted)`.
    #[must_use]
    pub const fn subset_of(self, granted: Capabilities) -> bool {
        self.0 & !granted.0 == 0
    }

    /// Whether a specific capability bit is set.
    #[must_use]
    pub const fn contains(self, bit: u64) -> bool {
        self.0 & bit == bit
    }
}
