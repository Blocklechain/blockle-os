//! `MODULE_META` — the fixed-layout, signed metadata of a loadable module.
//!
//! The metadata is part of the signed body (see [`super::container`]): the
//! ML-DSA signature covers `MODULE_META || PAYLOAD`, so every field parsed here
//! is authenticated once the signature verifies. Nothing in this file makes a
//! trust decision; it only decodes bytes into fields and range-checks them so
//! the loader never acts on a nonsensical offset.
//!
//! # Why fixed-layout rather than TLV-within-TLV
//!
//! The container around it is TLV because records come and go between format
//! versions. The metadata is the opposite: it is a fixed record whose every
//! field the loader needs, so a flat big-endian struct with one bounded
//! variable-length tail (the name) is simpler to parse with no allocator and
//! has fewer places a parser can be steered wrong.
//!
//! ```text
//! MODULE_META (big-endian, 74-byte fixed prefix + name)
//!    0   4   meta magic        "MMT1" = 0x4D 0x4D 0x54 0x31
//!    4   2   meta version      u16  = 1
//!    6   2   module ABI        u16  the kernel module-ABI version it targets
//!    8   4   capabilities      u32  bitset of the kernel surface it may touch
//!   12   4   security counter  u32  authenticated anti-rollback counter
//!   16   8   init offset       u64  offset into PAYLOAD of the init entry
//!   24   8   exit offset       u64  offset into PAYLOAD of exit, or u64::MAX = none
//!   32   8   payload length    u64  length of PAYLOAD in bytes
//!   40  32   payload SHA-256         digest of PAYLOAD (self-consistency)
//!   72   2   name length       u16  <= MAX_NAME_LEN
//!   74  ..   name bytes             ASCII, NUL-free, `name length` bytes
//! ```

use crate::modld::error::ModuleError;

/// `"MMT1"`, the first four bytes of every `MODULE_META` block.
pub const META_MAGIC: [u8; 4] = *b"MMT1";

/// The `MODULE_META` layout version this loader understands.
pub const META_VERSION: u16 = 1;

/// Bytes before the variable-length name tail.
pub const FIXED_PREFIX_LEN: usize = 74;

/// Longest module name the loader will accept, in bytes. Bounded so a name
/// never drives an unbounded read and so a log line has a known maximum width.
pub const MAX_NAME_LEN: usize = 64;

/// Sentinel `exit_offset` meaning "this module has no exit entry".
pub const NO_EXIT: u64 = u64::MAX;

/// Declared capabilities — the kernel surface a module says it needs.
///
/// Advisory in this reference lane: the loader records what a module *declared*
/// and the kernel can refuse to grant a surface it did not ask for. Enforcing a
/// capability (actually denying the syscall / MMIO range at runtime) is a kernel
/// property exercised functionally under QEMU; real isolation (IOMMU, per-module
/// page tables) is **needs-silicon**.
pub mod cap {
    /// May write to the kernel console.
    pub const CONSOLE: u32 = 1 << 0;
    /// May register a timer / periodic callback.
    pub const TIMER: u32 = 1 << 1;
    /// May map a memory-mapped I/O range.
    pub const MMIO: u32 = 1 << 2;
    /// May request frames from the physical-frame allocator.
    pub const ALLOC: u32 = 1 << 3;
    /// May register an interrupt handler.
    pub const IRQ: u32 = 1 << 4;
    /// Every capability bit this loader defines. A module declaring a bit
    /// outside this mask is treated as malformed metadata.
    pub const KNOWN: u32 = CONSOLE | TIMER | MMIO | ALLOC | IRQ;
}

/// Decoded, range-checked module metadata, borrowed from the signed body.
///
/// Construction does not imply trust: a [`ModuleMeta`] parsed from an
/// unverified body is just well-formed bytes. It becomes *authenticated* only
/// once [`super::gate::authorize_module`] has verified the signature over the
/// body it was parsed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleMeta<'a> {
    abi_version: u16,
    capabilities: u32,
    security_counter: u32,
    init_offset: u64,
    exit_offset: u64,
    payload_len: u64,
    payload_sha256: &'a [u8],
    name: &'a [u8],
    /// Total encoded length of this metadata block (prefix + name), so the
    /// caller can split the signed body into metadata and payload.
    total_len: usize,
}

impl<'a> ModuleMeta<'a> {
    /// Parse a `MODULE_META` block from the start of `body`.
    ///
    /// Returns the metadata and the number of bytes it occupied, so the caller
    /// can take the payload as `&body[meta_total..]`.
    ///
    /// # Errors
    ///
    /// [`ModuleError::BadMetadata`] for a bad magic, an unknown version, an
    /// over-long name, an unknown capability bit, or an `init` offset outside
    /// the declared payload.
    pub fn parse(body: &'a [u8]) -> Result<Self, ModuleError> {
        let magic = body.get(0..4).ok_or(ModuleError::BadMetadata)?;
        if magic != META_MAGIC {
            return Err(ModuleError::BadMetadata);
        }
        let version = read_u16(body, 4)?;
        if version != META_VERSION {
            return Err(ModuleError::BadMetadata);
        }

        let abi_version = read_u16(body, 6)?;
        let capabilities = read_u32(body, 8)?;
        if capabilities & !cap::KNOWN != 0 {
            // A module that asks for a capability this kernel does not define is
            // refused rather than silently granted nothing: the mismatch means
            // the module was built against a surface this kernel does not have.
            return Err(ModuleError::BadMetadata);
        }
        let security_counter = read_u32(body, 12)?;
        let init_offset = read_u64(body, 16)?;
        let exit_offset = read_u64(body, 24)?;
        let payload_len = read_u64(body, 32)?;

        let payload_sha256 = body.get(40..72).ok_or(ModuleError::BadMetadata)?;

        let name_len = usize::from(read_u16(body, 72)?);
        if name_len > MAX_NAME_LEN {
            return Err(ModuleError::BadMetadata);
        }
        let total_len = FIXED_PREFIX_LEN
            .checked_add(name_len)
            .ok_or(ModuleError::BadMetadata)?;
        let name = body
            .get(FIXED_PREFIX_LEN..total_len)
            .ok_or(ModuleError::BadMetadata)?;
        if name.iter().any(|b| *b == 0) {
            return Err(ModuleError::BadMetadata);
        }

        // init must be inside the payload; exit, if present, too. These bounds
        // are on the declared payload_len; the caller separately checks that the
        // bytes actually present equal payload_len.
        if init_offset >= payload_len {
            return Err(ModuleError::BadMetadata);
        }
        if exit_offset != NO_EXIT && exit_offset >= payload_len {
            return Err(ModuleError::BadMetadata);
        }

        Ok(ModuleMeta {
            abi_version,
            capabilities,
            security_counter,
            init_offset,
            exit_offset,
            payload_len,
            payload_sha256,
            name,
            total_len,
        })
    }

    /// Encoded length of this metadata block, prefix plus name.
    #[must_use]
    pub const fn total_len(&self) -> usize {
        self.total_len
    }

    /// The module ABI version this module targets.
    #[must_use]
    pub const fn abi_version(&self) -> u16 {
        self.abi_version
    }

    /// The declared capability bitset.
    #[must_use]
    pub const fn capabilities(&self) -> u32 {
        self.capabilities
    }

    /// Whether every bit in `wanted` is declared by this module.
    #[must_use]
    pub const fn declares(&self, wanted: u32) -> bool {
        self.capabilities & wanted == wanted
    }

    /// The authenticated anti-rollback counter.
    #[must_use]
    pub const fn security_counter(&self) -> u32 {
        self.security_counter
    }

    /// Offset of the `init` entry within the payload.
    #[must_use]
    pub const fn init_offset(&self) -> u64 {
        self.init_offset
    }

    /// Offset of the `exit` entry within the payload, or [`NO_EXIT`].
    #[must_use]
    pub const fn exit_offset(&self) -> u64 {
        self.exit_offset
    }

    /// The declared payload length in bytes.
    #[must_use]
    pub const fn payload_len(&self) -> u64 {
        self.payload_len
    }

    /// The recorded payload SHA-256 (32 bytes).
    #[must_use]
    pub const fn payload_sha256(&self) -> &'a [u8] {
        self.payload_sha256
    }

    /// The module name bytes (ASCII, NUL-free, bounded by [`MAX_NAME_LEN`]).
    #[must_use]
    pub const fn name(&self) -> &'a [u8] {
        self.name
    }
}

// -- fixed-width big-endian readers, no indexing and no unchecked arithmetic --

fn read_u16(buf: &[u8], off: usize) -> Result<u16, ModuleError> {
    let end = off.checked_add(2).ok_or(ModuleError::BadMetadata)?;
    let slice = buf.get(off..end).ok_or(ModuleError::BadMetadata)?;
    let bytes: [u8; 2] = slice.try_into().map_err(|_| ModuleError::BadMetadata)?;
    Ok(u16::from_be_bytes(bytes))
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, ModuleError> {
    let end = off.checked_add(4).ok_or(ModuleError::BadMetadata)?;
    let slice = buf.get(off..end).ok_or(ModuleError::BadMetadata)?;
    let bytes: [u8; 4] = slice.try_into().map_err(|_| ModuleError::BadMetadata)?;
    Ok(u32::from_be_bytes(bytes))
}

fn read_u64(buf: &[u8], off: usize) -> Result<u64, ModuleError> {
    let end = off.checked_add(8).ok_or(ModuleError::BadMetadata)?;
    let slice = buf.get(off..end).ok_or(ModuleError::BadMetadata)?;
    let bytes: [u8; 8] = slice.try_into().map_err(|_| ModuleError::BadMetadata)?;
    Ok(u64::from_be_bytes(bytes))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::panic
)]
mod tests {
    use super::*;

    /// Core-only (no alloc) writer: copy `src` at `at`, return its length.
    fn put(out: &mut [u8], at: usize, src: &[u8]) -> usize {
        out[at..at + src.len()].copy_from_slice(src);
        src.len()
    }

    /// Build a minimal valid MODULE_META into `out`; return the length used.
    pub(crate) fn build_meta(
        out: &mut [u8],
        name: &[u8],
        payload_len: u64,
        caps: u32,
        init: u64,
    ) -> usize {
        let mut n = 0;
        n += put(out, n, &META_MAGIC);
        n += put(out, n, &META_VERSION.to_be_bytes());
        n += put(out, n, &7u16.to_be_bytes()); // abi
        n += put(out, n, &caps.to_be_bytes());
        n += put(out, n, &3u32.to_be_bytes()); // counter
        n += put(out, n, &init.to_be_bytes());
        n += put(out, n, &NO_EXIT.to_be_bytes());
        n += put(out, n, &payload_len.to_be_bytes());
        n += put(out, n, &[0u8; 32]); // sha256 placeholder
        n += put(out, n, &(name.len() as u16).to_be_bytes());
        n += put(out, n, name);
        n
    }

    #[test]
    fn parses_a_well_formed_block() {
        let mut buf = [0u8; 256];
        let n = build_meta(&mut buf, b"demo", 64, cap::CONSOLE, 0);
        let meta = ModuleMeta::parse(&buf[..n]).expect("valid meta");
        assert_eq!(meta.name(), b"demo");
        assert_eq!(meta.payload_len(), 64);
        assert_eq!(meta.total_len(), FIXED_PREFIX_LEN + 4);
        assert!(meta.declares(cap::CONSOLE));
        assert!(!meta.declares(cap::MMIO));
    }

    #[test]
    fn rejects_bad_magic() {
        let mut buf = [0u8; 256];
        let n = build_meta(&mut buf, b"x", 8, 0, 0);
        buf[0] = 0;
        assert_eq!(ModuleMeta::parse(&buf[..n]), Err(ModuleError::BadMetadata));
    }

    #[test]
    fn rejects_unknown_capability_bit() {
        let mut buf = [0u8; 256];
        let n = build_meta(&mut buf, b"x", 8, 1 << 31, 0);
        assert_eq!(ModuleMeta::parse(&buf[..n]), Err(ModuleError::BadMetadata));
    }

    #[test]
    fn rejects_init_outside_payload() {
        let mut buf = [0u8; 256];
        let n = build_meta(&mut buf, b"x", 8, 0, 8); // init == payload_len
        assert_eq!(ModuleMeta::parse(&buf[..n]), Err(ModuleError::BadMetadata));
    }

    #[test]
    fn rejects_overlong_name() {
        let mut buf = [0u8; 256];
        let big = [b'a'; MAX_NAME_LEN + 1];
        let n = build_meta(&mut buf, &big, 8, 0, 0);
        assert_eq!(ModuleMeta::parse(&buf[..n]), Err(ModuleError::BadMetadata));
    }

    #[test]
    fn rejects_embedded_nul_in_name() {
        let mut buf = [0u8; 256];
        let n = build_meta(&mut buf, b"a\0b", 8, 0, 0);
        assert_eq!(ModuleMeta::parse(&buf[..n]), Err(ModuleError::BadMetadata));
    }
}
