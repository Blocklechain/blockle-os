//! The on-disk format of a signed, loadable kernel module.
//!
//! This is the existing `BLKIMG1` / `"BLKI"` container
//! (`tools/blockle-sign/src/image.rs`), **extended, not replaced**. The header
//! is unchanged — a 16-byte, big-endian record carrying a `key_kind` code
//! (`3..=5` are ML-DSA) and a `u32` anti-rollback `security_counter`. A
//! loadable module sets `key_kind = 3` (ML-DSA-44) and carries three TLV
//! records:
//!
//! ```text
//! header (16 bytes, unchanged)
//!   "BLKI" | version u16=1 | key_kind u8 | flags u8 | security_counter u32 | tlv_len u32
//!
//! TLV records (big-endian; 8-byte header: type u16, reserved u16, length u32):
//!   PAYLOAD     (0x0001)  relocatable module code+data (position-independent)
//!   MODULE_META (0x0010)  fixed-layout signed manifest (see `Meta`)
//!   SIGNATURE   (0x0002)  detached ML-DSA signature, length == tier signature_len
//! ```
//!
//! # What the signature covers, and why it is parsed this way
//!
//! The detached signature is over the **`MODULE_META` manifest**, and the
//! manifest commits to the payload by exact length and SHA-256. [`Parsed`]
//! therefore hands the verifier exactly two slices — the manifest bytes and the
//! signature bytes — with no in-place surgery, and [`crate::gate`] separately
//! checks that the payload's length and digest equal the manifest's fields.
//!
//! This is cryptographically equivalent to signing `PAYLOAD || MODULE_META`
//! (any change to the payload breaks the digest check; any change to the
//! manifest breaks the signature) and is the standard secure-boot manifest
//! construction: it needs no allocator and no contiguous `payload || meta`
//! buffer, which matters because `pqverify::mldsa` offers no chunked message
//! path — the signed message must be one slice, and the fixed-size manifest is
//! that slice regardless of how large the payload is.
//!
//! The container carries no "is valid" bit. Validity is the signature verifying
//! under the kernel trust root, and nothing weaker.

use crate::capabilities::Capabilities;

/// `"BLKI"`, the first four bytes of every container. Matches
/// `tools/blockle-sign`'s `image::MAGIC`.
pub const MAGIC: [u8; 4] = *b"BLKI";

/// The container format version this build reads. Matches
/// `tools/blockle-sign`'s `image::FORMAT_VERSION`.
pub const FORMAT_VERSION: u16 = 1;

/// Fixed header length, in bytes.
pub const HEADER_LEN: usize = 16;

/// Per-record TLV header length, in bytes.
pub const TLV_HEADER_LEN: usize = 8;

/// `key_kind` code for an ML-DSA-44-signed module. Matches the `3..=5` ML-DSA
/// range reserved in the `BLKIMG1` header and `blockle_rot::KeyKind`.
pub const KEY_KIND_ML_DSA_44: u8 = 3;
/// `key_kind` code for an ML-DSA-65-signed module.
pub const KEY_KIND_ML_DSA_65: u8 = 4;
/// `key_kind` code for an ML-DSA-87-signed module.
pub const KEY_KIND_ML_DSA_87: u8 = 5;

/// Flag bit (header byte 7, bit 0): the root of trust is software-modelled, not
/// silicon. Matches `tools/blockle-sign`'s `FLAG_SOFTWARE_MODELLED_ROT`. Set on
/// everything the emulated build produces.
pub const FLAG_SOFTWARE_MODELLED_ROT: u8 = 1 << 0;

/// TLV record types.
pub mod tlv {
    /// The module payload — the relocatable code+data.
    pub const PAYLOAD: u16 = 0x0001;
    /// The detached signature over the [`super::Meta`] manifest.
    pub const SIGNATURE: u16 = 0x0002;
    /// The fixed-layout signed manifest. New in the module lane.
    pub const MODULE_META: u16 = 0x0010;
}

/// Problems the parser reports. Deliberately coarse, like `pqverify::Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Wrong magic, unknown version, truncation, or a record running past the
    /// declared TLV region.
    BadEncoding,
    /// No `PAYLOAD` record.
    MissingPayload,
    /// No `MODULE_META` record.
    MissingMeta,
}

impl ParseError {
    /// A short, non-allocating description.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ParseError::BadEncoding => "malformed container encoding",
            ParseError::MissingPayload => "container has no PAYLOAD record",
            ParseError::MissingMeta => "container has no MODULE_META record",
        }
    }
}

// --- big-endian readers, indexing- and overflow-free -----------------------

fn read_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let arr: [u8; 2] = bytes.get(off..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(arr))
}

fn read_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let arr: [u8; 4] = bytes.get(off..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn read_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let arr: [u8; 8] = bytes.get(off..end)?.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

fn read_array<const N: usize>(bytes: &[u8], off: usize) -> Option<[u8; N]> {
    let end = off.checked_add(N)?;
    bytes.get(off..end)?.try_into().ok()
}

// ---------------------------------------------------------------------------
// The signed manifest
// ---------------------------------------------------------------------------

/// Length of a SHA-256 digest, in bytes.
pub const DIGEST_LEN: usize = 32;

/// Longest module name the manifest holds, in bytes.
pub const NAME_MAX: usize = 32;

/// Fixed length of a `MODULE_META` record's value, in bytes.
pub const META_LEN: usize = 110;

/// `Meta` version this build understands.
pub const META_VERSION: u16 = 1;

/// 8-byte manifest magic. Distinct from the container magic so a manifest slice
/// is never mistaken for a container.
pub const META_MAGIC: [u8; 8] = *b"BLKMOD1\0";

/// Sentinel `exit_offset` meaning "this module declares no exit entry".
pub const NO_EXIT: u64 = u64::MAX;

/// The signed, fixed-layout module manifest.
///
/// Layout, all integers big-endian:
///
/// | offset | len | field |
/// |---|---|---|
/// | 0   | 8  | `"BLKMOD1\0"` |
/// | 8   | 2  | manifest version (1) |
/// | 10  | 2  | target kernel ABI version it is built against |
/// | 12  | 2  | module name length (`0..=32`) |
/// | 14  | 32 | module name, NUL-padded |
/// | 46  | 8  | payload length in bytes |
/// | 54  | 32 | SHA-256 over the payload |
/// | 86  | 8  | `init` entry offset into the payload |
/// | 94  | 8  | `exit` entry offset, or [`NO_EXIT`] |
/// | 102 | 8  | declared capability bitset |
///
/// The payload is bound in by length and digest, so the signature over this
/// 110-byte manifest is a signature over the payload too. The name is bounded
/// and NUL-free-checked so a parser needs no allocator and cannot be driven
/// past its buffer by a length field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    /// The kernel ABI version the module was built against.
    pub target_abi: u16,
    /// Module name bytes (the first `name_len` of them are meaningful).
    pub name: [u8; NAME_MAX],
    /// Valid length of [`Meta::name`].
    pub name_len: usize,
    /// Declared payload length, which must equal the actual payload length.
    pub payload_len: u64,
    /// SHA-256 the payload must hash to.
    pub payload_sha256: [u8; DIGEST_LEN],
    /// Offset of the `init` entry within the payload.
    pub init_offset: u64,
    /// Offset of the `exit` entry within the payload, or [`NO_EXIT`].
    pub exit_offset: u64,
    /// Capabilities the module declares it will use.
    pub capabilities: Capabilities,
}

impl Meta {
    /// Decode a manifest from its exact 110-byte record value.
    ///
    /// Returns `None` on wrong magic, unknown version, an over-long name
    /// length, or the wrong total length — never on partial input, because a
    /// manifest is fixed-size and a short one is not a manifest.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != META_LEN {
            return None;
        }
        if read_array::<8>(bytes, 0)? != META_MAGIC {
            return None;
        }
        if read_u16(bytes, 8)? != META_VERSION {
            return None;
        }
        let target_abi = read_u16(bytes, 10)?;
        let name_len = read_u16(bytes, 12)? as usize;
        if name_len > NAME_MAX {
            return None;
        }
        let name = read_array::<NAME_MAX>(bytes, 14)?;
        let payload_len = read_u64(bytes, 46)?;
        let payload_sha256 = read_array::<DIGEST_LEN>(bytes, 54)?;
        let init_offset = read_u64(bytes, 86)?;
        let exit_offset = read_u64(bytes, 94)?;
        let capabilities = Capabilities::from_bits(read_u64(bytes, 102)?);
        Some(Self {
            target_abi,
            name,
            name_len,
            payload_len,
            payload_sha256,
            init_offset,
            exit_offset,
            capabilities,
        })
    }

    /// The module name as UTF-8, or `None` if it is not valid UTF-8. For
    /// logging only; never used for a trust decision.
    #[must_use]
    pub fn name_str(&self) -> Option<&str> {
        let slice = self.name.get(..self.name_len)?;
        core::str::from_utf8(slice).ok()
    }

    /// Encode this manifest to its 110-byte record value. Available with the
    /// `encode` feature; used by the demo signer and the host tests.
    #[cfg(feature = "encode")]
    #[must_use]
    pub fn encode(&self) -> [u8; META_LEN] {
        let mut out = [0u8; META_LEN];
        put(&mut out, 0, &META_MAGIC);
        put(&mut out, 8, &META_VERSION.to_be_bytes());
        put(&mut out, 10, &self.target_abi.to_be_bytes());
        let name_len = if self.name_len > NAME_MAX {
            NAME_MAX
        } else {
            self.name_len
        };
        put(&mut out, 12, &(name_len as u16).to_be_bytes());
        put(&mut out, 14, &self.name);
        put(&mut out, 46, &self.payload_len.to_be_bytes());
        put(&mut out, 54, &self.payload_sha256);
        put(&mut out, 86, &self.init_offset.to_be_bytes());
        put(&mut out, 94, &self.exit_offset.to_be_bytes());
        put(&mut out, 102, &self.capabilities.bits().to_be_bytes());
        out
    }
}

/// Copy `src` into `dst` at `off`, silently clamped. Used only by the `encode`
/// paths, where offsets and lengths are fixed constants that fit.
#[cfg(feature = "encode")]
fn put(dst: &mut [u8], off: usize, src: &[u8]) {
    if let Some(end) = off.checked_add(src.len()) {
        if let Some(slot) = dst.get_mut(off..end) {
            slot.copy_from_slice(src);
        }
    }
}

// ---------------------------------------------------------------------------
// The parsed container
// ---------------------------------------------------------------------------

/// A parsed `BLKIMG1` module container: the header fields plus borrowed slices
/// for the three records. Borrowed because the container normally lives in
/// read-only memory the loader hands over, and nothing here copies it.
#[derive(Debug, Clone, Copy)]
pub struct Parsed<'a> {
    /// Header `key_kind` code (see [`KEY_KIND_ML_DSA_44`]).
    pub key_kind: u8,
    /// Header flags byte.
    pub flags: u8,
    /// Header anti-rollback security counter.
    pub security_counter: u32,
    payload: &'a [u8],
    meta: &'a [u8],
    signature: &'a [u8],
}

impl<'a> Parsed<'a> {
    /// Parse a container. `SIGNATURE` is optional at this layer so the
    /// "unsigned module" negative control reaches the verifier (where an empty
    /// signature fails the length check) rather than being rejected here;
    /// `PAYLOAD` and `MODULE_META` are mandatory.
    ///
    /// # Errors
    ///
    /// [`ParseError::BadEncoding`] for any structural problem,
    /// [`ParseError::MissingPayload`] / [`ParseError::MissingMeta`] for a
    /// missing mandatory record.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ParseError> {
        if read_array::<4>(bytes, 0).ok_or(ParseError::BadEncoding)? != MAGIC {
            return Err(ParseError::BadEncoding);
        }
        if read_u16(bytes, 4).ok_or(ParseError::BadEncoding)? != FORMAT_VERSION {
            return Err(ParseError::BadEncoding);
        }
        let key_kind = *bytes.get(6).ok_or(ParseError::BadEncoding)?;
        let flags = *bytes.get(7).ok_or(ParseError::BadEncoding)?;
        let security_counter = read_u32(bytes, 8).ok_or(ParseError::BadEncoding)?;
        let tlv_len = read_u32(bytes, 12).ok_or(ParseError::BadEncoding)? as usize;

        let tlv_end = HEADER_LEN
            .checked_add(tlv_len)
            .ok_or(ParseError::BadEncoding)?;
        let region = bytes
            .get(HEADER_LEN..tlv_end)
            .ok_or(ParseError::BadEncoding)?;

        let mut payload = None;
        let mut meta = None;
        let mut signature = None;

        let mut off = 0usize;
        while off < region.len() {
            let ty = read_u16(region, off).ok_or(ParseError::BadEncoding)?;
            let len = read_u32(region, off.checked_add(4).ok_or(ParseError::BadEncoding)?)
                .ok_or(ParseError::BadEncoding)? as usize;
            let val_start = off.checked_add(TLV_HEADER_LEN).ok_or(ParseError::BadEncoding)?;
            let val_end = val_start.checked_add(len).ok_or(ParseError::BadEncoding)?;
            let value = region.get(val_start..val_end).ok_or(ParseError::BadEncoding)?;
            match ty {
                tlv::PAYLOAD => payload = Some(value),
                tlv::MODULE_META => meta = Some(value),
                tlv::SIGNATURE => signature = Some(value),
                // Unknown records are skipped; the length makes that safe.
                _ => {}
            }
            off = val_end;
        }

        Ok(Self {
            key_kind,
            flags,
            security_counter,
            payload: payload.ok_or(ParseError::MissingPayload)?,
            meta: meta.ok_or(ParseError::MissingMeta)?,
            signature: signature.unwrap_or(&[]),
        })
    }

    /// The payload (relocatable code+data) bytes.
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// The manifest record bytes — the slice the signature covers and the one
    /// handed to the verifier.
    #[must_use]
    pub const fn signed_bytes(&self) -> &'a [u8] {
        self.meta
    }

    /// The detached signature bytes (empty if the container carried none).
    #[must_use]
    pub const fn signature(&self) -> &'a [u8] {
        self.signature
    }

    /// Whether the software-modelled-root flag is set.
    #[must_use]
    pub const fn software_modelled_rot(&self) -> bool {
        self.flags & FLAG_SOFTWARE_MODELLED_ROT != 0
    }

    /// Decode the manifest.
    ///
    /// # Errors
    ///
    /// [`ParseError::BadEncoding`] if the manifest record is not a well-formed
    /// [`Meta`].
    pub fn meta(&self) -> Result<Meta, ParseError> {
        Meta::decode(self.meta).ok_or(ParseError::BadEncoding)
    }
}

/// Serialise a module container to the `BLKIMG1` wire format in `out`,
/// returning the number of bytes written.
///
/// Allocator-free: the caller supplies the buffer. Records are written in the
/// canonical order `PAYLOAD`, `MODULE_META`, `SIGNATURE`. Available with the
/// `encode` feature; used by the demo signer and the host round-trip tests.
///
/// # Errors
///
/// Returns `None` if `out` is too small or the total length overflows `u32`.
#[cfg(feature = "encode")]
#[must_use]
pub fn encode(
    out: &mut [u8],
    key_kind: u8,
    security_counter: u32,
    software_modelled_rot: bool,
    payload: &[u8],
    meta: &[u8; META_LEN],
    signature: &[u8],
) -> Option<usize> {
    // TLV region length first, so it can go in the header.
    let rec = |v: usize| TLV_HEADER_LEN.checked_add(v);
    let tlv_len = rec(payload.len())?
        .checked_add(rec(meta.len())?)?
        .checked_add(rec(signature.len())?)?;
    let total = HEADER_LEN.checked_add(tlv_len)?;
    if out.len() < total || u32::try_from(tlv_len).is_err() {
        return None;
    }

    let mut w = Writer::new(out);
    w.put(&MAGIC)?;
    w.put(&FORMAT_VERSION.to_be_bytes())?;
    w.put(&[key_kind])?;
    w.put(&[if software_modelled_rot {
        FLAG_SOFTWARE_MODELLED_ROT
    } else {
        0
    }])?;
    w.put(&security_counter.to_be_bytes())?;
    w.put(&(tlv_len as u32).to_be_bytes())?;
    w.tlv(tlv::PAYLOAD, payload)?;
    w.tlv(tlv::MODULE_META, meta)?;
    w.tlv(tlv::SIGNATURE, signature)?;
    Some(w.at)
}

#[cfg(feature = "encode")]
struct Writer<'a> {
    buf: &'a mut [u8],
    at: usize,
}

#[cfg(feature = "encode")]
impl<'a> Writer<'a> {
    const fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, at: 0 }
    }

    fn put(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.at.checked_add(bytes.len())?;
        self.buf.get_mut(self.at..end)?.copy_from_slice(bytes);
        self.at = end;
        Some(())
    }

    fn tlv(&mut self, ty: u16, value: &[u8]) -> Option<()> {
        let len = u32::try_from(value.len()).ok()?;
        self.put(&ty.to_be_bytes())?;
        self.put(&0u16.to_be_bytes())?; // reserved
        self.put(&len.to_be_bytes())?;
        self.put(value)
    }
}
