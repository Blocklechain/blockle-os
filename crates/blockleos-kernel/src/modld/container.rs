//! The `no_std`, allocator-free reader for a signed module container.
//!
//! This is the device-side parser for the `BLKIMG1` / `"BLKI"` format that
//! `tools/blockle-sign` writes (`tools/blockle-sign/src/image.rs`). The host
//! tool owns the writer; the kernel only ever *reads*, with no heap and a few
//! hundred bytes of stack, so this parser allocates nothing and returns borrowed
//! slices into the caller's buffer.
//!
//! # What a *module* container is
//!
//! A module is a `BLKIMG1` file whose header `key_kind` is an ML-DSA tier code
//! (`3`/`4`/`5`) and which carries two records:
//!
//! ```text
//! header (16 bytes, unchanged from Phase 3)
//!   "BLKI" | version 1 | key_kind (3=ML-DSA-44) | flags | security_counter u32 | tlv_len u32
//!
//! TLV records:
//!   MODULE_BODY (0x0010)  the signed body: MODULE_META bytes immediately
//!                         followed by PAYLOAD bytes (see `meta`). This is the
//!                         exact, contiguous slice the signature covers.
//!   SIGNATURE   (0x0002)  the detached ML-DSA signature over MODULE_BODY,
//!                         length == tier signature_len (2420 for ML-DSA-44).
//!   PUBLIC_KEY  (0x0003)  optional: a copy of the signer public key, informational.
//!   NOTE        (0x0004)  optional: one-line ASCII note, never parsed for a decision.
//! ```
//!
//! ## Why one `MODULE_BODY` record rather than separate `PAYLOAD` + `MODULE_META`
//!
//! The signature has to be checked against a single contiguous slice —
//! `pqverify::mldsa::verify_with_context` takes the message as one `&[u8]`, and
//! this crate has no allocator to concatenate two records into one buffer. So
//! the signed bytes are stored contiguously, as one record, in the fixed order
//! `MODULE_META || PAYLOAD`. `MODULE_META` is self-delimiting (its own
//! [`ModuleMeta::total_len`] says where it ends), so the loader splits the body
//! back into metadata and payload with no ambiguity and no copy. The signature
//! therefore covers metadata *and* payload exactly, which is the property the
//! Phase 4 plan asks for; it is just carried in one contiguous record so that a
//! heapless verifier can hand the verifier precisely the bytes that were signed.
//!
//! The container still carries no "is valid" bit. Validity is the signature
//! verifying under the kernel trust root, and nothing weaker — the same rule
//! `pqverify` and the Phase 3 container hold.

use crate::modld::error::ModuleError;
use crate::modld::meta::ModuleMeta;

/// `"BLKI"`, the first four bytes of every container.
pub const MAGIC: [u8; 4] = *b"BLKI";

/// Container format version this loader reads.
pub const FORMAT_VERSION: u16 = 1;

/// Fixed header length, in bytes.
pub const HEADER_LEN: usize = 16;

/// Per-record TLV header length, in bytes.
pub const TLV_HEADER_LEN: usize = 8;

/// Flag bit: the root of trust is software-modelled, not silicon. Set on
/// everything the demo signer emits; the loader surfaces it so a boot log can
/// never read as hardware-rooted when it is not.
pub const FLAG_SOFTWARE_MODELLED_ROT: u8 = 1 << 0;

/// TLV record types (the module lane; `SIGNATURE`/`PUBLIC_KEY`/`NOTE` reuse the
/// Phase 3 values).
pub mod tlv {
    /// The signed body: `MODULE_META || PAYLOAD`.
    pub const MODULE_BODY: u16 = 0x0010;
    /// The detached signature over [`MODULE_BODY`].
    pub const SIGNATURE: u16 = 0x0002;
    /// An optional informational copy of the signer public key.
    pub const PUBLIC_KEY: u16 = 0x0003;
    /// An optional one-line ASCII note. Never parsed for a decision.
    pub const NOTE: u16 = 0x0004;
}

/// A parsed module container, borrowing from the caller's buffer.
///
/// Holds the slices a load decision needs: the signed body (what the signature
/// covers), the detached signature, and the header fields. It does *not* decode
/// the metadata here — that is [`Self::image`], done after (or as part of) the
/// verification so a malformed-but-unsigned blob is a cheap structural reject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parsed<'a> {
    key_kind: u8,
    flags: u8,
    header_security_counter: u32,
    body: &'a [u8],
    signature: &'a [u8],
    public_key: Option<&'a [u8]>,
}

impl<'a> Parsed<'a> {
    /// Parse a `BLKIMG1` module container from `bytes`.
    ///
    /// Structural only: it checks the magic, version, and record framing, and
    /// requires the two mandatory records (`MODULE_BODY`, `SIGNATURE`) to be
    /// present. It does **not** verify anything cryptographic and does not
    /// decode the metadata; a successful parse means "well-formed", never
    /// "trusted".
    ///
    /// # Errors
    ///
    /// [`ModuleError::BadContainer`] for any structural problem: short buffer,
    /// wrong magic, unknown version, a record running past the declared TLV
    /// region, or a missing mandatory record.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ModuleError> {
        let header = bytes.get(0..HEADER_LEN).ok_or(ModuleError::BadContainer)?;
        if header.get(0..4) != Some(MAGIC.as_slice()) {
            return Err(ModuleError::BadContainer);
        }
        let version = read_u16(header, 4)?;
        if version != FORMAT_VERSION {
            return Err(ModuleError::BadContainer);
        }
        let key_kind = *header.get(6).ok_or(ModuleError::BadContainer)?;
        let flags = *header.get(7).ok_or(ModuleError::BadContainer)?;
        let header_security_counter = read_u32(header, 8)?;
        let tlv_len = read_u32(header, 12)?;
        let tlv_len = usize::try_from(tlv_len).map_err(|_| ModuleError::BadContainer)?;

        let tlv_end = HEADER_LEN
            .checked_add(tlv_len)
            .ok_or(ModuleError::BadContainer)?;
        let region = bytes
            .get(HEADER_LEN..tlv_end)
            .ok_or(ModuleError::BadContainer)?;

        let mut body = None;
        let mut signature = None;
        let mut public_key = None;

        let mut off = 0usize;
        while off < region.len() {
            let hdr_end = off
                .checked_add(TLV_HEADER_LEN)
                .ok_or(ModuleError::BadContainer)?;
            let rec_hdr = region.get(off..hdr_end).ok_or(ModuleError::BadContainer)?;
            let ty = read_u16(rec_hdr, 0)?;
            let len = read_u32(rec_hdr, 4)?;
            let len = usize::try_from(len).map_err(|_| ModuleError::BadContainer)?;
            let val_end = hdr_end.checked_add(len).ok_or(ModuleError::BadContainer)?;
            let value = region
                .get(hdr_end..val_end)
                .ok_or(ModuleError::BadContainer)?;
            match ty {
                tlv::MODULE_BODY => body = Some(value),
                tlv::SIGNATURE => signature = Some(value),
                tlv::PUBLIC_KEY => public_key = Some(value),
                // Unknown and NOTE records are skipped; the length makes that safe.
                _ => {}
            }
            off = val_end;
        }

        Ok(Parsed {
            key_kind,
            flags,
            header_security_counter,
            body: body.ok_or(ModuleError::BadContainer)?,
            signature: signature.ok_or(ModuleError::BadContainer)?,
            public_key,
        })
    }

    /// The header `key_kind` byte (`3`/`4`/`5` for the ML-DSA tiers).
    #[must_use]
    pub const fn key_kind(&self) -> u8 {
        self.key_kind
    }

    /// The header's advisory anti-rollback counter.
    ///
    /// Advisory because the header is *not* covered by the signature. The
    /// authoritative counter is the one inside the signed [`ModuleMeta`]; the
    /// gate checks the two agree and uses the signed one for the floor decision.
    #[must_use]
    pub const fn header_security_counter(&self) -> u32 {
        self.header_security_counter
    }

    /// Whether the software-modelled-root flag is set.
    #[must_use]
    pub const fn software_modelled_rot(&self) -> bool {
        self.flags & FLAG_SOFTWARE_MODELLED_ROT != 0
    }

    /// The exact contiguous bytes the signature covers: `MODULE_META || PAYLOAD`.
    #[must_use]
    pub const fn signed_bytes(&self) -> &'a [u8] {
        self.body
    }

    /// The detached signature bytes.
    #[must_use]
    pub const fn signature(&self) -> &'a [u8] {
        self.signature
    }

    /// The optional embedded public key copy, if the container carries one.
    #[must_use]
    pub const fn public_key(&self) -> Option<&'a [u8]> {
        self.public_key
    }

    /// Decode the signed body into metadata and payload.
    ///
    /// Splits `MODULE_BODY` into its leading [`ModuleMeta`] and the payload that
    /// follows, and checks the metadata's declared `payload_len` against the
    /// bytes actually present. Decoding does not imply trust — the result is
    /// only authenticated once the signature over [`Self::signed_bytes`] has
    /// verified.
    ///
    /// # Errors
    ///
    /// [`ModuleError::BadMetadata`] for malformed metadata,
    /// [`ModuleError::PayloadLenMismatch`] if the declared length and the bytes
    /// present disagree.
    pub fn image(&self) -> Result<ModuleImage<'a>, ModuleError> {
        let meta = ModuleMeta::parse(self.body)?;
        let payload = self
            .body
            .get(meta.total_len()..)
            .ok_or(ModuleError::BadMetadata)?;
        let declared = usize::try_from(meta.payload_len()).map_err(|_| ModuleError::BadMetadata)?;
        if declared != payload.len() {
            return Err(ModuleError::PayloadLenMismatch);
        }
        Ok(ModuleImage { meta, payload })
    }
}

/// A module split into its authenticated-once-verified metadata and its payload.
#[derive(Debug, Clone, Copy)]
pub struct ModuleImage<'a> {
    meta: ModuleMeta<'a>,
    payload: &'a [u8],
}

impl<'a> ModuleImage<'a> {
    /// The module metadata.
    #[must_use]
    pub const fn meta(&self) -> &ModuleMeta<'a> {
        &self.meta
    }

    /// The payload — the relocatable module code and data.
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

// -- fixed-width big-endian readers, no indexing and no unchecked arithmetic --

fn read_u16(buf: &[u8], off: usize) -> Result<u16, ModuleError> {
    let end = off.checked_add(2).ok_or(ModuleError::BadContainer)?;
    let slice = buf.get(off..end).ok_or(ModuleError::BadContainer)?;
    let bytes: [u8; 2] = slice.try_into().map_err(|_| ModuleError::BadContainer)?;
    Ok(u16::from_be_bytes(bytes))
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, ModuleError> {
    let end = off.checked_add(4).ok_or(ModuleError::BadContainer)?;
    let slice = buf.get(off..end).ok_or(ModuleError::BadContainer)?;
    let bytes: [u8; 4] = slice.try_into().map_err(|_| ModuleError::BadContainer)?;
    Ok(u32::from_be_bytes(bytes))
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
    use crate::modld::meta::{self, NO_EXIT};

    /// Core-only (no alloc) writer: copy `src` at `at`, return its length.
    fn put(out: &mut [u8], at: usize, src: &[u8]) -> usize {
        out[at..at + src.len()].copy_from_slice(src);
        src.len()
    }

    /// Build a MODULE_BODY = meta || payload into `out`; return bytes written.
    /// The declared `payload_len` and the embedded SHA-256 are made consistent
    /// with `payload`.
    pub(crate) fn build_body(
        out: &mut [u8],
        name: &[u8],
        payload: &[u8],
        caps: u32,
        counter: u32,
    ) -> usize {
        let digest = crate::modld::digest::sha256(payload);
        let mut n = 0;
        n += put(out, n, &meta::META_MAGIC);
        n += put(out, n, &meta::META_VERSION.to_be_bytes());
        n += put(out, n, &1u16.to_be_bytes()); // abi
        n += put(out, n, &caps.to_be_bytes());
        n += put(out, n, &counter.to_be_bytes());
        n += put(out, n, &0u64.to_be_bytes()); // init at 0
        n += put(out, n, &NO_EXIT.to_be_bytes());
        n += put(out, n, &(payload.len() as u64).to_be_bytes());
        n += put(out, n, &digest);
        n += put(out, n, &(name.len() as u16).to_be_bytes());
        n += put(out, n, name);
        n += put(out, n, payload);
        n
    }

    /// Build a full container into `out`; return bytes written.
    pub(crate) fn build_container(
        out: &mut [u8],
        key_kind: u8,
        counter: u32,
        body: &[u8],
        signature: &[u8],
    ) -> usize {
        // TLV region first, into the tail; then header, then shift. Simpler:
        // write header placeholder, TLV, then backfill tlv_len.
        let mut n = 0;
        n += put(out, n, &MAGIC);
        n += put(out, n, &FORMAT_VERSION.to_be_bytes());
        n += put(out, n, &[key_kind]);
        n += put(out, n, &[FLAG_SOFTWARE_MODELLED_ROT]);
        n += put(out, n, &counter.to_be_bytes());
        let tlv_len_at = n;
        n += put(out, n, &0u32.to_be_bytes()); // tlv_len placeholder

        let tlv_start = n;
        // MODULE_BODY record
        n += put(out, n, &tlv::MODULE_BODY.to_be_bytes());
        n += put(out, n, &0u16.to_be_bytes()); // reserved
        n += put(out, n, &(body.len() as u32).to_be_bytes());
        n += put(out, n, body);
        // SIGNATURE record
        n += put(out, n, &tlv::SIGNATURE.to_be_bytes());
        n += put(out, n, &0u16.to_be_bytes());
        n += put(out, n, &(signature.len() as u32).to_be_bytes());
        n += put(out, n, signature);

        let tlv_len = (n - tlv_start) as u32;
        out[tlv_len_at..tlv_len_at + 4].copy_from_slice(&tlv_len.to_be_bytes());
        n
    }

    #[test]
    fn parses_body_and_signature() {
        let mut bodybuf = [0u8; 512];
        let payload = b"\x90\x90\x90\x90payload";
        let bl = build_body(&mut bodybuf, b"demo", payload, meta::cap::CONSOLE, 5);
        let sig = [0xABu8; 2420];
        let mut buf = [0u8; 4096];
        let n = build_container(&mut buf, 3, 5, &bodybuf[..bl], &sig);

        let parsed = Parsed::parse(&buf[..n]).expect("well-formed");
        assert_eq!(parsed.key_kind(), 3);
        assert_eq!(parsed.header_security_counter(), 5);
        assert!(parsed.software_modelled_rot());
        assert_eq!(parsed.signed_bytes(), &bodybuf[..bl]);
        assert_eq!(parsed.signature().len(), 2420);

        let image = parsed.image().expect("splits");
        assert_eq!(image.meta().name(), b"demo");
        assert_eq!(image.payload(), payload);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bodybuf = [0u8; 256];
        let bl = build_body(&mut bodybuf, b"x", b"\x00\x00", 0, 0);
        let mut buf = [0u8; 4096];
        let n = build_container(&mut buf, 3, 0, &bodybuf[..bl], &[0u8; 2420]);
        buf[0] = b'Z';
        assert_eq!(Parsed::parse(&buf[..n]), Err(ModuleError::BadContainer));
    }

    #[test]
    fn rejects_missing_signature_record() {
        // A container whose only record is MODULE_BODY: no SIGNATURE present.
        let mut bodybuf = [0u8; 256];
        let bl = build_body(&mut bodybuf, b"x", b"\x00\x00", 0, 0);
        let body = &bodybuf[..bl];
        let mut buf = [0u8; 4096];
        let mut n = 0;
        n += put(&mut buf, n, &MAGIC);
        n += put(&mut buf, n, &FORMAT_VERSION.to_be_bytes());
        n += put(&mut buf, n, &[3u8]);
        n += put(&mut buf, n, &[0u8]);
        n += put(&mut buf, n, &0u32.to_be_bytes()); // tlv_len placeholder at [12..16]
                                                    // write a MODULE_BODY-only TLV region
        let tlv_start = n;
        n += put(&mut buf, n, &tlv::MODULE_BODY.to_be_bytes());
        n += put(&mut buf, n, &0u16.to_be_bytes());
        n += put(&mut buf, n, &(body.len() as u32).to_be_bytes());
        n += put(&mut buf, n, body);
        let tlv_len = (n - tlv_start) as u32;
        buf[12..16].copy_from_slice(&tlv_len.to_be_bytes());
        assert_eq!(Parsed::parse(&buf[..n]), Err(ModuleError::BadContainer));
    }

    #[test]
    fn rejects_record_past_region() {
        let mut bodybuf = [0u8; 256];
        let bl = build_body(&mut bodybuf, b"x", b"\x00\x00", 0, 0);
        let mut buf = [0u8; 4096];
        let n = build_container(&mut buf, 3, 0, &bodybuf[..bl], &[0u8; 8]);
        // Corrupt the declared tlv_len to claim more than is present.
        buf[12..16].copy_from_slice(&((n as u32) + 64).to_be_bytes());
        assert_eq!(Parsed::parse(&buf[..n]), Err(ModuleError::BadContainer));
    }

    #[test]
    fn detects_payload_length_mismatch() {
        // Declared payload_len inside meta won't match a truncated payload tail.
        let mut bodybuf = [0u8; 256];
        let bl = build_body(&mut bodybuf, b"x", b"12345678", 0, 0);
        // Drop two payload bytes from the body tail.
        let short_body = &bodybuf[..bl - 2];
        let mut buf = [0u8; 4096];
        let n = build_container(&mut buf, 3, 0, short_body, &[0u8; 2420]);
        let parsed = Parsed::parse(&buf[..n]).expect("structure still parses");
        assert!(matches!(
            parsed.image(),
            Err(ModuleError::PayloadLenMismatch) | Err(ModuleError::BadMetadata)
        ));
    }
}
