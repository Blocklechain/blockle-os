//! The BlockleOS signed-image container, format `BLKIMG1`.
//!
//! A deliberately boring, length-prefixed, big-endian TLV container. Big-endian
//! because RFC 8554 and `blockle-rot` are big-endian and one byte order in the
//! project is worth more than a few saved `swap`s. "Boring" because a
//! bootloader parses this with no allocator and a few hundred bytes of stack,
//! and every field a parser can get wrong is a field an attacker can probe.
//!
//! # Why detached
//!
//! The signature is a separate TLV record from the payload, not interleaved
//! with it. The device verifies with [`pqverify::hss::verify`], which takes the
//! message and the signature as two slices; keeping them as two records means
//! the verifier is handed exactly those two slices with no in-place surgery,
//! and the payload bytes that are hashed are the payload bytes as stored.
//!
//! # Layout
//!
//! ```text
//! header (16 bytes)
//!   0   4   magic            "BLKI"  = 0x42 0x4C 0x4B 0x49
//!   4   2   format version   u16 BE  = 1
//!   6   1   key kind code    matches blockle_rot::KeyKind::code(): 2 = HSS, 1 = LMS, 3..=5 = ML-DSA
//!   7   1   flags            bit0 SOFTWARE_MODELLED_ROT (set for this tool's demo artifacts)
//!   8   4   security counter u32 BE  the image's claimed anti-rollback counter
//!  12   4   tlv region length u32 BE  bytes of TLV records that follow the header
//!
//! then `tlv region length` bytes of records, each:
//!   0   2   type     u16 BE
//!   2   2   reserved u16 BE = 0
//!   4   4   length   u32 BE
//!   8   ..  value    `length` bytes, no padding
//! ```
//!
//! The container carries no hash of its own and no "is valid" bit. Validity is
//! the signature verifying under the anchored key, and nothing weaker — the
//! same rule `pqverify` holds.

use anyhow::{bail, Context, Result};

/// `"BLKI"`, the first four bytes of every container.
pub const MAGIC: [u8; 4] = *b"BLKI";

/// The container format version this build writes and reads.
pub const FORMAT_VERSION: u16 = 1;

/// Fixed header length, in bytes.
pub const HEADER_LEN: usize = 16;

/// Per-record TLV header length, in bytes.
pub const TLV_HEADER_LEN: usize = 8;

/// Flag bit: the root of trust these artifacts assume is software-modelled, not
/// silicon. Set on everything this tool emits for the Phase 3 demo.
pub const FLAG_SOFTWARE_MODELLED_ROT: u8 = 1 << 0;

/// TLV record types.
pub mod tlv {
    /// The image payload — the bytes the signature covers.
    pub const PAYLOAD: u16 = 0x0001;
    /// The detached signature over [`PAYLOAD`].
    pub const SIGNATURE: u16 = 0x0002;
    /// A copy of the signer's public key (informational / UEFI compiled-in
    /// root). The MCU stub uses its own key sector; this lets a loader that
    /// prefers an embedded root find one in the image.
    pub const PUBLIC_KEY: u16 = 0x0003;
    /// A human-readable one-line note (ASCII). Never parsed for a decision.
    pub const NOTE: u16 = 0x0004;
    /// Phase 4 kernel-module metadata: the fixed-layout, signed-over record
    /// described by [`crate::module::ModuleMeta`]. Part of the signed bytes
    /// (`PAYLOAD || MODULE_META`), not informational. A Phase 3 reader that
    /// does not know this type skips it by length, exactly as the format
    /// intends — so adding it does not change how a Phase 3 image decodes.
    pub const MODULE_META: u16 = 0x0010;
}

/// The public-key kind codes, matching `blockle_rot::KeyKind::code()`.
pub mod kind {
    /// Bare LMS (RFC 8554), 56-byte key.
    pub const LMS: u8 = 1;
    /// HSS (hierarchical LMS), 60-byte key. The Phase 3 firmware-style demo.
    pub const HSS: u8 = 2;
    /// ML-DSA-44 (FIPS 204, NIST category 2). The Phase 4 kernel-module
    /// default: a 1312-byte key, a 2420-byte signature. `3..=5` were reserved
    /// for ML-DSA from the start of the format.
    pub const MLDSA44: u8 = 3;
    /// ML-DSA-65 (FIPS 204, NIST category 3). 1952-byte key, 3309-byte
    /// signature.
    pub const MLDSA65: u8 = 4;
    /// ML-DSA-87 (FIPS 204, NIST category 5). 2592-byte key, 4627-byte
    /// signature.
    pub const MLDSA87: u8 = 5;
}

/// A signed image, in memory, ready to encode.
#[derive(Debug, Clone)]
pub struct SignedImage {
    /// Key kind code (see [`kind`]).
    pub key_kind: u8,
    /// The image's claimed anti-rollback security counter.
    pub security_counter: u32,
    /// Whether the root of trust is software-modelled (sets
    /// [`FLAG_SOFTWARE_MODELLED_ROT`]).
    pub software_modelled_rot: bool,
    /// The payload the signature covers.
    pub payload: Vec<u8>,
    /// The detached signature over `payload`.
    pub signature: Vec<u8>,
    /// A copy of the public key, if the image should carry one.
    pub public_key: Option<Vec<u8>>,
    /// An optional one-line ASCII note.
    pub note: Option<String>,
}

impl SignedImage {
    /// Serialise to the `BLKIMG1` wire format.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut tlv = Vec::new();
        push_tlv(&mut tlv, tlv::PAYLOAD, &self.payload);
        push_tlv(&mut tlv, tlv::SIGNATURE, &self.signature);
        if let Some(pk) = &self.public_key {
            push_tlv(&mut tlv, tlv::PUBLIC_KEY, pk);
        }
        if let Some(note) = &self.note {
            push_tlv(&mut tlv, tlv::NOTE, note.as_bytes());
        }

        let mut flags = 0u8;
        if self.software_modelled_rot {
            flags |= FLAG_SOFTWARE_MODELLED_ROT;
        }

        let mut out = Vec::with_capacity(HEADER_LEN + tlv.len());
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        out.push(self.key_kind);
        out.push(flags);
        out.extend_from_slice(&self.security_counter.to_be_bytes());
        // Length fits a u32 for any image this tool builds; clamp defensively.
        let tlv_len = u32::try_from(tlv.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&tlv_len.to_be_bytes());
        out.extend_from_slice(&tlv);
        out
    }

    /// Parse a `BLKIMG1` container. Used by the tool's own tests and anything
    /// else on the host that wants to re-read what it wrote; the device lanes
    /// write their own `no_std` parsers against the format above.
    ///
    /// # Errors
    ///
    /// Any structural problem: wrong magic, unknown version, truncation, a
    /// record that runs past the declared TLV region, or a missing mandatory
    /// record.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_LEN {
            bail!("image shorter than the {HEADER_LEN}-byte header");
        }
        if bytes[0..4] != MAGIC {
            bail!("bad magic; not a BLKIMG container");
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != FORMAT_VERSION {
            bail!("unsupported container version {version}");
        }
        let key_kind = bytes[6];
        let flags = bytes[7];
        let security_counter = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let tlv_len = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;

        let tlv_end = HEADER_LEN
            .checked_add(tlv_len)
            .context("TLV length overflows")?;
        if tlv_end > bytes.len() {
            bail!("declared TLV region runs past the end of the image");
        }
        let region = &bytes[HEADER_LEN..tlv_end];

        let mut payload = None;
        let mut signature = None;
        let mut public_key = None;
        let mut note = None;

        let mut off = 0usize;
        while off < region.len() {
            if off + TLV_HEADER_LEN > region.len() {
                bail!("truncated TLV record header");
            }
            let ty = u16::from_be_bytes([region[off], region[off + 1]]);
            let len = u32::from_be_bytes([
                region[off + 4],
                region[off + 5],
                region[off + 6],
                region[off + 7],
            ]) as usize;
            let val_start = off + TLV_HEADER_LEN;
            let val_end = val_start.checked_add(len).context("TLV value overflows")?;
            if val_end > region.len() {
                bail!("TLV record of type 0x{ty:04x} runs past the TLV region");
            }
            let value = region[val_start..val_end].to_vec();
            match ty {
                tlv::PAYLOAD => payload = Some(value),
                tlv::SIGNATURE => signature = Some(value),
                tlv::PUBLIC_KEY => public_key = Some(value),
                tlv::NOTE => note = Some(String::from_utf8_lossy(&value).into_owned()),
                _ => {} // Unknown records are skipped; the length makes that safe.
            }
            off = val_end;
        }

        Ok(SignedImage {
            key_kind,
            security_counter,
            software_modelled_rot: flags & FLAG_SOFTWARE_MODELLED_ROT != 0,
            payload: payload.context("image has no PAYLOAD record")?,
            signature: signature.context("image has no SIGNATURE record")?,
            public_key,
            note,
        })
    }
}

fn push_tlv(out: &mut Vec<u8>, ty: u16, value: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // reserved
    let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let img = SignedImage {
            key_kind: kind::HSS,
            security_counter: 7,
            software_modelled_rot: true,
            payload: b"the tenth amendment".to_vec(),
            signature: vec![0xAB; 2644],
            public_key: Some(vec![0xCD; 60]),
            note: Some("demo".into()),
        };
        let bytes = img.encode();
        let back = SignedImage::decode(&bytes).unwrap();
        assert_eq!(back.key_kind, img.key_kind);
        assert_eq!(back.security_counter, img.security_counter);
        assert!(back.software_modelled_rot);
        assert_eq!(back.payload, img.payload);
        assert_eq!(back.signature, img.signature);
        assert_eq!(back.public_key, img.public_key);
        assert_eq!(back.note.as_deref(), Some("demo"));
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = SignedImage {
            key_kind: kind::HSS,
            security_counter: 0,
            software_modelled_rot: true,
            payload: vec![1, 2, 3],
            signature: vec![4, 5, 6],
            public_key: None,
            note: None,
        }
        .encode();
        bytes[0] = 0;
        assert!(SignedImage::decode(&bytes).is_err());
    }
}
