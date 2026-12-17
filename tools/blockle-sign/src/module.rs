//! Phase 4 kernel-module container: the `BLKIMG1` format carrying a signed,
//! loadable kernel module/driver.
//!
//! This is the Phase 4 extension of the Phase 3 signed-image container
//! ([`crate::image`]), not a new format. A module is a `BLKIMG1` file with:
//!
//! * header `key_kind` ∈ {3,4,5} (ML-DSA-44/65/87) and the `u32` anti-rollback
//!   `security_counter` the header has always carried;
//! * a [`tlv::PAYLOAD`](crate::image::tlv::PAYLOAD) record — the relocatable
//!   module image (code + data) the signature covers;
//! * a [`tlv::MODULE_META`](crate::image::tlv::MODULE_META) record — the
//!   fixed-layout [`ModuleMeta`] below, also covered by the signature;
//! * a [`tlv::SIGNATURE`](crate::image::tlv::SIGNATURE) record — the DETACHED
//!   ML-DSA signature over the signed message, length == the tier's
//!   signature length;
//! * optionally a [`tlv::PUBLIC_KEY`](crate::image::tlv::PUBLIC_KEY) record (a
//!   copy of the signer's public key, informational — the kernel trusts its own
//!   compiled-in root, never a key carried inside the image it is judging) and
//!   a [`tlv::NOTE`](crate::image::tlv::NOTE).
//!
//! # What the signature covers — the signed message
//!
//! The detached signature is over
//!
//! ```text
//! signed message = PAYLOAD value bytes || MODULE_META value bytes
//! ```
//!
//! i.e. the concatenation of the two record *values* (not their TLV headers),
//! PAYLOAD first, under the context string [`MODULE_CONTEXT`]. This is the
//! literal `PAYLOAD || MODULE_META` the Phase 4 plan specifies. The kernel,
//! which has ample RAM on `x86_64-unknown-none`, reconstructs the same two
//! slices from its parsed container and hands them to
//! [`pqverify::mldsa::verify_with_context`]; there is no "is valid" bit and no
//! self-hash the verifier is asked to trust — validity is the signature
//! verifying under the kernel trust root, and nothing weaker.
//!
//! [`signed_message`] builds those bytes here, and the kernel builds them the
//! same way; keeping one function here means the host self-verify uses the
//! exact bytes the kernel will.

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::image::{tlv, FLAG_SOFTWARE_MODELLED_ROT, FORMAT_VERSION, MAGIC};
use crate::mldsa_signer::{MlDsaSigningKey, MlDsaTier};

/// The context string that binds a signature to "a BlockleOS kernel module".
///
/// It **must** equal the kernel's `MODULE_CONTEXT`. It is deliberately distinct
/// from [`pqverify::mldsa::CHAIN_TX_CONTEXT`] (`b"BlklTxV1"`): a chain
/// transaction signature does not verify as a kernel module and a kernel module
/// does not verify as a chain transaction, which is the whole point of a
/// context string. Supplied at verify time, so no change to `pqverify` is
/// needed.
pub const MODULE_CONTEXT: &[u8] = b"BlosMod1";

/// The `BLKIMG1` TLV record type carrying a [`ModuleMeta`] value. Re-exported
/// from [`crate::image::tlv::MODULE_META`] so a module-lane caller does not
/// have to reach into the image module for it.
pub const MODULE_META_TYPE: u16 = crate::image::tlv::MODULE_META;

/// Fixed on-wire magic at the front of a [`ModuleMeta`] value.
pub const META_MAGIC: [u8; 4] = *b"BMOD";

/// The [`ModuleMeta`] layout version this build writes and reads.
pub const META_VERSION: u16 = 1;

/// Longest module name, in bytes. Bounded so a `no_std` kernel parser can read
/// the name into a fixed buffer without an allocator.
pub const NAME_MAX: usize = 32;

/// Sentinel for "no exit entry" in [`ModuleMeta::exit_offset`].
pub const NO_EXIT: u32 = u32::MAX;

/// Fixed size of an encoded [`ModuleMeta`] value, in bytes.
///
/// ```text
///  0   4  magic "BMOD"
///  4   2  meta version (u16 BE)
///  6   2  target kernel ABI version (u16 BE)
///  8   8  declared capabilities bitmask (u64 BE)
/// 16   4  init entry offset into PAYLOAD (u32 BE)
/// 20   4  exit entry offset into PAYLOAD (u32 BE; 0xFFFFFFFF = none)
/// 24   4  payload length (u32 BE) — self-consistency with the PAYLOAD record
/// 28  32  payload SHA-256 — self-consistency with the PAYLOAD bytes
/// 60   1  name length (u8, 0..=NAME_MAX)
/// 61  32  name bytes (ASCII, NUL-free; only `name_len` significant, rest zero)
/// ```
pub const META_LEN: usize = 4 + 2 + 2 + 8 + 4 + 4 + 4 + 32 + 1 + NAME_MAX;

/// Declared-capability bits: the kernel surface a module says it may touch. The
/// kernel's loader policy decides what to allow; the signer only records the
/// signed declaration. Bits are reserved generously for later phases.
pub mod cap {
    /// Write to the kernel serial console.
    pub const CONSOLE: u64 = 1 << 0;
    /// Read the system timer / tick source.
    pub const TIMER: u64 = 1 << 1;
    /// Map and use a (QEMU-modelled) memory-mapped I/O region.
    pub const MMIO: u64 = 1 << 2;
    /// Allocate physical frames from the kernel allocator.
    pub const ALLOC: u64 = 1 << 3;
}

/// The fixed-layout, signed-over module metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleMeta {
    /// The kernel ABI version the module is built against.
    pub target_abi: u16,
    /// Declared capabilities (OR of [`cap`] bits).
    pub capabilities: u64,
    /// Offset into the PAYLOAD of the module's `init` entry point.
    pub init_offset: u32,
    /// Offset into the PAYLOAD of the module's `exit` entry point, or
    /// [`NO_EXIT`].
    pub exit_offset: u32,
    /// The PAYLOAD length this metadata is consistent with.
    pub payload_len: u32,
    /// SHA-256 of the PAYLOAD bytes.
    pub payload_sha256: [u8; 32],
    /// Module name (ASCII, NUL-free, at most [`NAME_MAX`] bytes).
    pub name: String,
}

impl ModuleMeta {
    /// Build metadata for a payload, computing the payload length and SHA-256.
    ///
    /// # Errors
    ///
    /// If `name` is longer than [`NAME_MAX`], contains a NUL or a non-ASCII
    /// byte, or the payload is longer than `u32::MAX`.
    pub fn for_payload(
        name: &str,
        target_abi: u16,
        capabilities: u64,
        init_offset: u32,
        exit_offset: u32,
        payload: &[u8],
    ) -> Result<Self> {
        if name.len() > NAME_MAX {
            bail!("module name is {} bytes; the limit is {NAME_MAX}", name.len());
        }
        if !name.is_ascii() || name.bytes().any(|b| b == 0) {
            bail!("module name must be NUL-free ASCII");
        }
        let payload_len =
            u32::try_from(payload.len()).context("payload longer than u32::MAX")?;
        let mut h = Sha256::new();
        h.update(payload);
        let mut payload_sha256 = [0u8; 32];
        payload_sha256.copy_from_slice(&h.finalize());
        Ok(ModuleMeta {
            target_abi,
            capabilities,
            init_offset,
            exit_offset,
            payload_len,
            payload_sha256,
            name: name.to_string(),
        })
    }

    /// Serialise to the fixed [`META_LEN`]-byte value.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(META_LEN);
        out.extend_from_slice(&META_MAGIC);
        out.extend_from_slice(&META_VERSION.to_be_bytes());
        out.extend_from_slice(&self.target_abi.to_be_bytes());
        out.extend_from_slice(&self.capabilities.to_be_bytes());
        out.extend_from_slice(&self.init_offset.to_be_bytes());
        out.extend_from_slice(&self.exit_offset.to_be_bytes());
        out.extend_from_slice(&self.payload_len.to_be_bytes());
        out.extend_from_slice(&self.payload_sha256);
        let name = self.name.as_bytes();
        let name_len = name.len().min(NAME_MAX);
        out.push(name_len as u8);
        let mut name_field = [0u8; NAME_MAX];
        name_field[..name_len].copy_from_slice(&name[..name_len]);
        out.extend_from_slice(&name_field);
        debug_assert_eq!(out.len(), META_LEN);
        out
    }

    /// Parse a [`META_LEN`]-byte metadata value. Host-side reader for tests and
    /// re-reading; the kernel writes its own `no_std` parser against the layout
    /// in [`META_LEN`]'s docs.
    ///
    /// # Errors
    ///
    /// Wrong length, bad magic, unknown version, or an over-long name field.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != META_LEN {
            bail!("MODULE_META must be exactly {META_LEN} bytes, got {}", bytes.len());
        }
        if bytes[0..4] != META_MAGIC {
            bail!("bad MODULE_META magic");
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != META_VERSION {
            bail!("unsupported MODULE_META version {version}");
        }
        let target_abi = u16::from_be_bytes([bytes[6], bytes[7]]);
        let capabilities = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let init_offset = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let exit_offset = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let payload_len = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mut payload_sha256 = [0u8; 32];
        payload_sha256.copy_from_slice(&bytes[28..60]);
        let name_len = bytes[60] as usize;
        if name_len > NAME_MAX {
            bail!("MODULE_META name length {name_len} exceeds {NAME_MAX}");
        }
        let name_bytes = &bytes[61..61 + name_len];
        let name = String::from_utf8(name_bytes.to_vec())
            .map_err(|_| anyhow!("MODULE_META name is not UTF-8"))?;
        Ok(ModuleMeta {
            target_abi,
            capabilities,
            init_offset,
            exit_offset,
            payload_len,
            payload_sha256,
            name,
        })
    }
}

/// The bytes the detached signature covers: `payload || meta.encode()`.
///
/// The one place this concatenation is defined. The kernel builds the identical
/// message from its parsed container before calling
/// [`pqverify::mldsa::verify_with_context`].
#[must_use]
pub fn signed_message(payload: &[u8], meta: &ModuleMeta) -> Vec<u8> {
    let mut msg = Vec::with_capacity(payload.len() + META_LEN);
    msg.extend_from_slice(payload);
    msg.extend_from_slice(&meta.encode());
    msg
}

/// A fully assembled, signed module container, in memory.
#[derive(Debug, Clone)]
pub struct ModuleContainer {
    /// ML-DSA tier.
    pub tier: MlDsaTier,
    /// Anti-rollback security counter the image claims.
    pub security_counter: u32,
    /// The relocatable module image.
    pub payload: Vec<u8>,
    /// The signed-over metadata.
    pub meta: ModuleMeta,
    /// The detached signature over [`signed_message`] under [`MODULE_CONTEXT`].
    pub signature: Vec<u8>,
    /// Optional informational copy of the signer's public key.
    pub public_key: Option<Vec<u8>>,
    /// Optional one-line ASCII note.
    pub note: Option<String>,
}

impl ModuleContainer {
    /// Sign `payload` + `meta` with `key` and assemble the container. The
    /// `key`'s tier sets the header `key_kind`.
    ///
    /// # Errors
    ///
    /// If signing fails or the produced signature is the wrong length.
    pub fn sign(
        key: &MlDsaSigningKey,
        security_counter: u32,
        payload: Vec<u8>,
        meta: ModuleMeta,
        include_public_key: bool,
        note: Option<String>,
    ) -> Result<Self> {
        let msg = signed_message(&payload, &meta);
        let signature = key.sign(&msg, MODULE_CONTEXT)?;
        let public_key = if include_public_key {
            Some(key.public_key())
        } else {
            None
        };
        Ok(ModuleContainer {
            tier: key.tier(),
            security_counter,
            payload,
            meta,
            signature,
            public_key,
            note,
        })
    }

    /// Serialise to the `BLKIMG1` wire format, with PAYLOAD, then MODULE_META,
    /// then SIGNATURE (then the optional PUBLIC_KEY and NOTE). The record order
    /// does not affect parsing — the kernel matches by type — but PAYLOAD and
    /// MODULE_META are written adjacent for readability.
    ///
    /// Always sets [`FLAG_SOFTWARE_MODELLED_ROT`]: everything this host tool
    /// emits assumes a software-modelled, not silicon, root of trust.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut tlv = Vec::new();
        push_tlv(&mut tlv, tlv::PAYLOAD, &self.payload);
        push_tlv(&mut tlv, tlv::MODULE_META, &self.meta.encode());
        push_tlv(&mut tlv, tlv::SIGNATURE, &self.signature);
        if let Some(pk) = &self.public_key {
            push_tlv(&mut tlv, tlv::PUBLIC_KEY, pk);
        }
        if let Some(note) = &self.note {
            push_tlv(&mut tlv, tlv::NOTE, note.as_bytes());
        }

        let mut out = Vec::with_capacity(16 + tlv.len());
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        out.push(self.tier.image_code());
        out.push(FLAG_SOFTWARE_MODELLED_ROT);
        out.extend_from_slice(&self.security_counter.to_be_bytes());
        let tlv_len = u32::try_from(tlv.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&tlv_len.to_be_bytes());
        out.extend_from_slice(&tlv);
        out
    }
}

fn push_tlv(out: &mut Vec<u8>, ty: u16, value: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // reserved
    let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
}

/// Verify a module container's detached signature under `root_public_key` and
/// `MODULE_CONTEXT`, through `pqverify` — the exact code the kernel runs. Used
/// by the builder below to self-check every artifact at pack time.
///
/// # Errors
///
/// Propagates the `pqverify` verdict as an error when the signature does not
/// verify, or if the root key cannot be parsed at the container's tier.
pub fn verify_against_root(container: &ModuleContainer, root_public_key: &[u8]) -> Result<()> {
    let tier = container.tier.verify_tier();
    let key = pqverify::mldsa::PublicKey::parse_as(tier, root_public_key)
        .map_err(|e| anyhow!("root public key does not parse at {}: {e:?}", container.tier.label()))?;
    let msg = signed_message(&container.payload, &container.meta);
    pqverify::mldsa::verify_with_context(&key, &msg, &container.signature, MODULE_CONTEXT)
        .map_err(|e| anyhow!("signature does not verify under the trust root: {e:?}"))
}
