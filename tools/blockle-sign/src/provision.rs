//! Building the software-modelled BRoT OTP region.
//!
//! # This is a file, not a fuse
//!
//! The bytes this module produces are the *provisioned image* of an OTP region:
//! what a factory tool would burn, laid out exactly as `blockle-rot`'s default
//! layout expects to read it. On real silicon those bytes live in
//! one-time-programmable fuses at `0x1FFF7800` on the STM32F405, with lock bits
//! and physical irreversibility. Here they live in a file that the device lane
//! copies into a `blockle_rot::mock::MockOtp` (or a flash-backed stand-in).
//!
//! Nothing about this file is a root of trust:
//!
//! * it is not irreversible — it is bytes, and bytes can be rewritten;
//! * it has no lock bits that any hardware enforces;
//! * the anti-rollback counter it carries is a *value*, not a monotonic fuse.
//!
//! What it *does* do is carry the correct preimage. The slot digests are
//! computed with [`blockle_rot::anchor_digest`] and the counter fields with
//! [`blockle_rot::thermometer::encode`] — the same functions the booting device
//! runs — so the device's anchor compare and rollback decode operate on bytes
//! that are right by construction, and the honesty label lives in the device's
//! `BackendClass::SoftwareMock`, not in a hope that these bytes are special.
//!
//! The anti-rollback *logic* (thermometer decode, the `>=` verdict, unanimous
//! combination) is fully exercised against these bytes. Physical one-wayness —
//! that a burned bit cannot be un-burned, that `0x1FFF7800` is even a distinct
//! fuse region under this QEMU model — is needs-silicon and is not claimed here.

use anyhow::{anyhow, bail, Result};
use blockle_rot::anchor::{anchor_digest, encode_status, KeyKind, RootKeyRecord};
use blockle_rot::layout::{Layout, Policy};
use blockle_rot::thermometer;

/// One provisioned key slot: its kind and the raw public key whose record is
/// hashed into the slot digest.
#[derive(Debug, Clone)]
pub struct SlotSpec {
    /// The key kind (HSS for the Phase 3 demo).
    pub kind: KeyKind,
    /// The raw public key bytes (60 for HSS, 56 for LMS).
    pub public_key: Vec<u8>,
}

/// Everything needed to lay out a BRoT region.
#[derive(Debug, Clone)]
pub struct ProvisionSpec {
    /// The layout to use. [`Layout::DEFAULT`] is the 104-byte, 2-slot, 4-image
    /// profile the demo assumes.
    pub layout: Layout,
    /// The policy word to burn. Keep it permissive for a boot path — see the
    /// warning in `blockle_rot::layout` about `POLICY_UPDATE_STRICTLY_GREATER`,
    /// which refuses to boot the very image installed on the device.
    pub policy: Policy,
    /// Per-image anti-rollback counter floors, one per image in the layout.
    /// Index 0 is the image the demo boots.
    pub image_counters: Vec<u32>,
    /// Provisioned key slots, in slot order. Slot 0 is the active root; a
    /// second slot models key rotation.
    pub slots: Vec<SlotSpec>,
    /// If `Some(n)`, zero-pad the region out to `n` bytes (e.g. 512 to match the
    /// STM32F405 OTP area). Padding is erased space the device layout ignores.
    pub pad_to: Option<usize>,
}

impl ProvisionSpec {
    /// Compute the anchor digest for a slot's key without laying out the whole
    /// region — the value a factory would burn into OTP, and the one to print
    /// for documentation.
    ///
    /// # Errors
    ///
    /// If the key length does not match the kind.
    pub fn slot_digest(slot: u32, spec: &SlotSpec) -> Result<[u8; 32]> {
        let record = RootKeyRecord::new(spec.kind, &spec.public_key)
            .map_err(|e| anyhow!("root key record for slot {slot}: {e:?}"))?;
        Ok(anchor_digest(slot, record))
    }

    /// Lay out the full BRoT region.
    ///
    /// # Errors
    ///
    /// If there are more counters or slots than the layout holds, if a key
    /// length is wrong, or if a counter value exceeds what the thermometer
    /// field can represent.
    pub fn build(&self) -> Result<Vec<u8>> {
        let layout = self.layout;
        let total = layout.total_len() as usize;

        if self.image_counters.len() > layout.images() as usize {
            bail!(
                "{} image counters for a layout with {} images",
                self.image_counters.len(),
                layout.images()
            );
        }
        if self.slots.len() > layout.slots() as usize {
            bail!(
                "{} slots for a layout with {} slots",
                self.slots.len(),
                layout.slots()
            );
        }

        let mut region = vec![0u8; total];

        // Header: magic, version, policy, reserved(=0, already zeroed).
        write_u32(
            &mut region,
            layout.magic_offset() as usize,
            blockle_rot::layout::MAGIC,
        );
        write_u32(
            &mut region,
            layout.version_offset() as usize,
            blockle_rot::layout::LAYOUT_VERSION,
        );
        write_u32(
            &mut region,
            layout.policy_offset() as usize,
            self.policy.to_word(),
        );

        // Image security counters, thermometer-encoded.
        let counter_len = layout.counter_len() as usize;
        for (image, &value) in self.image_counters.iter().enumerate() {
            let off = layout
                .counter_offset(image as u32)
                .map_err(|e| anyhow!("counter offset for image {image}: {e:?}"))?
                as usize;
            let field = region
                .get_mut(off..off + counter_len)
                .ok_or_else(|| anyhow!("counter field for image {image} outside region"))?;
            thermometer::encode(value, field)
                .map_err(|e| anyhow!("encode counter {value} for image {image}: {e:?}"))?;
        }

        // Key slots: digest + active status word.
        for (index, spec) in self.slots.iter().enumerate() {
            let slot = index as u32;
            let digest = Self::slot_digest(slot, spec)?;
            let d_off = layout
                .slot_digest_offset(slot)
                .map_err(|e| anyhow!("digest offset for slot {slot}: {e:?}"))?
                as usize;
            region
                .get_mut(d_off..d_off + 32)
                .ok_or_else(|| anyhow!("digest field for slot {slot} outside region"))?
                .copy_from_slice(&digest);

            let s_off = layout
                .slot_status_offset(slot)
                .map_err(|e| anyhow!("status offset for slot {slot}: {e:?}"))?
                as usize;
            region
                .get_mut(s_off..s_off + 4)
                .ok_or_else(|| anyhow!("status field for slot {slot} outside region"))?
                .copy_from_slice(&encode_status(spec.kind));
        }

        if let Some(pad) = self.pad_to {
            if pad < region.len() {
                bail!(
                    "pad target {pad} is smaller than the {}-byte layout",
                    region.len()
                );
            }
            region.resize(pad, 0);
        }

        Ok(region)
    }
}

fn write_u32(buf: &mut [u8], off: usize, value: u32) {
    if let Some(slot) = buf.get_mut(off..off + 4) {
        slot.copy_from_slice(&value.to_be_bytes());
    }
}
