//! End-to-end test for the Phase 4 kernel-module lane.
//!
//! It builds the module demo set, re-reads every emitted `BLKIMG1` container,
//! and asserts each one behaves exactly as its manifest label claims — using
//! the real `pqverify::mldsa` verifier and the same `MODULE_CONTEXT` the kernel
//! uses, i.e. exactly what the kernel's module loader runs. If this passes, the
//! positive module loads and every negative control is refused by the same
//! standard the kernel will hold them to.

use blockle_sign::image::{kind, SignedImage};
use blockle_sign::mldsa_signer::MlDsaTier;
use blockle_sign::module::{self, ModuleMeta, MODULE_CONTEXT};
use blockle_sign::module_demo::{build_module_demo_set, DEMO_MODULE_COUNTER_FLOOR};

/// The full kernel load decision: a signature check through `pqverify` AND the
/// anti-rollback floor. A module loads only if both pass — a valid signature
/// over a stale version is still refused.
fn kernel_style_load(bytes: &[u8], tier: MlDsaTier, root_pub: &[u8], floor: u32) -> bool {
    if !signature_ok(bytes, tier, root_pub) {
        return false;
    }
    // Anti-rollback: the header security_counter must be at or above the floor.
    if bytes.len() < 12 {
        return false;
    }
    let counter = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    counter >= floor
}

/// Verify a parsed BLKIMG1 module container the way the kernel would: pull out
/// PAYLOAD, MODULE_META and SIGNATURE, rebuild `PAYLOAD || MODULE_META`, and
/// run it through `pqverify::mldsa` under `MODULE_CONTEXT` and the given root.
fn signature_ok(bytes: &[u8], tier: MlDsaTier, root_pub: &[u8]) -> bool {
    // Reuse the host decoder for PAYLOAD/SIGNATURE; MODULE_META needs its own
    // extraction since SignedImage::decode skips unknown records.
    let decoded = match SignedImage::decode(bytes) {
        Ok(d) => d,
        Err(_) => return false,
    };
    let meta_bytes = match extract_tlv(bytes, module::MODULE_META_TYPE) {
        Some(v) => v,
        None => return false,
    };
    let meta = match ModuleMeta::decode(&meta_bytes) {
        Ok(m) => m,
        Err(_) => return false,
    };
    // Length gate first — an unsigned / short-signature image is BadEncoding.
    if decoded.signature.len() != tier.signature_len() {
        return false;
    }
    let msg = module::signed_message(&decoded.payload, &meta);
    let key = match pqverify::mldsa::PublicKey::parse_as(tier.verify_tier(), root_pub) {
        Ok(k) => k,
        Err(_) => return false,
    };
    pqverify::mldsa::verify_with_context(&key, &msg, &decoded.signature, MODULE_CONTEXT).is_ok()
}

/// Minimal TLV walk to pull one record's value out of a BLKIMG1 container.
fn extract_tlv(bytes: &[u8], ty: u16) -> Option<Vec<u8>> {
    if bytes.len() < 16 {
        return None;
    }
    let tlv_len = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    let region = bytes.get(16..16 + tlv_len)?;
    let mut off = 0usize;
    while off + 8 <= region.len() {
        let rty = u16::from_be_bytes([region[off], region[off + 1]]);
        let len = u32::from_be_bytes([
            region[off + 4],
            region[off + 5],
            region[off + 6],
            region[off + 7],
        ]) as usize;
        let start = off + 8;
        let end = start.checked_add(len)?;
        if end > region.len() {
            return None;
        }
        if rty == ty {
            return Some(region[start..end].to_vec());
        }
        off = end;
    }
    None
}

#[test]
fn demo_modules_match_their_verdicts() {
    let tier = MlDsaTier::MlDsa44;
    let set = build_module_demo_set(tier).expect("build module demo set");
    let root = &set.root_public_key;

    for m in &set.modules {
        let loads = kernel_style_load(&m.bytes, tier, root, set.counter_floor);
        let expected_ok = m.expected_verdict == "AUTHORIZED";
        assert_eq!(
            loads, expected_ok,
            "{}: expected verdict {}, kernel-style load returned {}",
            m.filename, m.expected_verdict, loads
        );
    }
}

#[test]
fn good_module_has_mldsa44_header_and_counter() {
    let set = build_module_demo_set(MlDsaTier::MlDsa44).unwrap();
    let good = set
        .modules
        .iter()
        .find(|m| m.filename == "module-good.bin")
        .unwrap();
    let decoded = SignedImage::decode(&good.bytes).unwrap();
    assert_eq!(decoded.key_kind, kind::MLDSA44);
    assert_eq!(decoded.security_counter, DEMO_MODULE_COUNTER_FLOOR);
    assert!(decoded.software_modelled_rot);
    assert_eq!(decoded.signature.len(), 2420);
}

#[test]
fn rolledback_verifies_cryptographically_but_is_below_floor() {
    let set = build_module_demo_set(MlDsaTier::MlDsa44).unwrap();
    let rb = set
        .modules
        .iter()
        .find(|m| m.filename == "module-rolledback.bin")
        .unwrap();
    // The signature is valid — it is the counter that is stale.
    assert!(signature_ok(&rb.bytes, MlDsaTier::MlDsa44, &set.root_public_key));
    // ...but the full load decision refuses it on the anti-rollback floor.
    assert!(!kernel_style_load(&rb.bytes, MlDsaTier::MlDsa44, &set.root_public_key, set.counter_floor));
    let decoded = SignedImage::decode(&rb.bytes).unwrap();
    assert!(decoded.security_counter < set.counter_floor);
}

#[test]
fn meta_round_trips_and_binds_payload() {
    let payload = b"a relocatable module image".to_vec();
    let meta = ModuleMeta::for_payload(
        "driver-x",
        1,
        module::cap::CONSOLE,
        0,
        module::NO_EXIT,
        &payload,
    )
    .unwrap();
    let back = ModuleMeta::decode(&meta.encode()).unwrap();
    assert_eq!(back, meta);
    assert_eq!(back.payload_len as usize, payload.len());
}

#[test]
fn context_binding_is_enforced() {
    // A container signed under MODULE_CONTEXT must not verify under any other
    // context — including the chain transaction context.
    let tier = MlDsaTier::MlDsa44;
    let set = build_module_demo_set(tier).unwrap();
    let good = set
        .modules
        .iter()
        .find(|m| m.filename == "module-good.bin")
        .unwrap();
    let decoded = SignedImage::decode(&good.bytes).unwrap();
    let meta_bytes = extract_tlv(&good.bytes, module::MODULE_META_TYPE).unwrap();
    let meta = ModuleMeta::decode(&meta_bytes).unwrap();
    let msg = module::signed_message(&decoded.payload, &meta);
    let key = pqverify::mldsa::PublicKey::parse_as(tier.verify_tier(), &set.root_public_key).unwrap();

    assert_ne!(MODULE_CONTEXT, pqverify::mldsa::CHAIN_TX_CONTEXT);
    assert!(pqverify::mldsa::verify_with_context(&key, &msg, &decoded.signature, MODULE_CONTEXT).is_ok());
    assert!(pqverify::mldsa::verify_with_context(
        &key,
        &msg,
        &decoded.signature,
        pqverify::mldsa::CHAIN_TX_CONTEXT
    )
    .is_err());
}
