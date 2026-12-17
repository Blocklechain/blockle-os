//! `kmain`: the kernel proper, and the Phase-4 demonstration.
//!
//! By the time this runs, the shim in `src/bin/kernel.rs` has brought up the
//! console, measured the image, installed the IDT, and re-protected the image
//! `W^X`. `kmain` initialises the physical-frame allocator from the boot memory
//! map and then exercises the thing Phase 4 is about: **loading a
//! post-quantum-verified module through the one gate**.
//!
//! The positive control builds a correctly ML-DSA-44-signed module in-image
//! (the signing seed is a constant in `.rodata`, exactly like `crates/boot`'s
//! `DEVELOPMENT_SEED` — **not for shipping**; production module signing is the
//! chain's HSM signer), loads it, maps its code read-execute, and runs its
//! `init`, which prints over COM1. Then the negative controls — a verifier that
//! accepted everything would pass every positive test, so the only evidence the
//! gate works is that it refuses these:
//!
//! * unsigned, tampered payload, tampered manifest, wrong key — each `REJECTED`
//!   and never mapped executable;
//! * a below-floor anti-rollback counter — `REJECTED`;
//! * a glitched verdict — classified `Fault` and denied by
//!   [`crate::gate::VerifiedModule::authorizes_load`], and refused by
//!   [`crate::gate::map_and_run`] so nothing is mapped.

use crate::boot_info::BootInfo;
use crate::gate::Policy;
use crate::hw::console::{
    write_dec_u64, write_hex, write_hex_u64, write_line, write_str, Sink,
};

/// The kernel ABI version a module declares it is built against.
pub const KERNEL_ABI: u16 = 1;

/// The anti-rollback floor this kernel enforces for modules.
pub const COUNTER_FLOOR: u32 = 1;

/// A running tally so the final verdict reflects every check, not the last one.
struct Checks {
    passed: u32,
    failed: u32,
}

impl Checks {
    const fn new() -> Self {
        Self {
            passed: 0,
            failed: 0,
        }
    }

    fn record(&mut self, con: &mut impl Sink, name: &str, ok: bool, detail: &str) {
        if ok {
            self.passed = self.passed.saturating_add(1);
            write_str(con, "  [ ok ]  ");
        } else {
            self.failed = self.failed.saturating_add(1);
            write_str(con, "  [FAIL]  ");
        }
        write_str(con, name);
        if !detail.is_empty() {
            write_str(con, "  (");
            write_str(con, detail);
            write_str(con, ")");
        }
        write_line(con, "");
    }
}

/// Run `kmain`. Returns `true` if every check passed.
///
/// `alloc_floor` is the lowest address the frame allocator may hand out — the
/// bin passes the end of the kernel's `.bss` (rounded up to a 2 MiB boundary),
/// so the allocator (and the module's read-execute block) can never overlap the
/// kernel image, its page tables, or its live boot stack. Flooring too low
/// would let `set_region_rx` mark the running stack read-only — a triple fault.
pub fn run(con: &mut impl Sink, boot_info: &BootInfo, alloc_floor: u64) -> bool {
    write_line(con, "\n[kmain] physical-frame allocator from the boot memory map");
    write_str(con, "  boot source  = ");
    write_line(con, boot_info.source.as_str());
    for region in boot_info.regions() {
        write_str(con, "    region ");
        write_hex_u64(con, region.base);
        write_str(con, " .. ");
        write_hex_u64(con, region.end());
        write_line(con, if region.usable { "  usable" } else { "  reserved" });
    }

    write_str(con, "  alloc floor  = ");
    write_hex_u64(con, alloc_floor);
    write_line(con, " (above the kernel image, its page tables, and its stack)");
    let alloc = boot_info.allocator(alloc_floor);
    write_str(con, "  alloc window = ");
    write_hex_u64(con, alloc.next_addr());
    write_str(con, " (");
    write_dec_u64(con, alloc.remaining());
    write_line(con, " bytes)");

    let mut checks = Checks::new();
    demo(con, &mut checks, alloc);

    write_str(con, "\nchecks passed: ");
    write_dec_u64(con, u64::from(checks.passed));
    write_str(con, ", failed: ");
    write_dec_u64(con, u64::from(checks.failed));
    write_line(con, "");
    checks.failed == 0
}

#[cfg(not(feature = "demo-sign"))]
fn demo(con: &mut impl Sink, checks: &mut Checks, _alloc: crate::mm::FrameAllocator) {
    // Without a signer compiled in there is no correctly-signed module to
    // accept, so the positive control cannot run. Say so rather than skip
    // silently; the gate itself is still exercised by the host tests.
    write_line(
        con,
        "\n[kmain] module demo skipped: built without `demo-sign` (no in-image signer)",
    );
    checks.record(con, "demo-sign feature present", false, "no signer");
}

#[cfg(feature = "demo-sign")]
fn demo(con: &mut impl Sink, checks: &mut Checks, mut alloc: crate::mm::FrameAllocator) {
    use crate::capabilities::{Capabilities, CONSOLE, TIMER};
    use crate::gate::{self, LoadPermission, TrustRoot, VerifiedModule};
    use crate::hw::mapper::X86ModuleMapper;
    use crate::module::{self, Meta, NAME_MAX, NO_EXIT};
    use pqverify::fi::VerifyVerdict;

    // --- derive the in-image signing identity (NOT a shipping key) ----------
    const DEMO_SEED: [u8; 32] = *b"BLOCKLE-OS MODULE DEMO SEED v1\0\0";
    const WRONG_SEED: [u8; 32] = *b"BLOCKLE-OS MODULE WRONG SEED v1\0";

    write_line(con, "\n[kmain] building a correctly ML-DSA-44-signed demo module in-image");
    write_str(con, "  seed         = ");
    write_hex(con, &DEMO_SEED);
    write_line(con, "   <-- in .rodata, cleartext; NOT a shipping key");

    let demo_id = DemoIdentity::from_seed(&DEMO_SEED);
    let wrong_id = DemoIdentity::from_seed(&WRONG_SEED);

    // --- the module payload: position-independent console-driver code -------
    let mut payload_buf = [0u8; 256];
    let message = b"      [demo-driver] init() ran: mapped W^X, printing over COM1\r\n";
    let Some(payload_len) = emit_console_driver(&mut payload_buf, message) else {
        checks.record(con, "demo payload assembled", false, "buffer");
        return;
    };
    let Some(payload) = payload_buf.get(..payload_len) else {
        checks.record(con, "demo payload assembled", false, "slice");
        return;
    };
    write_str(con, "  payload.len  = ");
    write_dec_u64(con, payload_len as u64);
    write_line(con, " bytes (mov/out/ret, position-independent)");

    // --- the signed manifest, committing to the payload by length + SHA-256 -
    let digest = sha256(payload);
    let mut name = [0u8; NAME_MAX];
    let label = b"console-demo";
    if let Some(slot) = name.get_mut(..label.len()) {
        slot.copy_from_slice(label);
    }
    let meta = Meta {
        target_abi: KERNEL_ABI,
        name,
        name_len: label.len(),
        payload_len: payload_len as u64,
        payload_sha256: digest,
        init_offset: 0,
        exit_offset: NO_EXIT,
        capabilities: Capabilities::from_bits(CONSOLE),
    };
    let meta_bytes = meta.encode();

    // --- sign the manifest under MODULE_CONTEXT -----------------------------
    let Some(signature) = demo_id.sign(&meta_bytes) else {
        checks.record(con, "manifest signed", false, "signer");
        return;
    };
    write_str(con, "  sig.sha256   = ");
    write_hex(con, &sha256(&signature));
    write_line(con, "");

    // The policy the kernel applies to every module.
    let policy = Policy {
        counter_floor: COUNTER_FLOOR,
        granted: Capabilities::from_bits(CONSOLE | TIMER),
    };
    let Ok(root) = TrustRoot::new(demo_id.public.as_slice()) else {
        checks.record(con, "trust root parsed", false, "root");
        return;
    };
    let Ok(wrong_root) = TrustRoot::new(wrong_id.public.as_slice()) else {
        checks.record(con, "wrong-key root parsed", false, "root");
        return;
    };

    // --- 1. positive: a good module is accepted, mapped, and runs -----------
    write_line(con, "\n[kmain] 1. positive control: a correctly signed module");
    let mut good = [0u8; 4096];
    let Some(good_len) = module::encode(
        &mut good,
        module::KEY_KIND_ML_DSA_44,
        COUNTER_FLOOR,
        true,
        payload,
        &meta_bytes,
        &signature,
    ) else {
        checks.record(con, "demo container encoded", false, "buffer");
        return;
    };

    let accepted = match module::Parsed::parse(good.get(..good_len).unwrap_or(&[])) {
        Ok(parsed) => {
            let permission = gate::authorize_module(&root, &parsed, &policy);
            write_str(con, "  verdict      = ");
            write_line(con, permission.verdict_str());
            match permission {
                LoadPermission::Verified(proof) => {
                    let mut mapper = X86ModuleMapper::new(&mut alloc);
                    match gate::map_and_run(proof, parsed.payload(), &mut mapper) {
                        Ok(running) => {
                            write_str(con, "  mapped at    = ");
                            write_hex_u64(con, mapper.last_base());
                            write_str(con, ", init entry = ");
                            write_hex_u64(con, running.init_entry());
                            write_line(con, "");
                            true
                        }
                        Err(error) => {
                            write_str(con, "  map_and_run failed: ");
                            write_line(con, error.as_str());
                            false
                        }
                    }
                }
                LoadPermission::Rejected(error) => {
                    write_str(con, "  rejected: ");
                    write_line(con, error.as_str());
                    false
                }
            }
        }
        Err(error) => {
            write_str(con, "  parse failed: ");
            write_line(con, error.as_str());
            false
        }
    };
    checks.record(con, "correctly signed module accepted, mapped, init ran", accepted, "");
    // CI marker (ci-phase4/run-*.sh ACCEPT_MARK): emitted only when the module
    // genuinely verified, mapped, and ran — never on the refusal path.
    if accepted {
        write_line(con, "MODULE=accepted");
    }

    // --- 2. negative controls: each MUST be refused and never mapped --------
    write_line(con, "\n[kmain] 2. negative controls (each MUST be refused)");

    // unsigned: a zero-length SIGNATURE record. Each control encodes into its
    // own buffer in one statement (ending the &mut borrow) before the buffer is
    // re-borrowed immutably for the slice.
    let mut unsigned = [0u8; 4096];
    let n = module::encode(
        &mut unsigned,
        module::KEY_KIND_ML_DSA_44,
        COUNTER_FLOOR,
        true,
        payload,
        &meta_bytes,
        &[],
    );
    refused_control(con, checks, "unsigned module", &root, &policy, n.and_then(|n| unsigned.get(..n)));

    // tampered payload: one flipped byte breaks the manifest's SHA-256.
    let mut bad_payload = payload_buf;
    if let Some(byte) = bad_payload.get_mut(payload_len.saturating_sub(1)) {
        *byte ^= 0x01;
    }
    let mut tampered_p = [0u8; 4096];
    let n = module::encode(
        &mut tampered_p,
        module::KEY_KIND_ML_DSA_44,
        COUNTER_FLOOR,
        true,
        bad_payload.get(..payload_len).unwrap_or(&[]),
        &meta_bytes,
        &signature,
    );
    refused_control(
        con,
        checks,
        "tampered payload (one bit flipped)",
        &root,
        &policy,
        n.and_then(|n| tampered_p.get(..n)),
    );

    // tampered manifest: flip a name byte, leaving the payload binding intact
    // so the failure lands on the signature, not the hash check.
    let mut bad_meta = meta_bytes;
    if let Some(byte) = bad_meta.get_mut(14) {
        *byte ^= 0x01;
    }
    let mut tampered_m = [0u8; 4096];
    let n = module::encode(
        &mut tampered_m,
        module::KEY_KIND_ML_DSA_44,
        COUNTER_FLOOR,
        true,
        payload,
        &bad_meta,
        &signature,
    );
    refused_control(
        con,
        checks,
        "tampered manifest (one bit flipped)",
        &root,
        &policy,
        n.and_then(|n| tampered_m.get(..n)),
    );

    // wrong key: the good container, authorized under a different root.
    {
        let parsed = module::Parsed::parse(good.get(..good_len).unwrap_or(&[]));
        let refused = match &parsed {
            Ok(p) => matches!(
                gate::authorize_module(&wrong_root, p, &policy),
                LoadPermission::Rejected(_)
            ),
            Err(_) => true,
        };
        checks.record(con, "valid signature under the wrong key -> refused", refused, "");
    }

    // anti-rollback: a below-floor security counter.
    let mut rolled_back = [0u8; 4096];
    let n = module::encode(
        &mut rolled_back,
        module::KEY_KIND_ML_DSA_44,
        COUNTER_FLOOR.saturating_sub(1),
        true,
        payload,
        &meta_bytes,
        &signature,
    );
    refused_control(
        con,
        checks,
        "below-floor security_counter -> refused",
        &root,
        &policy,
        n.and_then(|n| rolled_back.get(..n)),
    );

    // --- 3. glitched verdict: classified Fault, denied, never mapped --------
    write_line(con, "\n[kmain] 3. glitched-verdict control (Fault -> denied, never mapped)");
    let fault = VerifiedModule::from_verdict_for_test(VerifyVerdict::fault());
    let denied_by_classify = !fault.authorizes_load();
    // And the only executable-mapping entry refuses it: nothing is mapped.
    let mut glitch_alloc = alloc;
    let mut glitch_mapper = X86ModuleMapper::new(&mut glitch_alloc);
    let never_ran = matches!(
        gate::map_and_run(fault, payload, &mut glitch_mapper),
        Err(gate::Error::NotAuthorized)
    );
    let mapped_nothing = glitch_mapper.last_base() == 0;
    checks.record(
        con,
        "glitched (Fault) verdict denied by authorizes_load()",
        denied_by_classify,
        "",
    );
    checks.record(
        con,
        "glitched verdict refused by map_and_run, nothing mapped",
        never_ran && mapped_nothing,
        "",
    );
}

/// Authorize a (possibly malformed) container and record that it was refused.
/// `container` is `None` when even encoding failed, which is itself a refusal.
#[cfg(feature = "demo-sign")]
fn refused_control(
    con: &mut impl Sink,
    checks: &mut Checks,
    name: &str,
    root: &crate::gate::TrustRoot<'_>,
    policy: &Policy,
    container: Option<&[u8]>,
) {
    use crate::gate::{self, LoadPermission};
    use crate::module::Parsed;

    let refused = match container {
        None => true,
        Some(bytes) => match Parsed::parse(bytes) {
            Ok(parsed) => matches!(
                gate::authorize_module(root, &parsed, policy),
                LoadPermission::Rejected(_)
            ),
            // A structural parse failure is a refusal too.
            Err(_) => true,
        },
    };
    checks.record(con, name, refused, "");
    // CI marker (ci-phase4/run-*.sh REFUSE_MARK): emitted only when the control
    // was in fact refused and never mapped executable.
    if refused {
        write_line(con, "MODULE=refused");
    }
}

/// Emit a position-independent console driver: set `DX = 0x03F8` (COM1), then
/// for each message byte `mov al, imm8; out dx, al`, then `ret`. No absolute or
/// RIP-relative references, so it runs wherever it is mapped. Returns the code
/// length, or `None` if the buffer is too small.
#[cfg(feature = "demo-sign")]
fn emit_console_driver(buf: &mut [u8], message: &[u8]) -> Option<usize> {
    fn emit(buf: &mut [u8], at: &mut usize, bytes: &[u8]) -> Option<()> {
        let end = at.checked_add(bytes.len())?;
        buf.get_mut(*at..end)?.copy_from_slice(bytes);
        *at = end;
        Some(())
    }

    let mut at = 0usize;
    emit(buf, &mut at, &[0x66, 0xBA, 0xF8, 0x03])?; // mov dx, 0x03f8
    for &byte in message {
        emit(buf, &mut at, &[0xB0, byte])?; // mov al, imm8
        emit(buf, &mut at, &[0xEE])?; // out dx, al
    }
    emit(buf, &mut at, &[0xC3])?; // ret
    Some(at)
}

/// An ML-DSA-44 identity derived in-image from a 32-byte seed. A struct rather
/// than a returned closure so there is no `impl Trait` nested in a tuple (not a
/// legal return position).
#[cfg(feature = "demo-sign")]
struct DemoIdentity {
    /// Serialised public key, the module trust root for this demo.
    public: [u8; pqverify::mldsa::ML_DSA_44_PUBLIC_KEY_LEN],
    private: fips204::ml_dsa_44::PrivateKey,
}

#[cfg(feature = "demo-sign")]
impl DemoIdentity {
    fn from_seed(seed: &[u8; 32]) -> Self {
        use fips204::traits::{KeyGen, SerDes};
        let (public, private) = fips204::ml_dsa_44::KG::keygen_from_seed(seed);
        Self {
            public: public.into_bytes(),
            private,
        }
    }

    /// Sign a manifest under [`crate::gate::MODULE_CONTEXT`], deterministically
    /// (rnd = 32 zero bytes): no RNG on bare metal, and reproducible run to run.
    fn sign(
        &self,
        manifest: &[u8; crate::module::META_LEN],
    ) -> Option<[u8; pqverify::mldsa::ML_DSA_44_SIGNATURE_LEN]> {
        use fips204::traits::Signer;
        self.private
            .try_sign_with_seed(&[0u8; 32], manifest, crate::gate::MODULE_CONTEXT)
            .ok()
    }
}

/// SHA-256 over `bytes`.
#[cfg(feature = "demo-sign")]
fn sha256(bytes: &[u8]) -> [u8; crate::module::DIGEST_LEN] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}
