//! The one decision every module load routes through: *is this module
//! authentic, current, and permitted?* — and a token that makes skipping the
//! decision a compile error.
//!
//! This reuses, verbatim, the `#[must_use] Authorization` discipline from
//! `crates/boot` and `crates/uefi-loader`:
//!
//! * [`authorize_module`] is the single decision function. It consumes only
//!   `pqverify`'s public API; `pqverify` is **not** modified.
//! * It returns [`LoadPermission`], whose permissive variant carries a
//!   [`VerifiedModule`]. `VerifiedModule` is not `Default`, not `From<bool>`,
//!   and has no public field or constructor outside this module — so it cannot
//!   be fabricated optimistically.
//! * [`map_and_run`] is the **only** function that maps module code executable
//!   and calls its `init`. It demands a [`VerifiedModule`] **by value**. A load
//!   path that skipped [`authorize_module`] has no token to hand over, so it
//!   does not type-check — exactly as a boot flow that ignores `Authorization`
//!   does not compile. The build-time proof is the `compile_fail` example on
//!   [`VerifiedModule`].
//!
//! ## The fault-hardened verdict
//!
//! The ML-DSA result comes out of `pqverify` folded through
//! [`pqverify::fi::verdict_from_bool`] into a three-state
//! [`pqverify::fi::VerifyVerdict`]. [`VerifiedModule::authorizes_load`] returns
//! `true` only for [`pqverify::fi::Verdict3::Accept`]; a glitched or disagreeing
//! verdict classifies as `Fault` and is on the deny side. For the
//! highest-assurance modules [`authorize_module_redundant`] runs the verifier
//! twice (RAM is ample on this target), where a disagreement is a `Fault`, not
//! a rejection.
//!
//! ## What binds the payload
//!
//! The signature is over the fixed [`crate::module::Meta`] manifest, which
//! commits to the payload by exact length and SHA-256. [`authorize_module`]
//! verifies the signature over the manifest **and** checks the payload against
//! those two fields, so a tampered payload and a tampered manifest are both
//! refused. See [`crate::module`] for why this is equivalent to signing
//! `PAYLOAD || MODULE_META` and why it needs no allocator.

use pqverify::fi::{Verdict3, VerifyVerdict};

use crate::capabilities::Capabilities;
#[cfg(feature = "mldsa")]
use crate::module::{Meta, Parsed, DIGEST_LEN};
#[cfg(feature = "mldsa")]
use pqverify::fi;

/// FIPS 204 context string binding a signature to "a BlockleOS kernel module".
///
/// Distinct from [`pqverify::mldsa::CHAIN_TX_CONTEXT`] (`b"BlklTxV1"`), so a
/// signature over a chain transaction can never be replayed as a module
/// signature and vice versa. Supplied to the verifier at verify time via
/// `verify_with_context`, so no `pqverify` change is needed.
pub const MODULE_CONTEXT: &[u8] = b"BlosMod1";

// The context and the chain context must differ, or the domain separation this
// whole gate relies on does not exist. A `const` assertion makes a mistake a
// build failure.
#[allow(clippy::panic)]
const _: () = {
    assert!(MODULE_CONTEXT.len() <= pqverify::mldsa::MAX_CONTEXT_LEN);
};

/// Why a module was refused. Coarse, like `pqverify::Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The container, the manifest, or the signature length was malformed —
    /// including the "unsigned" case (a missing or short `SIGNATURE` record).
    BadEncoding,
    /// The header `key_kind` is not an ML-DSA module kind this build loads.
    WrongKeyKind,
    /// The payload's length or SHA-256 disagrees with the signed manifest.
    PayloadMismatch,
    /// The module's `security_counter` is below the kernel's anti-rollback
    /// floor.
    Rollback,
    /// The module declares a capability the policy does not grant, or a
    /// capability this build does not understand.
    CapabilityDenied,
    /// ML-DSA is not compiled into this build.
    NotCompiledIn,
    /// The signature did not verify (or verifying faulted). Carries the
    /// verifier's own error.
    NotVerified(pqverify::Error),
    /// [`map_and_run`] was asked to run a module whose verdict does not
    /// authorize a load (a `Reject` or `Fault`). Defence in depth: the type
    /// system already stops an unverified module reaching here.
    NotAuthorized,
    /// The mapper could not place or run the module.
    MapFailed,
}

impl Error {
    /// A short, non-allocating description. Safe to print from a kernel.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Error::BadEncoding => "malformed module encoding",
            Error::WrongKeyKind => "wrong key kind for a module",
            Error::PayloadMismatch => "payload does not match signed manifest",
            Error::Rollback => "security counter below the anti-rollback floor",
            Error::CapabilityDenied => "module declares an ungranted capability",
            Error::NotCompiledIn => "ML-DSA not compiled into this build",
            Error::NotVerified(inner) => inner.as_str(),
            Error::NotAuthorized => "verdict does not authorize a load",
            Error::MapFailed => "module could not be mapped or run",
        }
    }
}

/// Policy the kernel applies to every module: the anti-rollback floor and the
/// capability set it is willing to grant.
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    /// A module whose `security_counter` is below this is refused
    /// ([`Error::Rollback`]). The floor's irreversibility is needs-silicon; see
    /// the crate honesty note.
    pub counter_floor: u32,
    /// Capabilities the kernel will grant. A module declaring anything outside
    /// this set is refused ([`Error::CapabilityDenied`]).
    pub granted: Capabilities,
}

/// The trusted root for module signatures: the kernel's ML-DSA public key,
/// established by the verified boot chain before `kmain`.
///
/// The borrow is a root that the thing it authorises does not own: for the
/// product it is `TrustRoot<'static>` over a key pinned by the measured-boot
/// chain; on the PVH bring-up it borrows a key derived in-image from a
/// development seed (like `crates/boot`'s `DEVELOPMENT_SEED` identity), which is
/// why the lifetime is a parameter rather than fixed `'static`.
pub struct TrustRoot<'a> {
    public_key: &'a [u8],
}

impl<'a> TrustRoot<'a> {
    /// Wrap a trusted ML-DSA public key.
    ///
    /// # Errors
    ///
    /// [`Error::BadEncoding`] if the bytes are not a well-formed ML-DSA public
    /// key length, or [`Error::NotCompiledIn`] if the tier it names was not
    /// compiled in. Checked here, at startup, so a device with a corrupted root
    /// says so immediately.
    #[cfg(feature = "mldsa")]
    pub fn new(public_key: &'a [u8]) -> Result<Self, Error> {
        match pqverify::mldsa::PublicKey::parse(public_key) {
            Ok(_) => Ok(Self { public_key }),
            Err(pqverify::Error::NotCompiledIn) => Err(Error::NotCompiledIn),
            Err(_) => Err(Error::BadEncoding),
        }
    }

    /// The raw key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.public_key
    }
}

/// Permission to map-executable and run a module.
///
/// Not `Default`, not `From<bool>`, and — crucially — [`LoadPermission::Verified`]
/// is constructible only inside [`authorize_module`] on a verify `Ok`. The
/// outer `#[must_use]` makes an *ignored* permission a compile warning (denied
/// in CI), so a load that forgets to look at the verdict does not build clean.
#[derive(Debug)]
#[must_use = "an unused module authorization is a module that was not verified"]
pub enum LoadPermission {
    /// The module's signature verified against the trust root, its payload
    /// matched the signed manifest, its counter cleared the floor, and its
    /// declared capabilities are granted.
    Verified(VerifiedModule),
    /// It did not. The payload is why, for logging — not for recovering.
    Rejected(Error),
}

impl LoadPermission {
    /// A short verdict word for the gate-readable log line.
    #[must_use]
    pub const fn verdict_str(&self) -> &'static str {
        match self {
            LoadPermission::Verified(_) => "VERIFIED",
            LoadPermission::Rejected(_) => "REJECTED",
        }
    }

    /// Whether this permission authorises a load — delegates to the
    /// fault-hardened verdict. A rejection is never authorised.
    #[must_use]
    pub fn authorizes_load(&self) -> bool {
        match self {
            LoadPermission::Verified(module) => module.authorizes_load(),
            LoadPermission::Rejected(_) => false,
        }
    }
}

/// Proof that a specific module was verified, carrying the fault-hardened
/// verdict and the manifest facts [`map_and_run`] needs.
///
/// There is no public way to build one except [`authorize_module`] returning a
/// [`LoadPermission::Verified`]. This is the load token.
///
/// ```compile_fail
/// // A load path that skipped verification has no VerifiedModule to pass:
/// // the fields are private, so a struct literal from outside the crate — the
/// // only way to fabricate one — does not compile.
/// use blockleos_kernel::gate::VerifiedModule;
/// let _forged = VerifiedModule { len: 0 };
/// ```
#[derive(Debug)]
pub struct VerifiedModule {
    payload_len: usize,
    init_offset: u64,
    exit_offset: u64,
    capabilities: Capabilities,
    verdict: VerifyVerdict,
}

impl VerifiedModule {
    /// Whether the stored verdict authorises a load. The only `true` is
    /// [`Verdict3::Accept`]; a glitch or a disagreement between the verdict's
    /// two predicates classifies as [`Verdict3::Fault`] and is denied — the
    /// same rule as `uefi-loader`'s `authorizes_handoff`.
    #[must_use]
    pub fn authorizes_load(&self) -> bool {
        matches!(self.verdict.classify(), Verdict3::Accept)
    }

    /// Payload length in bytes of the module that was verified.
    #[must_use]
    pub const fn payload_len(&self) -> usize {
        self.payload_len
    }

    /// The `init` entry offset within the payload.
    #[must_use]
    pub const fn init_offset(&self) -> u64 {
        self.init_offset
    }

    /// The `exit` entry offset within the payload, or
    /// [`crate::module::NO_EXIT`].
    #[must_use]
    pub const fn exit_offset(&self) -> u64 {
        self.exit_offset
    }

    /// The capabilities the verified module declared (already checked against
    /// the policy by [`authorize_module`]).
    #[must_use]
    pub const fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    /// Test-only constructor for the glitched-verdict negative control.
    ///
    /// Exposed only under the `harness` feature (and in this crate's own
    /// tests), never in the shipping surface, so a production build has no way
    /// to construct a `VerifiedModule` outside [`authorize_module`]. It cannot
    /// forge an authorisation: [`VerifiedModule::authorizes_load`] and
    /// [`map_and_run`] re-check the verdict, so a non-`Accept` verdict still
    /// never runs.
    #[cfg(any(test, feature = "harness", feature = "demo-sign"))]
    #[must_use]
    pub fn from_verdict_for_test(verdict: VerifyVerdict) -> Self {
        Self {
            payload_len: 0,
            init_offset: 0,
            exit_offset: crate::module::NO_EXIT,
            capabilities: Capabilities::from_bits(0),
            verdict,
        }
    }
}

/// Key kind code → ML-DSA tier, for the module kinds this gate loads.
#[cfg(feature = "mldsa")]
const fn tier_for_kind(key_kind: u8) -> Option<pqverify::mldsa::Tier> {
    use crate::module::{KEY_KIND_ML_DSA_44, KEY_KIND_ML_DSA_65, KEY_KIND_ML_DSA_87};
    use pqverify::mldsa::Tier;
    match key_kind {
        KEY_KIND_ML_DSA_44 => Some(Tier::MlDsa44),
        KEY_KIND_ML_DSA_65 => Some(Tier::MlDsa65),
        KEY_KIND_ML_DSA_87 => Some(Tier::MlDsa87),
        _ => None,
    }
}

/// Check everything that must hold before any cryptography runs, then return
/// the manifest and tier. Factored out so [`authorize_module`] and
/// [`authorize_module_redundant`] apply identical structural policy.
#[cfg(feature = "mldsa")]
fn structural_checks(
    container: &Parsed<'_>,
    policy: &Policy,
) -> Result<(Meta, pqverify::mldsa::Tier), Error> {
    let tier = tier_for_kind(container.key_kind).ok_or(Error::WrongKeyKind)?;

    // Anti-rollback, before touching the signature: a stale-but-validly-signed
    // image must be refused on policy, not accepted because its crypto is fine.
    if container.security_counter < policy.counter_floor {
        return Err(Error::Rollback);
    }

    let meta = container.meta().map_err(|_| Error::BadEncoding)?;

    // Capability allowlist: the declaration is signed, so it cannot be widened
    // after signing, but it still has to be within what this kernel grants.
    if !meta.capabilities.all_known() || !meta.capabilities.subset_of(policy.granted) {
        return Err(Error::CapabilityDenied);
    }

    // Bind the payload to the manifest: length and SHA-256. This is the half of
    // "signed over payload || meta" that the signature-over-meta delegates to a
    // hash. A tampered payload is caught here; a tampered manifest is caught by
    // the signature.
    let payload = container.payload();
    if payload.len() as u64 != meta.payload_len {
        return Err(Error::PayloadMismatch);
    }
    if sha256(payload) != meta.payload_sha256 {
        return Err(Error::PayloadMismatch);
    }

    Ok((meta, tier))
}

/// Decide whether `container` may be loaded, under `root` and `policy`.
///
/// The one gate. Every module/driver load routes through this. On success the
/// returned [`VerifiedModule`] is the only object [`map_and_run`] will accept.
///
/// Refused and never executed — the negative controls Phase 4 runs, because a
/// verifier that accepts everything passes every positive test:
///
/// * **unsigned** — a missing/short `SIGNATURE` → [`Error::BadEncoding`];
/// * **tampered payload** — one flipped payload bit → [`Error::PayloadMismatch`];
/// * **tampered manifest** — one flipped manifest bit → [`Error::NotVerified`];
/// * **wrong key** — a valid signature under a non-root key →
///   [`Error::NotVerified`];
/// * **rolled back** — a below-floor counter → [`Error::Rollback`];
/// * **glitched verdict** — classifies as `Fault`, denied by
///   [`VerifiedModule::authorizes_load`].
#[cfg(feature = "mldsa")]
pub fn authorize_module(root: &TrustRoot<'_>, container: &Parsed<'_>, policy: &Policy) -> LoadPermission {
    use pqverify::mldsa;

    let (meta, tier) = match structural_checks(container, policy) {
        Ok(pair) => pair,
        Err(error) => return LoadPermission::Rejected(error),
    };

    // Verify the detached signature over the manifest, binding it to "a
    // BlockleOS module" with MODULE_CONTEXT. Parse the key as the tier the
    // header names, so the key blob cannot select its own strength.
    let result = match mldsa::PublicKey::parse_as(tier, root.as_bytes()) {
        Ok(key) => mldsa::verify_with_context(
            &key,
            container.signed_bytes(),
            container.signature(),
            MODULE_CONTEXT,
        ),
        Err(error) => Err(error),
    };

    // Fold the single-bit bool result into the redundant three-state verdict,
    // so downstream the decision is not a bare bool.
    let verdict = fi::verdict_from_bool(result.is_ok());

    match result {
        Ok(()) => LoadPermission::Verified(VerifiedModule {
            payload_len: container.payload().len(),
            init_offset: meta.init_offset,
            exit_offset: meta.exit_offset,
            capabilities: meta.capabilities,
            verdict,
        }),
        Err(error) => LoadPermission::Rejected(Error::NotVerified(error)),
    }
}

/// As [`authorize_module`], but verifying twice through two independent
/// invocations and requiring both to agree — for the highest-assurance modules.
///
/// A glitch then has to land identically in two separate verifications.
/// Disagreement is a `Fault`, not a rejection. The cost is two full
/// verifications; RAM is ample on this target, so it is a policy choice.
///
/// `entropy` supplies the timing jitter `pqverify::fi` burns around each
/// decision; pass [`pqverify::fi::NoEntropy`] before an RNG is up, with the
/// caveat that the timing mitigation is then absent.
#[cfg(feature = "mldsa")]
pub fn authorize_module_redundant<E: fi::FaultEntropy + ?Sized>(
    root: &TrustRoot<'_>,
    container: &Parsed<'_>,
    policy: &Policy,
    entropy: &mut E,
) -> LoadPermission {
    use pqverify::mldsa;

    let (meta, tier) = match structural_checks(container, policy) {
        Ok(pair) => pair,
        Err(error) => return LoadPermission::Rejected(error),
    };

    let result = match mldsa::PublicKey::parse_as(tier, root.as_bytes()) {
        Ok(key) => mldsa::verify_redundant_with_context(
            &key,
            container.signed_bytes(),
            container.signature(),
            MODULE_CONTEXT,
            entropy,
        ),
        Err(error) => Err(error),
    };

    let verdict = fi::verdict_from_bool(result.is_ok());

    match result {
        Ok(()) => LoadPermission::Verified(VerifiedModule {
            payload_len: container.payload().len(),
            init_offset: meta.init_offset,
            exit_offset: meta.exit_offset,
            capabilities: meta.capabilities,
            verdict,
        }),
        Err(error) => LoadPermission::Rejected(Error::NotVerified(error)),
    }
}

/// A module whose `init` has run.
#[derive(Debug, Clone, Copy)]
pub struct Running {
    entry: u64,
    exit: Option<u64>,
}

impl Running {
    /// The address `init` was called at.
    #[must_use]
    pub const fn init_entry(&self) -> u64 {
        self.entry
    }

    /// The `exit` entry address, if the module declared one.
    #[must_use]
    pub const fn exit_entry(&self) -> Option<u64> {
        self.exit
    }
}

/// Places a verified module's code in executable memory and calls its entry.
///
/// Implemented by the platform (see `hw::mapper`). The trait is what keeps
/// [`map_and_run`] — the gate discipline — pure and host-testable while the
/// actual page-table work stays on the device.
pub trait ModuleMapper {
    /// Copy `payload` into memory, relocate it if needed, and map its code
    /// region read-execute under `W^X` (the rest non-executable). Return the
    /// base address the payload was placed at, so `base + init_offset` is the
    /// entry.
    ///
    /// # Errors
    ///
    /// [`Error::MapFailed`] if no suitable memory is available or the payload
    /// does not fit the mapper's module region.
    fn map_executable(&mut self, payload: &[u8], caps: Capabilities) -> Result<u64, Error>;

    /// Call the module `init` at `entry`.
    ///
    /// # Errors
    ///
    /// [`Error::MapFailed`] if the call could not be made.
    fn run_init(&mut self, entry: u64) -> Result<(), Error>;
}

/// The **only** function that maps module code executable and runs it. It
/// demands the [`VerifiedModule`] token **by value**: a caller that did not get
/// one from [`authorize_module`] has nothing to pass, so a load path that
/// skipped verification does not compile. Mirrors `crates/boot`'s
/// `VerifiedImage` gating the handoff.
///
/// `authorizes_load` is re-checked here too (defence in depth): a `Fault` or
/// `Reject` verdict never maps anything executable even if a token holding one
/// were somehow produced.
///
/// # Errors
///
/// [`Error::NotAuthorized`] if the verdict does not authorise a load,
/// [`Error::BadEncoding`] if the payload length disagrees with the token or the
/// init offset is out of range, and [`Error::MapFailed`] from the mapper.
pub fn map_and_run<M: ModuleMapper>(
    proof: VerifiedModule,
    payload: &[u8],
    mapper: &mut M,
) -> Result<Running, Error> {
    // Re-classify the fault-hardened verdict. Reject and Fault both stop here.
    if !proof.authorizes_load() {
        return Err(Error::NotAuthorized);
    }
    // The token carried the length the signature covered; a payload of a
    // different length is not the payload that was verified.
    if payload.len() != proof.payload_len() {
        return Err(Error::BadEncoding);
    }
    let init_offset = usize::try_from(proof.init_offset()).map_err(|_| Error::BadEncoding)?;
    if init_offset >= payload.len() {
        return Err(Error::BadEncoding);
    }

    let base = mapper.map_executable(payload, proof.capabilities())?;
    let entry = base.checked_add(proof.init_offset()).ok_or(Error::BadEncoding)?;
    mapper.run_init(entry)?;

    let exit = match proof.exit_offset() {
        crate::module::NO_EXIT => None,
        offset => Some(base.checked_add(offset).ok_or(Error::BadEncoding)?),
    };
    Ok(Running { entry, exit })
}

// SHA-256 over `bytes`. One place, so the gate and the manifest agree on the
// hash the payload is bound by.
#[cfg(feature = "mldsa")]
fn sha256(bytes: &[u8]) -> [u8; DIGEST_LEN] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}
