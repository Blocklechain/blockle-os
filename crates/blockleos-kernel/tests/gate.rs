//! End-to-end tests for the module gate, on the host.
//!
//! These sign *real* ML-DSA-44 modules with `fips204` (a dev-dependency, so it
//! never enters the device build graph) and drive [`authorize_module`] against
//! a correctly-signed module and every negative control. They run under the
//! default features (`mldsa`); the glitched-verdict test additionally needs
//! `--features harness` for the test-only `VerifiedModule` constructor.
//!
//! The containers and manifests are built here with local, std-side helpers
//! (the integration-test crate is not under the library's no-panic lints), so
//! these tests exercise the parser and gate without needing the `encode`
//! feature.

use blockleos_kernel::capabilities::{Capabilities, CONSOLE, NET_IO, TIMER};
use blockleos_kernel::gate::{
    self, Error, LoadPermission, ModuleMapper, Policy, TrustRoot,
};
use blockleos_kernel::module::{Parsed, KEY_KIND_ML_DSA_44, META_LEN, NAME_MAX, NO_EXIT};

use fips204::traits::{KeyGen, SerDes, Signer};
use sha2::{Digest, Sha256};

const META_MAGIC: &[u8; 8] = b"BLKMOD1\0";

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

/// Build a 110-byte manifest matching `module::Meta`'s layout.
fn build_meta(name: &[u8], payload_len: u64, payload_sha: &[u8; 32], caps: u64) -> [u8; META_LEN] {
    let mut m = [0u8; META_LEN];
    m[0..8].copy_from_slice(META_MAGIC);
    m[8..10].copy_from_slice(&1u16.to_be_bytes()); // version
    m[10..12].copy_from_slice(&1u16.to_be_bytes()); // target abi
    let nlen = name.len().min(NAME_MAX);
    m[12..14].copy_from_slice(&(nlen as u16).to_be_bytes());
    m[14..14 + nlen].copy_from_slice(&name[..nlen]);
    m[46..54].copy_from_slice(&payload_len.to_be_bytes());
    m[54..86].copy_from_slice(payload_sha);
    m[86..94].copy_from_slice(&0u64.to_be_bytes()); // init offset
    m[94..102].copy_from_slice(&NO_EXIT.to_be_bytes()); // exit offset
    m[102..110].copy_from_slice(&caps.to_be_bytes());
    m
}

/// Build a `BLKIMG1` container with the three records in canonical order.
fn build_container(key_kind: u8, counter: u32, payload: &[u8], meta: &[u8], sig: &[u8]) -> Vec<u8> {
    fn tlv(out: &mut Vec<u8>, ty: u16, v: &[u8]) {
        out.extend_from_slice(&ty.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&(v.len() as u32).to_be_bytes());
        out.extend_from_slice(v);
    }
    let mut tlvs = Vec::new();
    tlv(&mut tlvs, 0x0001, payload); // PAYLOAD
    tlv(&mut tlvs, 0x0010, meta); // MODULE_META
    tlv(&mut tlvs, 0x0002, sig); // SIGNATURE

    let mut out = Vec::new();
    out.extend_from_slice(b"BLKI");
    out.extend_from_slice(&1u16.to_be_bytes());
    out.push(key_kind);
    out.push(1); // FLAG_SOFTWARE_MODELLED_ROT
    out.extend_from_slice(&counter.to_be_bytes());
    out.extend_from_slice(&(tlvs.len() as u32).to_be_bytes());
    out.extend_from_slice(&tlvs);
    out
}

/// A key pair derived from a seed, plus a signer over a manifest.
struct Identity {
    public: Vec<u8>,
    private: fips204::ml_dsa_44::PrivateKey,
}

impl Identity {
    fn from_seed(seed: &[u8; 32]) -> Self {
        let (public, private) = fips204::ml_dsa_44::KG::keygen_from_seed(seed);
        Self {
            public: public.into_bytes().to_vec(),
            private,
        }
    }

    fn sign(&self, manifest: &[u8]) -> Vec<u8> {
        self.private
            .try_sign_with_seed(&[0u8; 32], manifest, gate::MODULE_CONTEXT)
            .expect("sign")
            .to_vec()
    }
}

struct FakeMapper {
    mapped: bool,
    ran: bool,
}

impl ModuleMapper for FakeMapper {
    fn map_executable(&mut self, _payload: &[u8], _caps: Capabilities) -> Result<u64, Error> {
        self.mapped = true;
        Ok(0x40_0000)
    }
    fn run_init(&mut self, _entry: u64) -> Result<(), Error> {
        self.ran = true;
        Ok(())
    }
}

fn policy() -> Policy {
    Policy {
        counter_floor: 1,
        granted: Capabilities::from_bits(CONSOLE | TIMER),
    }
}

/// A correctly-signed module, as a (container, root-key) pair.
fn good_module() -> (Vec<u8>, Vec<u8>) {
    let id = Identity::from_seed(&[7u8; 32]);
    let payload = vec![0x90u8; 32]; // NOPs; the FakeMapper does not execute them
    let meta = build_meta(b"demo", payload.len() as u64, &sha256(&payload), CONSOLE);
    let sig = id.sign(&meta);
    let container = build_container(KEY_KIND_ML_DSA_44, 1, &payload, &meta, &sig);
    (container, id.public)
}

#[test]
fn correctly_signed_module_is_accepted_mapped_and_run() {
    let (container, root_key) = good_module();
    let root = TrustRoot::new(&root_key).unwrap();
    let parsed = Parsed::parse(&container).unwrap();

    let permission = gate::authorize_module(&root, &parsed, &policy());
    assert!(permission.authorizes_load(), "a good module must authorize");

    let LoadPermission::Verified(proof) = permission else {
        panic!("expected Verified");
    };
    let mut mapper = FakeMapper {
        mapped: false,
        ran: false,
    };
    let running = gate::map_and_run(proof, parsed.payload(), &mut mapper).unwrap();
    assert!(mapper.mapped && mapper.ran, "init must have been mapped and run");
    assert_eq!(running.init_entry(), 0x40_0000);
    assert_eq!(running.exit_entry(), None);
}

#[test]
fn unsigned_module_is_refused() {
    let id = Identity::from_seed(&[7u8; 32]);
    let payload = vec![0x90u8; 32];
    let meta = build_meta(b"demo", payload.len() as u64, &sha256(&payload), CONSOLE);
    // Empty signature record.
    let container = build_container(KEY_KIND_ML_DSA_44, 1, &payload, &meta, &[]);
    let root = TrustRoot::new(&id.public).unwrap();
    let parsed = Parsed::parse(&container).unwrap();
    assert!(matches!(
        gate::authorize_module(&root, &parsed, &policy()),
        LoadPermission::Rejected(Error::NotVerified(pqverify::Error::BadEncoding))
    ));
}

#[test]
fn tampered_payload_is_refused() {
    let id = Identity::from_seed(&[7u8; 32]);
    let payload = vec![0x90u8; 32];
    let meta = build_meta(b"demo", payload.len() as u64, &sha256(&payload), CONSOLE);
    let sig = id.sign(&meta);
    // Flip a payload byte; the manifest's SHA-256 no longer matches.
    let mut bad = payload.clone();
    bad[0] ^= 0x01;
    let container = build_container(KEY_KIND_ML_DSA_44, 1, &bad, &meta, &sig);
    let root = TrustRoot::new(&id.public).unwrap();
    let parsed = Parsed::parse(&container).unwrap();
    assert!(matches!(
        gate::authorize_module(&root, &parsed, &policy()),
        LoadPermission::Rejected(Error::PayloadMismatch)
    ));
}

#[test]
fn tampered_manifest_is_refused() {
    let id = Identity::from_seed(&[7u8; 32]);
    let payload = vec![0x90u8; 32];
    let meta = build_meta(b"demo", payload.len() as u64, &sha256(&payload), CONSOLE);
    let sig = id.sign(&meta);
    // Flip a name byte: structural checks still pass, but the signature over the
    // original manifest no longer verifies the tampered one.
    let mut bad_meta = meta;
    bad_meta[14] ^= 0x01;
    let container = build_container(KEY_KIND_ML_DSA_44, 1, &payload, &bad_meta, &sig);
    let root = TrustRoot::new(&id.public).unwrap();
    let parsed = Parsed::parse(&container).unwrap();
    assert!(matches!(
        gate::authorize_module(&root, &parsed, &policy()),
        LoadPermission::Rejected(Error::NotVerified(pqverify::Error::InvalidSignature))
    ));
}

#[test]
fn wrong_key_is_refused() {
    let (container, _good_root) = good_module();
    // A different, valid key that did not sign this module.
    let wrong = Identity::from_seed(&[9u8; 32]);
    let root = TrustRoot::new(&wrong.public).unwrap();
    let parsed = Parsed::parse(&container).unwrap();
    assert!(matches!(
        gate::authorize_module(&root, &parsed, &policy()),
        LoadPermission::Rejected(Error::NotVerified(pqverify::Error::InvalidSignature))
    ));
}

#[test]
fn below_floor_counter_is_refused() {
    let id = Identity::from_seed(&[7u8; 32]);
    let payload = vec![0x90u8; 32];
    let meta = build_meta(b"demo", payload.len() as u64, &sha256(&payload), CONSOLE);
    let sig = id.sign(&meta);
    // counter 0 < floor 1
    let container = build_container(KEY_KIND_ML_DSA_44, 0, &payload, &meta, &sig);
    let root = TrustRoot::new(&id.public).unwrap();
    let parsed = Parsed::parse(&container).unwrap();
    assert!(matches!(
        gate::authorize_module(&root, &parsed, &policy()),
        LoadPermission::Rejected(Error::Rollback)
    ));
}

#[test]
fn ungranted_capability_is_refused() {
    let id = Identity::from_seed(&[7u8; 32]);
    let payload = vec![0x90u8; 32];
    // Declares NET_IO, which the policy does not grant.
    let meta = build_meta(b"demo", payload.len() as u64, &sha256(&payload), NET_IO);
    let sig = id.sign(&meta);
    let container = build_container(KEY_KIND_ML_DSA_44, 1, &payload, &meta, &sig);
    let root = TrustRoot::new(&id.public).unwrap();
    let parsed = Parsed::parse(&container).unwrap();
    assert!(matches!(
        gate::authorize_module(&root, &parsed, &policy()),
        LoadPermission::Rejected(Error::CapabilityDenied)
    ));
}

/// The glitched-verdict control. Needs the test-only constructor behind
/// `harness`; run with `cargo test -p blockleos-kernel --features harness`.
#[cfg(feature = "harness")]
#[test]
fn glitched_verdict_is_denied_and_never_mapped() {
    use blockleos_kernel::gate::VerifiedModule;
    use pqverify::fi::VerifyVerdict;

    let fault = VerifiedModule::from_verdict_for_test(VerifyVerdict::fault());
    assert!(!fault.authorizes_load(), "a Fault verdict must not authorize");

    let mut mapper = FakeMapper {
        mapped: false,
        ran: false,
    };
    let result = gate::map_and_run(fault, &[0x90u8; 32], &mut mapper);
    assert!(matches!(result, Err(Error::NotAuthorized)));
    assert!(!mapper.mapped && !mapper.ran, "a glitched verdict must map nothing");
}
