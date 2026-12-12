//! End-to-end: run the real `blockle-log fixtures` binary, then verify every
//! file it wrote with the device verifier `translog`. If the CLI and the device
//! ever disagree on a byte, this test fails. This is the "test lane" the
//! `fixtures` subcommand exists to feed.

use std::path::Path;
use std::process::Command;

use blockle_log::manifest::{ConsistencyRecord, Fixtures, InclusionRecord, SthRecord};
use translog::{
    parse_consistency, parse_inclusion, verify_consistency, verify_inclusion, SignedTreeHead,
    STH_SIGNED_LEN,
};

fn hex32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).expect("hex");
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

fn run_fixtures(dir: &Path, scheme: &str) {
    let bin = env!("CARGO_BIN_EXE_blockle-log");
    let status = Command::new(bin)
        .args([
            "fixtures",
            "--out-dir",
            dir.to_str().unwrap(),
            "--scheme",
            scheme,
            "--count",
            "9",
        ])
        .status()
        .expect("run blockle-log");
    assert!(status.success(), "fixtures subcommand failed");
}

fn verify_inclusion_record(rec: &InclusionRecord) {
    let wire = hex::decode(&rec.wire).expect("wire hex");
    let proof = parse_inclusion(&wire).expect("parse inclusion");
    assert_eq!(proof.leaf_index, rec.leaf_index);
    assert_eq!(proof.tree_size, rec.tree_size);
    let leaf = hex32(&rec.leaf_hash);
    // leaf_hash in the record must be SHA256(0x00 || entry).
    let entry = hex::decode(&rec.entry).expect("entry hex");
    assert_eq!(leaf, translog::leaf_hash(&entry));
    let root = hex32(&rec.expected_root);
    assert_eq!(
        verify_inclusion(&proof, &leaf, &root),
        Ok(()),
        "inclusion record leaf {} failed on device verifier",
        rec.leaf_index
    );
}

fn verify_consistency_record(rec: &ConsistencyRecord) {
    let wire = hex::decode(&rec.wire).expect("wire hex");
    let proof = parse_consistency(&wire).expect("parse consistency");
    let first = hex32(&rec.first_root);
    let second = hex32(&rec.second_root);
    assert_eq!(
        verify_consistency(&proof, &first, &second),
        Ok(()),
        "consistency record {}->{} failed on device verifier",
        rec.first_size,
        rec.second_size
    );
}

fn sth_from(rec: &SthRecord) -> SignedTreeHead {
    SignedTreeHead {
        tree_size: rec.tree_size,
        root_hash: hex32(&rec.root_hash),
        timestamp: rec.timestamp,
        log_id: hex32(&rec.log_id),
    }
}

fn verify_sth_record(rec: &SthRecord) {
    // The domain tag is always the frozen constant.
    assert_eq!(rec.domain_tag, "BLKLSTH1");
    let sth = sth_from(rec);
    // The recorded signed_message must equal what serialize() produces.
    let mut msg = [0u8; STH_SIGNED_LEN];
    sth.serialize(&mut msg);
    assert_eq!(
        hex::encode(msg),
        rec.signed_message,
        "signed_message mismatch"
    );

    let pk = hex::decode(&rec.signing_public_key).expect("pk hex");
    let sig = hex::decode(&rec.signature).expect("sig hex");
    match rec.scheme.as_str() {
        "lms" => {
            let key = pqverify::lms::PublicKey::parse(&pk).expect("lms key");
            assert_eq!(
                translog::verify_sth(&key, &sth, &sig),
                Ok(()),
                "LMS STH (size {}) failed on device verifier",
                rec.tree_size
            );
        }
        "ml-dsa-44" => {
            let key = pqverify::mldsa::PublicKey::parse(&pk).expect("mldsa key");
            assert_eq!(
                translog::verify_sth_mldsa(&key, &sth, &sig),
                Ok(()),
                "ML-DSA STH (size {}) failed on device verifier",
                rec.tree_size
            );
        }
        other => panic!("unknown scheme {other}"),
    }
}

fn load(dir: &Path) -> Fixtures {
    let text = std::fs::read_to_string(dir.join("fixtures.json")).expect("read fixtures.json");
    serde_json::from_str(&text).expect("parse fixtures.json")
}

fn check_scheme(scheme: &str, tag: &str) {
    let dir =
        std::env::temp_dir().join(format!("blockle-log-fixtures-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    run_fixtures(&dir, scheme);
    let fx = load(&dir);

    assert!(fx.honesty.contains("DESIGN ONLY / NOT BUILT"));
    assert!(!fx.not_built.is_empty());
    assert_eq!(fx.entries.len(), 9);
    assert_eq!(fx.sths.len(), 2);
    assert_eq!(fx.inclusion.len(), 9);
    assert_eq!(fx.consistency.len(), 1);

    for rec in &fx.sths {
        assert_eq!(rec.scheme, scheme);
        verify_sth_record(rec);
    }
    for rec in &fx.inclusion {
        verify_inclusion_record(rec);
    }
    for rec in &fx.consistency {
        verify_consistency_record(rec);
    }

    // The raw .bin wire files are also present and verify.
    let cons = &fx.consistency[0];
    let bin = dir.join(format!(
        "consistency-{}-{}.bin",
        cons.first_size, cons.second_size
    ));
    let bytes = std::fs::read(&bin).expect("read consistency bin");
    assert_eq!(hex::encode(&bytes), cons.wire);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lms_fixtures_verify_on_device_verifier() {
    check_scheme("lms", "lms");
}

#[test]
fn mldsa_fixtures_verify_on_device_verifier() {
    check_scheme("ml-dsa-44", "mldsa");
}
