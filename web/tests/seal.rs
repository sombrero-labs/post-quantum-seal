//! Tests for sealing with an ephemeral key (what the web page's "Seal" tab does).

use std::process::Command;

use pq_seal_web::{certificate_name, seal_document, verify_seal};

const DOC: &[u8] = include_bytes!("../../examples/sample-agreement.pdf");
const SEED_A: [u8; 32] = [7; 32];
const SEED_B: [u8; 32] = [9; 32];
const NOW: u64 = 1_796_083_200; // 2026-12-01T00:00:00Z

#[test]
fn sealed_document_verifies() {
    let out = seal_document(DOC, &SEED_A, NOW).unwrap();
    let v = verify_seal(DOC, &out.seal, out.certificate_pem.as_bytes());
    assert_eq!(v.status, "valid", "{}", v.message);
    assert!(
        v.signer.contains("pq-seal demo · browser key"),
        "{}",
        v.signer
    );
    assert!(
        v.signing_time.starts_with("2026-12-01"),
        "{}",
        v.signing_time
    );
}

#[test]
fn issuer_name_is_fixed_and_unique_per_key() {
    let a = seal_document(DOC, &SEED_A, NOW).unwrap();
    let b = seal_document(DOC, &SEED_B, NOW).unwrap();
    assert!(
        a.issuer.starts_with("pq-seal demo · browser key "),
        "{}",
        a.issuer
    );
    assert_ne!(a.issuer, b.issuer);
    assert_eq!(
        certificate_name(a.certificate_pem.as_bytes()).as_deref(),
        Some(a.issuer.as_str())
    );
}

#[test]
fn tampering_after_sealing_is_detected() {
    let out = seal_document(DOC, &SEED_A, NOW).unwrap();
    let mut doc = DOC.to_vec();
    doc[10] ^= 1;
    let v = verify_seal(&doc, &out.seal, out.certificate_pem.as_bytes());
    assert_eq!(v.status, "modified", "{}", v.message);
}

#[test]
fn another_browser_key_is_not_trusted() {
    let a = seal_document(DOC, &SEED_A, NOW).unwrap();
    let b = seal_document(DOC, &SEED_B, NOW).unwrap();
    let v = verify_seal(DOC, &b.seal, a.certificate_pem.as_bytes());
    assert_eq!(v.status, "unknown_issuer", "{}", v.message);
    assert_eq!(v.seal_issuer, b.issuer);
}

#[test]
fn bad_seed_is_rejected() {
    assert!(seal_document(DOC, &[1; 31], NOW).is_err());
}

/// The format must stay interoperable: OpenSSL has to verify seals made in the browser.
/// Skipped when the local OpenSSL has no ML-DSA (< 3.5), e.g. on CI runners.
#[test]
fn openssl_verifies_browser_seals() {
    let algs = Command::new("openssl")
        .args(["list", "-signature-algorithms"])
        .output();
    if !algs.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("ML-DSA-65")) {
        eprintln!("skipped: openssl with ML-DSA (3.5+) not available");
        return;
    }

    let dir = std::env::temp_dir().join(format!("pq-seal-web-openssl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = seal_document(DOC, &SEED_A, NOW).unwrap();
    std::fs::write(dir.join("doc.pdf"), DOC).unwrap();
    std::fs::write(dir.join("doc.pdf.p7s"), &out.seal).unwrap();
    std::fs::write(dir.join("issuer.crt"), &out.certificate_pem).unwrap();

    let verify = |doc: &str| {
        Command::new("openssl")
            .args([
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                "doc.pdf.p7s",
                "-content",
                doc,
            ])
            .args([
                "-CAfile",
                "issuer.crt",
                "-purpose",
                "any",
                "-out",
                "/dev/null",
            ])
            .current_dir(&dir)
            .output()
            .unwrap()
    };
    let ok = verify("doc.pdf");
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let mut tampered = DOC.to_vec();
    tampered[10] ^= 1;
    std::fs::write(dir.join("tampered.pdf"), tampered).unwrap();
    assert!(!verify("tampered.pdf").status.success());

    std::fs::remove_dir_all(&dir).unwrap();
}
