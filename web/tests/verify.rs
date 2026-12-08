//! Native tests for the browser verifier, against the same files the web page uses.

use pq_seal_web::verify_seal;

const DOC: &[u8] = include_bytes!("../../examples/sample-agreement.pdf");
const SEAL: &[u8] = include_bytes!("../../examples/sample-agreement.pdf.p7s");
const CERT: &[u8] = include_bytes!("../../examples/platform-pq.crt");

// Seals of the same document made with throwaway keys (see fixtures/).
const IMPOSTOR_SEAL: &[u8] = include_bytes!("fixtures/impostor.p7s");
const OPENSSL_SEAL: &[u8] = include_bytes!("fixtures/openssl.p7s");
const OPENSSL_KEYID_SEAL: &[u8] = include_bytes!("fixtures/openssl-keyid.p7s");
const OPENSSL_CERT: &[u8] = include_bytes!("fixtures/openssl.crt");

#[test]
fn example_seal_is_valid() {
    let v = verify_seal(DOC, SEAL, CERT);
    assert_eq!(v.status, "valid", "{}", v.message);
    assert_eq!(
        v.signer,
        "CN=PQ Seal - Proof of Concept, O=Proof of Concept"
    );
    assert!(!v.signing_time.is_empty());
    assert_eq!(v.document_sha512.len(), 128);
}

#[test]
fn modified_document_is_detected() {
    for pos in [0, DOC.len() / 2, DOC.len() - 1] {
        let mut doc = DOC.to_vec();
        doc[pos] ^= 0x01;
        let v = verify_seal(&doc, SEAL, CERT);
        assert_eq!(v.status, "modified", "byte {pos}: {}", v.message);
    }
}

#[test]
fn seal_from_another_key_is_never_valid() {
    // The impostor's certificate even uses the same name as the trusted one. The document is
    // intact, so the verdict is "unknown issuer" (amber), never "valid".
    let v = verify_seal(DOC, IMPOSTOR_SEAL, CERT);
    assert_eq!(v.status, "unknown_issuer", "{}", v.message);
    assert_eq!(v.seal_issuer, "PQ Seal - Proof of Concept");
}

#[test]
fn unknown_issuer_requires_an_intact_document_and_signature() {
    let mut doc = DOC.to_vec();
    doc[100] ^= 1;
    assert_eq!(verify_seal(&doc, IMPOSTOR_SEAL, CERT).status, "untrusted");

    let mut seal = IMPOSTOR_SEAL.to_vec();
    let at = seal.len() - 1500; // inside the ML-DSA signature
    seal[at] ^= 1;
    assert_eq!(verify_seal(DOC, &seal, CERT).status, "untrusted");
}

#[test]
fn forged_signature_is_untrusted() {
    // The 3309-byte ML-DSA-65 signature is the last field of the DER structure. Corrupt
    // its start (challenge), middle (response) and last byte (hint encoding).
    let sig_start = SEAL.len() - 3309;
    for pos in [sig_start, sig_start + 1500, SEAL.len() - 1] {
        let mut seal = SEAL.to_vec();
        seal[pos] ^= 0x01;
        let v = verify_seal(DOC, &seal, CERT);
        assert_eq!(v.status, "untrusted", "byte {pos}: {}", v.message);
    }
}

#[test]
fn seals_made_by_openssl_verify() {
    // Independent implementations agree: OpenSSL signs, RustCrypto verifies.
    let v = verify_seal(DOC, OPENSSL_SEAL, OPENSSL_CERT);
    assert_eq!(v.status, "valid", "{}", v.message);

    // Same, with the signer identified by SubjectKeyIdentifier instead of issuer+serial.
    let v = verify_seal(DOC, OPENSSL_KEYID_SEAL, OPENSSL_CERT);
    assert_eq!(v.status, "valid", "{}", v.message);
}

#[test]
fn trust_comes_from_the_given_certificate_not_the_seal() {
    // A valid seal checked against a different trusted certificate must not pass.
    let v = verify_seal(DOC, OPENSSL_SEAL, CERT);
    assert_eq!(v.status, "unknown_issuer", "{}", v.message);
    assert_eq!(v.seal_issuer, "OpenSSL-made seal (test fixture)");
    // Loading the issuer's certificate turns it into a valid seal.
    assert_eq!(verify_seal(DOC, OPENSSL_SEAL, OPENSSL_CERT).status, "valid");
}

#[test]
fn garbage_inputs_are_malformed_not_panics() {
    assert_eq!(verify_seal(DOC, b"not a seal", CERT).status, "malformed");
    assert_eq!(verify_seal(DOC, SEAL, b"not a cert").status, "malformed");
    assert_eq!(
        verify_seal(DOC, &SEAL[..SEAL.len() / 2], CERT).status,
        "malformed"
    );
    // Swapped files.
    assert_eq!(verify_seal(DOC, CERT, SEAL).status, "malformed");
}

#[test]
fn der_certificate_is_accepted() {
    let b64: String = std::str::from_utf8(CERT)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = base64_decode(&b64);
    assert_eq!(verify_seal(DOC, SEAL, &der).status, "valid");
}

fn base64_decode(s: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0);
    for c in s.bytes().filter(|&c| c != b'=') {
        buf = (buf << 6) | ALPHABET.iter().position(|&a| a == c).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

#[test]
fn certificate_name_is_the_common_name() {
    use pq_seal_web::certificate_name;
    assert_eq!(
        certificate_name(CERT).as_deref(),
        Some("PQ Seal - Proof of Concept")
    );
    assert_eq!(
        certificate_name(OPENSSL_CERT).as_deref(),
        Some("OpenSSL-made seal (test fixture)")
    );
    assert_eq!(certificate_name(b"not a cert"), None);
}
