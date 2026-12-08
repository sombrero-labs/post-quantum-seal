//! Browser verifier for pq-seal seals, in pure Rust so it compiles to WebAssembly.
//!
//! This is an independent implementation of the verification done by the CLI (which uses
//! OpenSSL): it parses the CMS structure with RustCrypto's `cms` crate and checks the ML-DSA-65
//! signature with RustCrypto's `ml-dsa` crate.
//!
//! Trust model: the caller supplies the trusted certificate. The certificate embedded in the
//! seal is never trusted on its own; the signature is checked with the trusted certificate's
//! public key, so a seal made with any other key is rejected.

mod seal;
pub use seal::{SealOutput, seal_document, seal_with_ephemeral_key};

use cms::cert::CertificateChoices;
use cms::cert::IssuerAndSerialNumber;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5911::{
    ID_CONTENT_TYPE, ID_DATA, ID_MESSAGE_DIGEST, ID_SIGNED_DATA, ID_SIGNING_TIME,
};
use const_oid::db::rfc5912::ID_SHA_512;
use der::asn1::OctetString;
use der::{Decode, DecodeOwned, DecodePem, Encode};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use sha2::{Digest, Sha512};
use wasm_bindgen::prelude::*;
use x509_cert::Certificate;
use x509_cert::time::Time;

/// id-ml-dsa-65 (FIPS 204 / RFC 9881).
pub const ID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");

/// Outcome of a verification, shaped for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Seal is authentic and the document is unchanged.
    Valid,
    /// Seal is authentic but the document is not the one that was sealed.
    Modified,
    /// The seal is intact with the certificate it carries, but that is not the trusted
    /// certificate: integrity is proven, the issuer's identity is not.
    UnknownIssuer,
    /// The seal was not made with the trusted key and does not verify with the certificate it
    /// carries either: forged, corrupted, or the document changed.
    Untrusted,
    /// The files could not be parsed or don't match what pq-seal produces.
    Malformed,
}

#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone)]
pub struct Verdict {
    /// "valid" | "modified" | "unknown_issuer" | "untrusted" | "malformed"
    pub status: String,
    /// Human-readable explanation.
    pub message: String,
    /// Subject of the trusted certificate (empty if it could not be read).
    pub signer: String,
    /// For "unknown_issuer": the name in the certificate the seal carries. It is only a claim:
    /// anyone can put any name in a self-made certificate.
    pub seal_issuer: String,
    /// signing-time attribute as claimed by the sealer (empty if absent).
    pub signing_time: String,
    /// SHA-512 of the document, hex.
    pub document_sha512: String,
}

impl Verdict {
    fn new(status: Status, message: impl Into<String>, ctx: &Context) -> Self {
        let status = match status {
            Status::Valid => "valid",
            Status::Modified => "modified",
            Status::UnknownIssuer => "unknown_issuer",
            Status::Untrusted => "untrusted",
            Status::Malformed => "malformed",
        };
        Verdict {
            status: status.into(),
            message: message.into(),
            signer: ctx.signer.clone(),
            seal_issuer: ctx.seal_issuer.clone(),
            signing_time: ctx.signing_time.clone(),
            document_sha512: ctx.document_sha512.clone(),
        }
    }

    pub fn is_valid(&self) -> bool {
        self.status == "valid"
    }
}

#[derive(Default)]
struct Context {
    signer: String,
    seal_issuer: String,
    signing_time: String,
    document_sha512: String,
}

/// JavaScript entry point. `cert` may be PEM or DER.
#[wasm_bindgen]
pub fn verify(document: &[u8], seal: &[u8], cert: &[u8]) -> Verdict {
    verify_seal(document, seal, cert)
}

pub fn verify_seal(document: &[u8], seal: &[u8], cert: &[u8]) -> Verdict {
    let digest = Sha512::digest(document);
    let mut ctx = Context {
        document_sha512: hex(&digest),
        ..Default::default()
    };

    let malformed = |ctx: &Context, msg: &str| Verdict::new(Status::Malformed, msg, ctx);

    // --- trusted certificate --------------------------------------------------------------
    let Some(cert) = parse_cert(cert) else {
        return malformed(
            &ctx,
            "The certificate is not a valid X.509 certificate (PEM or DER).",
        );
    };
    ctx.signer = subject_name(&cert);
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != ID_ML_DSA_65 {
        return malformed(
            &ctx,
            "The certificate does not hold an ML-DSA-65 public key.",
        );
    }
    let Some(key) = ml_dsa_key(&cert) else {
        return malformed(&ctx, "The certificate's ML-DSA-65 public key is malformed.");
    };

    // --- seal structure -------------------------------------------------------------------
    let Some(signed_data) = parse_signed_data(seal) else {
        return malformed(
            &ctx,
            "The seal is not a CMS SignedData structure (.p7s, DER).",
        );
    };
    if signed_data.encap_content_info.econtent.is_some() {
        return malformed(
            &ctx,
            "The seal embeds its content; pq-seal seals are detached.",
        );
    }
    let signers: Vec<&SignerInfo> = signed_data.signer_infos.0.iter().collect();
    let [signer] = signers[..] else {
        return malformed(&ctx, "The seal must contain exactly one signer.");
    };
    if signer.digest_alg.oid != ID_SHA_512 {
        return malformed(&ctx, "Unsupported digest algorithm (expected SHA-512).");
    }
    if signer.signature_algorithm.oid != ID_ML_DSA_65 {
        return malformed(&ctx, "The seal is not an ML-DSA-65 signature.");
    }
    let Some(attrs) = &signer.signed_attrs else {
        return malformed(&ctx, "The seal has no signed attributes.");
    };
    if let Some(time) = single_attr::<Time>(attrs, ID_SIGNING_TIME) {
        ctx.signing_time = time.to_string();
    }

    // --- signature over the signed attributes (RFC 5652 §5.4: DER-encoded as a SET OF) ----
    let Ok(signed_bytes) = attrs.to_der() else {
        return malformed(&ctx, "The seal's signed attributes cannot be re-encoded.");
    };
    let Ok(encoded) = EncodedSignature::<MlDsa65>::try_from(signer.signature.as_bytes()) else {
        return malformed(&ctx, "The ML-DSA-65 signature has the wrong size.");
    };
    // A right-sized signature that doesn't decode (bad hint encoding) is just an invalid
    // signature, same as one that decodes but doesn't verify.
    let signature = Signature::<MlDsa65>::decode(&encoded);
    // CMS uses ML-DSA in "pure" mode with an empty context string (RFC 9882).
    let signed_by = |key: &VerifyingKey<MlDsa65>| {
        signature
            .as_ref()
            .is_some_and(|sig| key.verify_with_context(&signed_bytes, &[], sig))
    };
    let document_matches = match document_matches(attrs, &digest) {
        Ok(matches) => matches,
        Err(msg) => return malformed(&ctx, msg),
    };

    // --- who signed: must be the trusted certificate ---------------------------------------
    if !identifies(&signer.sid, &cert) {
        // Not the trusted issuer. The seal may still be intact with the certificate it
        // carries (typically: the verifier forgot to load the issuer's .crt). Report that, but
        // never as valid: a certificate inside the seal proves nothing about who made it.
        let carried = signed_data
            .certificates
            .iter()
            .flat_map(|set| set.0.iter())
            .find_map(|choice| match choice {
                CertificateChoices::Certificate(c) if identifies(&signer.sid, c) => Some(c),
                _ => None,
            });
        if let Some(carried) = carried
            && ml_dsa_key(carried).is_some_and(|k| signed_by(&k))
            && document_matches
        {
            ctx.seal_issuer = common_name(carried);
            return Verdict::new(
                Status::UnknownIssuer,
                "The document is intact, but the seal was issued by a different certificate than \
                 the trusted one. Load the issuer's certificate to confirm who sealed it.",
                &ctx,
            );
        }
        return Verdict::new(
            Status::Untrusted,
            "The seal was not made with the trusted key.",
            &ctx,
        );
    }

    if !signed_by(&key) {
        return Verdict::new(
            Status::Untrusted,
            "The signature does not match the trusted key: the seal is forged or corrupted.",
            &ctx,
        );
    }

    // --- the signed attributes are authentic: now bind them to this document ---------------
    if !document_matches {
        return Verdict::new(
            Status::Modified,
            "The seal is authentic, but this document was modified after it was sealed.",
            &ctx,
        );
    }

    Verdict::new(
        Status::Valid,
        "Valid seal: the document is exactly the one that was sealed.",
        &ctx,
    )
}

/// Display name of a certificate's owner, for the UI: its Common Name, or the full subject if
/// it has none. `None` if the bytes are not a certificate.
#[wasm_bindgen]
pub fn certificate_name(cert: &[u8]) -> Option<String> {
    parse_cert(cert).map(|c| common_name(&c))
}

fn common_name(cert: &Certificate) -> String {
    const ID_AT_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
    cert.tbs_certificate
        .subject
        .0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .find(|atv| atv.oid == ID_AT_COMMON_NAME)
        .and_then(|atv| {
            // CN is usually UTF8String, sometimes PrintableString.
            der::asn1::Utf8StringRef::try_from(&atv.value)
                .map(|s| s.as_str().to_owned())
                .or_else(|_| {
                    der::asn1::PrintableStringRef::try_from(&atv.value)
                        .map(|s| s.as_str().to_owned())
                })
                .ok()
        })
        .unwrap_or_else(|| subject_name(cert))
}

fn ml_dsa_key(cert: &Certificate) -> Option<VerifyingKey<MlDsa65>> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != ID_ML_DSA_65 {
        return None;
    }
    let bytes = spki.subject_public_key.as_bytes()?;
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(bytes).ok()?;
    Some(VerifyingKey::<MlDsa65>::decode(&encoded))
}

/// Whether the signed attributes bind the seal to this document (content-type + SHA-512).
fn document_matches(
    attrs: &cms::signed_data::SignedAttributes,
    digest: &[u8],
) -> Result<bool, &'static str> {
    if single_attr::<ObjectIdentifier>(attrs, ID_CONTENT_TYPE) != Some(ID_DATA) {
        return Err("Unexpected content-type attribute.");
    }
    let expected = single_attr::<OctetString>(attrs, ID_MESSAGE_DIGEST)
        .ok_or("The seal has no message-digest attribute.")?;
    Ok(expected.as_bytes() == digest)
}

/// Name's Display follows RFC 4514 (most specific last: "O=..,CN=.."); show it the way people
/// read it, in encoded order ("CN=.., O=..").
fn subject_name(cert: &Certificate) -> String {
    cert.tbs_certificate
        .subject
        .0
        .iter()
        .map(|rdn| rdn.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn parse_cert(bytes: &[u8]) -> Option<Certificate> {
    if bytes.starts_with(b"-----BEGIN") {
        Certificate::from_pem(bytes).ok()
    } else {
        Certificate::from_der(bytes).ok()
    }
}

fn parse_signed_data(bytes: &[u8]) -> Option<SignedData> {
    let ci = ContentInfo::from_der(bytes).ok()?;
    if ci.content_type != ID_SIGNED_DATA {
        return None;
    }
    ci.content.decode_as::<SignedData>().ok()
}

/// The value of a signed attribute that must appear once with a single value.
fn single_attr<T: DecodeOwned>(
    attrs: &cms::signed_data::SignedAttributes,
    oid: ObjectIdentifier,
) -> Option<T> {
    let mut matches = attrs.iter().filter(|a| a.oid == oid);
    let attr = matches.next()?;
    if matches.next().is_some() || attr.values.len() != 1 {
        return None;
    }
    T::from_der(&attr.values.get(0)?.to_der().ok()?).ok()
}

fn identifies(sid: &SignerIdentifier, cert: &Certificate) -> bool {
    let tbs = &cert.tbs_certificate;
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer,
            serial_number,
        }) => *issuer == tbs.issuer && *serial_number == tbs.serial_number,
        SignerIdentifier::SubjectKeyIdentifier(ski) => {
            const ID_CE_SUBJECT_KEY_IDENTIFIER: ObjectIdentifier =
                ObjectIdentifier::new_unwrap("2.5.29.14");
            tbs.extensions.iter().flatten().any(|ext| {
                ext.extn_id == ID_CE_SUBJECT_KEY_IDENTIFIER
                    && OctetString::from_der(ext.extn_value.as_bytes()).is_ok_and(|v| v == ski.0)
            })
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
