//! Sealing in the browser with an ephemeral key.
//!
//! A static page can't hold the platform's private key (anyone could copy it), so the demo
//! seals with a one-time ML-DSA-65 key generated from a seed provided by the browser's CSPRNG.
//! The key is dropped as soon as the seal is made; the self-signed certificate is returned so
//! the seal can be verified.
//!
//! The output has the same format as the CLI's seals (detached CMS SignedData, DER, SHA-512,
//! signing-certificate-v2) and verifies with `openssl cms -verify`.

use std::time::Duration;

use cms::cert::IssuerAndSerialNumber;
use cms::cert::x509::attr::AttributeTypeAndValue;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedAttributes, SignedData, SignerIdentifier,
    SignerInfo, SignerInfos,
};
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5911::{
    ID_CONTENT_TYPE, ID_DATA, ID_MESSAGE_DIGEST, ID_SIGNED_DATA, ID_SIGNING_TIME,
};
use const_oid::db::rfc5912::ID_SHA_512;
use der::asn1::{Any, BitString, OctetString, SetOfVec, UtcTime};
use der::{Decode, Encode, EncodePem, Sequence, Tag, pem::LineEnding};
use ml_dsa::signature::{Keypair, Signer};
use ml_dsa::{B32, MlDsa65, SigningKey};
use sha2::{Digest, Sha256, Sha512};
use wasm_bindgen::prelude::*;
use x509_cert::attr::Attribute;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier};
use x509_cert::ext::{AsExtension, Extension};
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate, Version};

use crate::ID_ML_DSA_65;

/// id-aa-signingCertificateV2 (RFC 5035).
const ID_AA_SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const ID_AT_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const ID_AT_ORGANIZATION_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");

/// Demo certificates are valid for 10 years (OpenSSL checks validity when verifying).
const VALIDITY: Duration = Duration::from_secs(10 * 365 * 24 * 3600);

#[wasm_bindgen(getter_with_clone)]
pub struct SealOutput {
    /// The `.p7s` file (DER).
    pub seal: Vec<u8>,
    /// The issuer's self-signed certificate (PEM), needed to verify the seal.
    pub certificate_pem: String,
    /// The issuer name written in the certificate.
    pub issuer: String,
}

/// JavaScript entry point. `seed` must be 32 bytes from `crypto.getRandomValues`;
/// `now_unix` is `Date.now() / 1000`.
#[wasm_bindgen]
pub fn seal_with_ephemeral_key(
    document: &[u8],
    seed: &[u8],
    now_unix: f64,
) -> Result<SealOutput, JsError> {
    seal_document(document, seed, now_unix as u64).map_err(|e| JsError::new(&e))
}

pub fn seal_document(document: &[u8], seed: &[u8], now_unix: u64) -> Result<SealOutput, String> {
    let seed = B32::try_from(seed).map_err(|_| "the key seed must be 32 bytes".to_string())?;
    // FIPS 204 ML-DSA.KeyGen_internal from the seed. Dropped (and zeroized) at the end of
    // this function: no one can seal with this key again.
    let key = SigningKey::<MlDsa65>::from_seed(&seed);
    let public_key = key.verifying_key().encode();

    let now = Duration::from_secs(now_unix);
    let cert = self_signed_certificate(&key, &public_key, now).map_err(|e| e.to_string())?;
    let issuer =
        crate::certificate_name(&cert.to_der().map_err(|e| e.to_string())?).unwrap_or_default();
    let seal = signed_data(document, &key, &cert, now).map_err(|e| e.to_string())?;

    Ok(SealOutput {
        seal,
        certificate_pem: cert.to_pem(LineEnding::LF).map_err(|e| e.to_string())?,
        issuer,
    })
}

fn ml_dsa_65() -> AlgorithmIdentifierOwned {
    // RFC 9881: parameters MUST be absent.
    AlgorithmIdentifierOwned {
        oid: ID_ML_DSA_65,
        parameters: None,
    }
}

fn sign(key: &SigningKey<MlDsa65>, message: &[u8]) -> der::Result<Vec<u8>> {
    // Pure ML-DSA with an empty context string, as RFC 9881 / RFC 9882 require.
    let signature = key
        .try_sign(message)
        .map_err(|_| der::Error::from(der::ErrorKind::Failed))?;
    Ok(signature.encode().to_vec())
}

fn self_signed_certificate(
    key: &SigningKey<MlDsa65>,
    public_key: &[u8],
    now: Duration,
) -> der::Result<Certificate> {
    // Short fingerprint of the public key, so each demo issuer is recognizable.
    let fp: String = Sha256::digest(public_key)[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    // Fixed wording on purpose: visitors can't choose the issuer name, so the demo can't be
    // used to produce "valid seals" that appear to come from real organizations.
    let name = name(&[
        (
            ID_AT_COMMON_NAME,
            &format!("pq-seal demo · browser key {}-{}", &fp[..4], &fp[4..]),
        ),
        (
            ID_AT_ORGANIZATION_NAME,
            "pq-seal demo (ephemeral key, not an identity)",
        ),
    ])?;

    // Positive, non-zero 64-bit serial derived from the public key.
    let mut serial = Sha256::digest([b"serial".as_slice(), public_key].concat())[..8].to_vec();
    serial[0] = (serial[0] & 0x7f) | 0x01;

    let spki = SubjectPublicKeyInfoOwned {
        algorithm: ml_dsa_65(),
        subject_public_key: BitString::from_bytes(public_key)?,
    };
    let ski = SubjectKeyIdentifier(OctetString::new(Sha256::digest(public_key)[..20].to_vec())?);
    let extensions: Vec<Extension> = vec![
        BasicConstraints {
            ca: false,
            path_len_constraint: None,
        }
        .to_extension(&name, &[])?,
        KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation)
            .to_extension(&name, &[])?,
        ski.to_extension(&name, &[])?,
    ];

    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&serial)?,
        signature: ml_dsa_65(),
        issuer: name.clone(),
        validity: Validity {
            not_before: Time::UtcTime(UtcTime::from_unix_duration(now)?),
            not_after: Time::UtcTime(UtcTime::from_unix_duration(now + VALIDITY)?),
        },
        subject: name,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let signature = sign(key, &tbs.to_der()?)?;
    Ok(Certificate {
        tbs_certificate: tbs,
        signature_algorithm: ml_dsa_65(),
        signature: BitString::from_bytes(&signature)?,
    })
}

fn name(entries: &[(ObjectIdentifier, &str)]) -> der::Result<Name> {
    let rdns = entries
        .iter()
        .map(|(oid, value)| {
            let atv = AttributeTypeAndValue {
                oid: *oid,
                value: Any::new(Tag::Utf8String, value.as_bytes())?,
            };
            Ok(RelativeDistinguishedName(SetOfVec::try_from(vec![atv])?))
        })
        .collect::<der::Result<Vec<_>>>()?;
    Ok(RdnSequence(rdns))
}

/// ESSCertIDv2 (RFC 5035) with the default hash algorithm (SHA-256), so it's omitted.
#[derive(Sequence)]
struct EssCertIdV2 {
    cert_hash: OctetString,
}

/// SigningCertificateV2 (RFC 5035), without policies.
#[derive(Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
}

fn attribute(oid: ObjectIdentifier, value: &impl Encode) -> der::Result<Attribute> {
    Ok(Attribute {
        oid,
        values: SetOfVec::try_from(vec![Any::from_der(&value.to_der()?)?])?,
    })
}

fn signed_data(
    document: &[u8],
    key: &SigningKey<MlDsa65>,
    cert: &Certificate,
    now: Duration,
) -> der::Result<Vec<u8>> {
    let sha512 = AlgorithmIdentifierOwned {
        oid: ID_SHA_512,
        parameters: None,
    };
    let signing_cert = SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            cert_hash: OctetString::new(Sha256::digest(cert.to_der()?).to_vec())?,
        }],
    };

    // DER SET OF: SetOfVec sorts the attributes, which is what gets signed (RFC 5652 §5.4).
    let attrs: SignedAttributes = SetOfVec::try_from(vec![
        attribute(ID_CONTENT_TYPE, &ID_DATA)?,
        attribute(
            ID_SIGNING_TIME,
            &Time::UtcTime(UtcTime::from_unix_duration(now)?),
        )?,
        attribute(
            ID_MESSAGE_DIGEST,
            &OctetString::new(Sha512::digest(document).to_vec())?,
        )?,
        attribute(ID_AA_SIGNING_CERTIFICATE_V2, &signing_cert)?,
    ])?;
    let signature = sign(key, &attrs.to_der()?)?;

    let signer = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: cert.tbs_certificate.issuer.clone(),
            serial_number: cert.tbs_certificate.serial_number.clone(),
        }),
        digest_alg: sha512.clone(),
        signed_attrs: Some(attrs),
        signature_algorithm: ml_dsa_65(),
        signature: OctetString::new(signature)?,
        unsigned_attrs: None,
    };

    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![sha512])?,
        // Detached: the document is not embedded.
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: ID_DATA,
            econtent: None,
        },
        certificates: Some(CertificateSet(SetOfVec::try_from(vec![
            cms::cert::CertificateChoices::Certificate(cert.clone()),
        ])?)),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![signer])?),
    };

    ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::encode_from(&signed_data)?,
    }
    .to_der()
}
