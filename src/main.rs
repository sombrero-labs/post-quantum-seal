//! Proof of concept: post-quantum seal (ML-DSA-65, FIPS 204) for PDF documents.
//!
//! The seal is a detached CMS signature (RFC 5652 + RFC 9882) over the exact bytes of the PDF,
//! stored next to it as `<document>.p7s`. The PDF itself is never modified: its existing
//! signatures (e.g. PAdES with RSA) stay untouched and viewers like Adobe show nothing unusual.
//!
//! Anyone can verify a seal with OpenSSL 3.5+:
//!   openssl cms -verify -binary -inform DER -in doc.pdf.p7s -content doc.pdf \
//!       -CAfile platform-pq.crt -purpose any -out /dev/null

use std::ffi::CString;
use std::fs;
use std::os::raw::{c_int, c_uint, c_void};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::ptr;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use foreign_types::ForeignType;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::cms::{CMSOptions, CmsContentInfo};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use openssl::x509::extension::{BasicConstraints, KeyUsage};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509, X509Builder, X509NameBuilder};
use openssl_sys as ffi;

/// Signature algorithm. ML-DSA-65 is NIST security category 3 (roughly AES-192).
const ALGORITHM: &str = "ML-DSA-65";

#[derive(Parser)]
#[command(version, about = "Post-quantum seal (ML-DSA-65) for PDF documents")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate the platform's ML-DSA-65 key and a self-signed certificate
    Keygen {
        /// Output prefix: writes <prefix>.key (private) and <prefix>.crt (public)
        #[arg(default_value = "platform-pq")]
        prefix: String,
        /// Common Name (CN) for the certificate
        #[arg(long, default_value = "PQ Seal - Proof of Concept")]
        name: String,
    },
    /// Seal a document: writes <document>.p7s
    Seal {
        document: PathBuf,
        #[arg(long, default_value = "platform-pq.key")]
        key: PathBuf,
        #[arg(long, default_value = "platform-pq.crt")]
        cert: PathBuf,
    },
    /// Verify <document>.p7s against the document and the platform certificate
    Verify {
        document: PathBuf,
        #[arg(long, default_value = "platform-pq.crt")]
        cert: PathBuf,
    },
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Keygen { prefix, name } => keygen(&prefix, &name),
        Command::Seal {
            document,
            key,
            cert,
        } => seal(&document, &key, &cert),
        Command::Verify { document, cert } => verify(&document, &cert),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn seal_path(document: &Path) -> PathBuf {
    let mut s = document.as_os_str().to_owned();
    s.push(".p7s");
    PathBuf::from(s)
}

// ---------------------------------------------------------------------------------------------
// keygen
// ---------------------------------------------------------------------------------------------

fn keygen(prefix: &str, name: &str) -> Result<()> {
    let key_path = format!("{prefix}.key");
    let cert_path = format!("{prefix}.crt");
    if Path::new(&key_path).exists() {
        bail!("{key_path} already exists; refusing to overwrite a key");
    }

    let key = generate_ml_dsa()?;
    let cert = self_signed_cert(&key, name)?;

    fs::write(&key_path, key.private_key_to_pem_pkcs8()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
    }
    fs::write(&cert_path, cert.to_pem()?)?;

    println!("{ALGORITHM} private key: {key_path}  (keep secret)");
    println!("Public certificate:    {cert_path}  (share it for verification)");
    Ok(())
}

/// The `openssl` crate has no ML-DSA constructor yet, so the context is created by name.
fn generate_ml_dsa() -> Result<PKey<Private>> {
    let alg = CString::new(ALGORITHM)?;
    // SAFETY: valid NUL-terminated name; ownership of the returned context moves into PkeyCtx.
    let mut ctx = unsafe {
        let raw = ffi::EVP_PKEY_CTX_new_from_name(ptr::null_mut(), alg.as_ptr(), ptr::null());
        if raw.is_null() {
            bail!("OpenSSL does not support {ALGORITHM} (3.5+ required)");
        }
        PkeyCtx::<()>::from_ptr(raw)
    };
    ctx.keygen_init()?;
    Ok(ctx.keygen()?)
}

fn self_signed_cert(key: &PKey<Private>, name: &str) -> Result<X509> {
    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_text("CN", name)?;
    subject.append_entry_by_text("O", "Proof of Concept")?;
    let subject = subject.build();

    let mut serial = BigNum::new()?;
    serial.rand(64, MsbOption::MAYBE_ZERO, false)?;

    let mut b = X509Builder::new()?;
    b.set_version(2)?;
    b.set_serial_number(serial.to_asn1_integer()?.as_ref())?;
    b.set_subject_name(&subject)?;
    b.set_issuer_name(&subject)?;
    b.set_pubkey(key)?;
    b.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    b.set_not_after(Asn1Time::days_from_now(5 * 365)?.as_ref())?;
    b.append_extension(BasicConstraints::new().critical().build()?)?;
    b.append_extension(
        KeyUsage::new()
            .critical()
            .digital_signature()
            .non_repudiation()
            .build()?,
    )?;
    // ML-DSA signs the whole message ("pure" mode) with no external digest.
    b.sign(key, MessageDigest::null())?;
    Ok(b.build())
}

// ---------------------------------------------------------------------------------------------
// seal
// ---------------------------------------------------------------------------------------------

// OpenSSL functions not declared by `openssl-sys`. Plain CMS_sign() picks the algorithm's
// default digest, and ML-DSA has none for CMS ("no default digest"), so the signer has to be
// added explicitly with SHA-512.
unsafe extern "C" {
    fn CMS_add1_signer(
        cms: *mut ffi::CMS_ContentInfo,
        signer: *mut ffi::X509,
        pk: *mut ffi::EVP_PKEY,
        md: *const ffi::EVP_MD,
        flags: c_uint,
    ) -> *mut c_void;
    fn CMS_final(
        cms: *mut ffi::CMS_ContentInfo,
        data: *mut ffi::BIO,
        dcont: *mut ffi::BIO,
        flags: c_uint,
    ) -> c_int;
    fn BIO_free(bio: *mut ffi::BIO) -> c_int;
}

/// Adds the signing-certificate-v2 signed attribute (CAdES), binding the signature to THIS cert.
const CMS_CADES: c_uint = 0x100000;

fn seal(document: &Path, key_path: &Path, cert_path: &Path) -> Result<()> {
    let data = fs::read(document).with_context(|| format!("reading {}", document.display()))?;
    let key = PKey::private_key_from_pem(&fs::read(key_path)?)
        .with_context(|| format!("reading key {}", key_path.display()))?;
    let cert = X509::from_pem(&fs::read(cert_path)?)
        .with_context(|| format!("reading certificate {}", cert_path.display()))?;
    if !cert.public_key()?.public_eq(&key) {
        bail!("private key does not match the certificate");
    }

    let der = sign_cms(&data, &key, &cert)?;
    let out = seal_path(document);
    fs::write(&out, &der)?;
    println!(
        "{ALGORITHM} seal written: {} ({} bytes)",
        out.display(),
        der.len()
    );
    Ok(())
}

fn openssl_err(call: &str) -> anyhow::Error {
    anyhow!("{call} failed: {}", ErrorStack::get())
}

/// Detached CMS SignedData, DER encoded, SHA-512 digest (RFC 9882), with signing-certificate-v2.
fn sign_cms(data: &[u8], key: &PKey<Private>, cert: &X509) -> Result<Vec<u8>> {
    let flags = (ffi::CMS_BINARY | ffi::CMS_DETACHED | ffi::CMS_PARTIAL) as c_uint;
    // SAFETY: every raw pointer comes from a live owned wrapper or is checked for null; the CMS
    // structure is owned by `cms` (freed on drop) and the BIO is freed right after use.
    unsafe {
        let raw = ffi::CMS_sign(
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            flags,
        );
        if raw.is_null() {
            return Err(openssl_err("CMS_sign"));
        }
        let cms = CmsContentInfo::from_ptr(raw);

        let signer_flags = ffi::CMS_BINARY as c_uint | CMS_CADES;
        if CMS_add1_signer(
            cms.as_ptr(),
            cert.as_ptr(),
            key.as_ptr(),
            ffi::EVP_sha512(),
            signer_flags,
        )
        .is_null()
        {
            return Err(openssl_err("CMS_add1_signer"));
        }

        let len = c_int::try_from(data.len()).context("document too large")?;
        let bio = ffi::BIO_new_mem_buf(data.as_ptr() as *const c_void, len);
        if bio.is_null() {
            return Err(openssl_err("BIO_new_mem_buf"));
        }
        let ok = CMS_final(cms.as_ptr(), bio, ptr::null_mut(), flags);
        BIO_free(bio);
        if ok != 1 {
            return Err(openssl_err("CMS_final"));
        }

        Ok(cms.to_der()?)
    }
}

// ---------------------------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------------------------

fn verify(document: &Path, cert_path: &Path) -> Result<()> {
    let p7s = seal_path(document);
    let data = fs::read(document).with_context(|| format!("reading {}", document.display()))?;
    let der = fs::read(&p7s).with_context(|| format!("reading {}", p7s.display()))?;
    let cert = X509::from_pem(&fs::read(cert_path)?)
        .with_context(|| format!("reading certificate {}", cert_path.display()))?;

    // The platform certificate is the only trust anchor: a seal made with any other key
    // does not chain to it and is rejected.
    let mut store = X509StoreBuilder::new()?;
    store.add_cert(cert.clone())?;
    let store = store.build();

    let mut cms =
        CmsContentInfo::from_der(&der).context("the .p7s is not a valid CMS structure")?;
    let result = cms.verify(None, Some(&store), Some(&data), None, CMSOptions::BINARY);

    println!("Document: {}", document.display());
    println!("Seal:     {}", p7s.display());
    match result {
        Ok(()) => {
            println!("Signer:   {}", readable_name(&cert));
            println!("RESULT:   VALID SEAL ({ALGORITHM})");
            Ok(())
        }
        Err(e) => {
            let detail = e.to_string();
            let reason = if detail.contains("content verify error") {
                "the document was modified after it was sealed"
            } else if detail.contains("certificate verify error") {
                "the seal was not made with the trusted platform key"
            } else {
                "the seal could not be verified"
            };
            println!("RESULT:   INVALID SEAL ({reason})");
            Err(anyhow!("{detail}"))
        }
    }
}

fn readable_name(cert: &X509) -> String {
    cert.subject_name()
        .entries()
        .filter_map(|e| {
            let field = e.object().nid().short_name().ok()?;
            let value = e.data().to_string().ok()?;
            Some(format!("{field}={value}"))
        })
        .collect::<Vec<_>>()
        .join(", ")
}
