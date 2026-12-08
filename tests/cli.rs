//! End-to-end tests: run the real binary the same way a user would.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_pq-seal");

/// Fresh, empty working directory per test (removed on drop).
struct WorkDir(PathBuf);

impl WorkDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pq-seal-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        WorkDir(dir)
    }

    fn path(&self, file: &str) -> PathBuf {
        self.0.join(file)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .args(args)
            .current_dir(&self.0)
            .output()
            .unwrap()
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn sealed_document(w: &WorkDir, content: &[u8]) {
    fs::write(w.path("doc.pdf"), content).unwrap();
    assert!(w.run(&["keygen"]).status.success());
    assert!(w.run(&["seal", "doc.pdf"]).status.success());
}

#[test]
fn seal_and_verify_roundtrip() {
    let w = WorkDir::new("roundtrip");
    sealed_document(&w, b"%PDF-1.7 sample");

    let out = w.run(&["verify", "doc.pdf"]);
    assert!(out.status.success(), "{}", stdout(&out));
    assert!(stdout(&out).contains("VALID SEAL (ML-DSA-65)"));
}

#[test]
fn large_document_is_fully_covered() {
    // Several MB, so the whole file (not just a first buffer) has to be signed.
    let w = WorkDir::new("large");
    let mut content: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
    sealed_document(&w, &content);
    assert!(w.run(&["verify", "doc.pdf"]).status.success());

    // Flip the very last byte: verification must fail.
    *content.last_mut().unwrap() ^= 1;
    fs::write(w.path("doc.pdf"), &content).unwrap();
    assert!(!w.run(&["verify", "doc.pdf"]).status.success());
}

#[test]
fn tampered_document_is_rejected() {
    let w = WorkDir::new("tampered");
    sealed_document(&w, b"%PDF-1.7 pay 100");
    fs::write(w.path("doc.pdf"), b"%PDF-1.7 pay 900").unwrap();

    let out = w.run(&["verify", "doc.pdf"]);
    assert!(!out.status.success());
    assert!(stdout(&out).contains("modified after it was sealed"));
}

#[test]
fn seal_from_another_key_is_rejected() {
    let w = WorkDir::new("impostor");
    sealed_document(&w, b"%PDF-1.7 sample");

    // Someone else seals the same document with their own key...
    let other = WorkDir::new("impostor-other");
    sealed_document(&other, b"%PDF-1.7 sample");
    fs::copy(other.path("doc.pdf.p7s"), w.path("doc.pdf.p7s")).unwrap();

    // ...and it must not pass as the platform's seal.
    let out = w.run(&["verify", "doc.pdf"]);
    assert!(!out.status.success());
    assert!(stdout(&out).contains("not made with the trusted platform key"));
}

#[test]
fn keygen_refuses_to_overwrite_a_key() {
    let w = WorkDir::new("overwrite");
    assert!(w.run(&["keygen"]).status.success());
    let key_before = fs::read(w.path("platform-pq.key")).unwrap();

    assert!(!w.run(&["keygen"]).status.success());
    assert_eq!(key_before, fs::read(w.path("platform-pq.key")).unwrap());
}

#[test]
fn bundled_example_verifies() {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let out = Command::new(BIN)
        .args([
            "verify",
            "sample-agreement.pdf",
            "--cert",
            "platform-pq.crt",
        ])
        .current_dir(examples)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stdout(&out));
}
