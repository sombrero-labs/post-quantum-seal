# Post-quantum seal

Proof of concept: post-quantum seal (ML-DSA-65, FIPS 204) for any file, as a detached CMS `.p7s`
next to it. CLI on OpenSSL, plus a web page (pure Rust → WebAssembly) that verifies and seals in
the browser. The repository is public: everything in it is public-facing.

## Commands

```bash
cargo build --release                  # vendored OpenSSL, first build is slow
cargo test --workspace                 # CLI end-to-end tests + web tests
cargo clippy --workspace --all-targets
cargo fmt
./web/build.sh                         # web page → web/dist (needs wasm32 target + wasm-bindgen-cli)
openssl cms -verify -binary -inform DER -in examples/sample-agreement.pdf.p7s \
  -content examples/sample-agreement.pdf -CAfile examples/platform-pq.crt -purpose any -out /dev/null
```

## Layout

- `src/main.rs`: CLI (`keygen`, `seal`, `verify`) on OpenSSL. `CMS_add1_signer` is called via
  FFI because ML-DSA has no default CMS digest.
- `tests/cli.rs`: end-to-end tests of the CLI binary.
- `web/src/lib.rs`: pure-Rust verifier (RustCrypto `cms` + `ml-dsa`), independent of OpenSSL.
- `web/src/seal.rs`: browser sealing with a one-time key (seed from `crypto.getRandomValues`).
- `web/site/`: the page. `web/build.sh` builds it; `.github/workflows/pages.yml` publishes it.
- `examples/`: sample PDF, its seal and the public certificate. Its private key no longer exists.

## Rules

- Rust only.
- All code, comments and CLI output in English. The page is bilingual (EN/ES).
- Never sign inside the PDF: readers show ML-DSA signatures as invalid. The seal stays detached.
- Only freshly generated test keys. Never commit `*.key` / `*.p12`, or real certificates or
  documents signed by real certificate authorities.
- Wording: "post-quantum signature/seal", never "quantum encryption".
- Seal format changes must keep `openssl cms -verify` working, and both implementations (CLI and
  web) must keep verifying each other's seals.
- Trust comes from the certificate the verifier chooses, never from the one inside a seal. The
  web never shows a seal as valid without the issuer's certificate.
- Browser keys have a fixed issuer name; visitors can't choose it.
