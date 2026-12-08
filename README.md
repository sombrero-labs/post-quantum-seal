# Post-quantum seal

**Sealed today. Trustworthy in 2035.**

A proof of concept that adds a quantum-resistant seal to any document, using **ML-DSA-65**
(NIST FIPS 204), *without modifying the document*. Anyone can verify it with stock OpenSSL or
right in the browser.

**[Try it in your browser →](https://sombrero-labs.github.io/post-quantum-seal/)**
Verify the example, tamper with one byte, or seal your own file.

> Proof of concept, not production software. See [Limitations](#limitations).

## Why

Almost every digital signature in use today (RSA, ECDSA) could be forged by a large enough
quantum computer. NIST has already set the migration timeline
([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd)): quantum-vulnerable algorithms are
**deprecated after 2030 and disallowed after 2035**.

Contracts and other signed documents often need to stay trustworthy for longer than that. The
replacement already exists: in August 2024 NIST published **ML-DSA** (FIPS 204), a lattice-based
signature scheme designed to resist quantum attacks.

This project explores a practical question: *can we start sealing documents with post-quantum
signatures today, with standard tools?* Short answer: yes, with a few caveats.

## Verify the example yourself

You only need **OpenSSL 3.5 or newer** (`openssl version`). No need for this project, and no need
to trust us:

```bash
cd examples
openssl cms -verify -binary -inform DER \
    -in sample-agreement.pdf.p7s -content sample-agreement.pdf \
    -CAfile platform-pq.crt -purpose any -out /dev/null
# → CMS Verification successful
```

Change a single byte of `sample-agreement.pdf` and run it again: verification fails.

The private key used to seal the example was destroyed right after use. Not even we can make
another valid seal for that certificate.

## How it works

```
sample-agreement.pdf        ← untouched: any signatures it already has stay valid
sample-agreement.pdf.p7s    ← the post-quantum seal over the exact bytes of the file
platform-pq.crt             ← the issuer's public certificate, used to verify the seal
```

The seal is a standard **detached CMS SignedData** structure:

| | |
|---|---|
| Signature | ML-DSA-65 (FIPS 204, NIST security category 3) |
| Digest | SHA-512 ([RFC 9882](https://www.rfc-editor.org/rfc/rfc9882): ML-DSA in CMS) |
| Signed attributes | `content-type`, `message-digest`, `signing-time`, `signing-certificate-v2` (CAdES) |
| Encoding | DER |

Because it follows the standards, the format isn't tied to this tool: seals made with the
OpenSSL command line, the CLI and the web page all verify interchangeably.

### Why not sign inside the PDF?

That was our first attempt, and technically it works: an ML-DSA signature embedded in the PDF
(PAdES) verifies with OpenSSL and other libraries. But **today's PDF readers don't recognize
ML-DSA yet and show the signature as invalid**. A red ❌ on a contract is not acceptable for end
users, so the seal lives next to the file. The document stays exactly as it was, including any
signatures it already carries.

## Web page

The [web page](https://sombrero-labs.github.io/post-quantum-seal/) runs entirely in your browser:

- **Verify** a file against its `.p7s`, or try the bundled example and tamper with one byte.
- **Seal** any file with a one-time key: the browser generates an ML-DSA-65 key from
  `crypto.getRandomValues`, issues a self-signed certificate, seals, and discards the key. You
  download the `.p7s` and the `.crt`, and both verify with `openssl cms -verify` and with the CLI.

The issuer name of browser keys is fixed ("pq-seal demo · browser key xxxx-xxxx"), so the demo
can't be used to make seals that appear to come from a real organization.

**Who issued a seal is decided by the verifier, never by the seal.** The page trusts the example
certificate by default and lets you load another one. If a seal was made with a different key
but is intact with the certificate it carries, the page shows an amber "issuer not confirmed"
with the claimed name, and asks for the issuer's `.crt`. It never turns green until that
certificate is loaded: anyone can put any name in a certificate.

The page is a second, **independent implementation** in pure Rust (RustCrypto's `cms` and
`ml-dsa` crates) compiled to WebAssembly. It shares no cryptographic code with the CLI, which
uses OpenSSL. The test suite checks that they agree in both directions: the web verifies seals
made by OpenSSL, and OpenSSL verifies seals made by the web.

## Command line

```bash
cargo build --release      # builds OpenSSL 3.x from source (vendored): no system OpenSSL needed
cp target/release/pq-seal ~/.local/bin/

pq-seal keygen             # → platform-pq.key (private, mode 600) + platform-pq.crt
pq-seal seal contract.pdf  # → contract.pdf.p7s
pq-seal verify contract.pdf
```

```
$ pq-seal verify contract.pdf
Document: contract.pdf
Seal:     contract.pdf.p7s
Signer:   CN=PQ Seal - Proof of Concept, O=Proof of Concept
RESULT:   VALID SEAL (ML-DSA-65)
```

`verify` exits with 0 when the seal is valid and 1 otherwise, with the reason: the document was
modified after sealing, or the seal wasn't made with the trusted key.

## Development

```bash
cargo test --workspace                  # CLI end-to-end tests + web tests
cargo clippy --workspace --all-targets
cargo fmt

# Web page
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --locked --version <wasm-bindgen version in Cargo.lock>
./web/build.sh                          # → web/dist
python3 -m http.server -d web/dist 8000 # open http://localhost:8000
```

| Path | |
|---|---|
| `src/main.rs` | CLI (`keygen`, `seal`, `verify`) on OpenSSL |
| `tests/cli.rs` | End-to-end tests of the CLI binary |
| `web/src/` | Pure-Rust verifier and browser sealing, compiled to WebAssembly |
| `web/site/` | The web page (HTML, CSS, JavaScript) |
| `web/tests/` | Web tests, including interoperability with OpenSSL |
| `examples/` | Sample PDF, its seal and the public certificate |

Every push to `main` runs the tests and publishes the web page to GitHub Pages.

## Lessons learned

- **The cryptography is ready; the ecosystem is catching up.** OpenSSL 3.5+ and the main crypto
  libraries implement ML-DSA. PDF readers and certificate authorities don't support it yet.
- **ML-DSA has no default digest in CMS.** OpenSSL's high-level `CMS_sign()` fails with
  `no default digest`, so the signer has to be added explicitly with SHA-512
  (`CMS_add1_signer`). The Rust `openssl` crate doesn't expose it, so the CLI calls it through
  FFI.
- **A certificate inside a seal is a claim, not proof.** It lets you check that the file is
  intact, but not who sealed it. Identity has to come from a certificate the verifier already
  trusts.
- **Signatures and certificates are bigger.** An ML-DSA-65 signature is 3,309 bytes, compared
  with 256 for RSA-2048, and the whole seal is about 9.5 KB. Irrelevant for documents; it does
  matter for high-volume protocols.

## Limitations

This is a proof of concept. Before any real use:

- **Self-signed certificates.** There is no PKI behind them: trust comes from distributing the
  `.crt` out of band. Certificate authorities don't issue ML-DSA certificates yet.
- **No legal standing.** The seal is technical evidence of integrity and origin. It doesn't
  replace a legally recognized electronic signature.
- **Key stored in a file.** A real deployment should keep the key in an HSM or a KMS with ML-DSA
  support.
- **`signing-time` is claimed, not proven.** It is the sealer's clock. A seal proves *who*;
  proving *when* needs a timestamp over the `.p7s`, from a trusted RFC 3161 timestamp authority
  or from [OpenTimestamps](https://opentimestamps.org/). The two approaches complement each
  other.
- **Seal the final version.** The seal covers every byte, so any later change to the file
  (including adding signatures or timestamps to the PDF) invalidates it.

## License

[MIT](LICENSE) © 2026 Sombrero Labs

---

## En español

**Sellado hoy. Confiable en 2035.**

El NIST definió que RSA y ECC, la base de casi todas las firmas digitales actuales, quedan
obsoletos en 2030 y prohibidos en 2035, porque un computador cuántico podría falsificarlos.
Esta prueba de concepto agrega a cualquier documento un sello con **ML-DSA**, el estándar de
firma post-cuántica del NIST, **sin modificar el documento**: el sello va en un archivo `.p7s`
aparte, así que las firmas que el PDF ya tenga siguen intactas.

**[Pruébalo en tu navegador →](https://sombrero-labs.github.io/post-quantum-seal/)** Verifica
el ejemplo y altera un byte, o sella tu propio archivo con una clave de un solo uso que tu
navegador genera y descarta. También puedes verificarlo con OpenSSL 3.5+ (ver
[Verify the example yourself](#verify-the-example-yourself)).

¿Por qué en un archivo aparte? Porque los lectores de PDF todavía no reconocen ML-DSA y
mostrarían la firma como inválida. Es una prueba de concepto: no tiene valor legal ni reemplaza
una firma digital certificada. Las limitaciones completas están en [Limitations](#limitations).
