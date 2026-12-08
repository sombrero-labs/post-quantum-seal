import init, { certificate_name, seal_with_ephemeral_key, verify } from "./pkg/pq_seal_web.js";

const EXAMPLE = {
  document: "examples/sample-agreement.pdf",
  seal: "examples/sample-agreement.pdf.p7s",
  cert: "examples/platform-pq.crt",
};

const TEXT = {
  en: {
    pageTitle: "Sealed today. Trustworthy in 2035. · pq-seal",
    title: "Sealed today. Trustworthy in 2035.",
    lede: "Seal documents with post-quantum cryptography, or verify their seals.",
    tabVerify: "Verify", tabSeal: "Seal",
    docTitle: "Document", docHint: "Drop the PDF here or click",
    sealTitle: "Seal (.p7s)", sealHint: "Drop the .p7s here or click",
    issuerCert: "Issuer certificate:", otherIssuer: "Issued by someone else? Load their .crt",
    tryExample: "Try the example", tamper: "Tamper with one byte", reset: "Reset",
    signer: "Issued by", time: "Signing time (claimed)",
    docToSeal: "Document to seal", docToSealHint: "Drop any file here or click",
    ephemeralNote: "Your browser creates a one-time ML-DSA-65 key, seals, and discards it.",
    sealButton: "Seal document",
    sealedTitle: "Document sealed",
    sealedMessage: "The key was discarded: no one can seal again with it, not even you.",
    verifyNow: "Verify it now →", downloadSeal: "Download seal (.p7s)", downloadCert: "Download certificate (.crt)",
    unconfirmed: "unconfirmed",
    shareNote: "To let others verify it, share all three: the document, the seal (.p7s) and the certificate (.crt).",
    loadIssuer: "Load the issuer's .crt",
    local: "Runs locally in your browser (Rust → WebAssembly).",
    source: "Source code",
    cli: "Prefer the terminal?", cliHint: "With OpenSSL 3.5 or newer:",
    tampered: (n) => `byte ${n} modified`,
    status: {
      valid: "Valid seal",
      modified: "Document modified",
      unknown_issuer: "Issuer not confirmed",
      untrusted: "Seal not trusted",
      malformed: "Cannot verify",
    },
    messages: {
      valid: "The document is exactly the one that was sealed, by the issuer shown above.",
      modified: "The seal is authentic, but this document was modified after it was sealed.",
      unknown_issuer: (claimed) =>
        `The document is intact, but it was sealed by «${claimed}», not by the issuer shown above. Load their .crt to confirm.`,
      impersonation: (claimed) =>
        `It claims to come from «${claimed}», but was NOT sealed with the «${claimed}» certificate above. Anyone can use a name: don't trust it without the real certificate.`,
      untrusted: "This seal was not issued with the certificate shown above, or it was forged or corrupted.",
    },
    sealError: "Could not seal the document.",
    loadError: "Could not load the WebAssembly module.",
  },
  es: {
    pageTitle: "Sellado hoy. Confiable en 2035. · pq-seal",
    title: "Sellado hoy. Confiable en 2035.",
    lede: "Sella documentos con criptografía post-cuántica, o verifica sus sellos.",
    tabVerify: "Verificar", tabSeal: "Sellar",
    docTitle: "Documento", docHint: "Arrastra el PDF aquí o haz clic",
    sealTitle: "Sello (.p7s)", sealHint: "Arrastra el .p7s aquí o haz clic",
    issuerCert: "Certificado del emisor:", otherIssuer: "¿Lo emitió otro? Carga su .crt",
    tryExample: "Probar con el ejemplo", tamper: "Alterar un byte", reset: "Reiniciar",
    signer: "Emitido por", time: "Hora de sellado (declarada)",
    docToSeal: "Documento a sellar", docToSealHint: "Arrastra cualquier archivo aquí o haz clic",
    ephemeralNote: "Tu navegador crea una clave ML-DSA-65 de un solo uso, sella y la descarta.",
    sealButton: "Sellar documento",
    sealedTitle: "Documento sellado",
    sealedMessage: "La clave se descartó: nadie puede volver a sellar con ella, ni siquiera tú.",
    verifyNow: "Verificarlo ahora →", downloadSeal: "Descargar sello (.p7s)", downloadCert: "Descargar certificado (.crt)",
    unconfirmed: "sin confirmar",
    shareNote: "Para que otros lo verifiquen, comparte los tres: el documento, el sello (.p7s) y el certificado (.crt).",
    loadIssuer: "Cargar el .crt del emisor",
    local: "Funciona localmente en tu navegador (Rust → WebAssembly).",
    source: "Código fuente",
    cli: "¿Prefieres la terminal?", cliHint: "Con OpenSSL 3.5 o superior:",
    tampered: (n) => `byte ${n} alterado`,
    status: {
      valid: "Sello válido",
      modified: "Documento modificado",
      unknown_issuer: "Emisor no confirmado",
      untrusted: "Sello no confiable",
      malformed: "No se puede verificar",
    },
    messages: {
      valid: "El documento es exactamente el que selló el emisor indicado arriba.",
      modified: "El sello es auténtico, pero este documento se modificó después de sellarlo.",
      unknown_issuer: (claimed) =>
        `El documento está intacto, pero lo selló «${claimed}», no el emisor indicado arriba. Carga su .crt para confirmarlo.`,
      impersonation: (claimed) =>
        `Dice venir de «${claimed}», pero NO se selló con el certificado de «${claimed}» de arriba. Cualquiera puede usar un nombre: no confíes sin el certificado real.`,
      untrusted: "Este sello no fue emitido con el certificado indicado arriba, o fue falsificado o está corrupto.",
    },
    sealError: "No se pudo sellar el documento.",
    loadError: "No se pudo cargar el módulo WebAssembly.",
  },
};

// --- state ----------------------------------------------------------------------------------

const files = { document: null, seal: null, cert: null }; // verify tab; { name, bytes }; cert null = default
let defaultCert = null;
let toSeal = null; // seal tab: { name, bytes }
let sealed = null; // last seal made: { document, seal, cert, issuer, time, hash }
let tab = "verify";
let lang = localStorage.getItem("lang") || (navigator.language.startsWith("es") ? "es" : "en");
let lastVerdict = null;
const t = () => TEXT[lang];
const $ = (sel) => document.querySelector(sel);
const shortHash = (h) => `${h.slice(0, 24)}…${h.slice(-24)}`;
const formatTime = (iso) => (iso ? new Date(iso).toLocaleString(lang) : "—");

// --- rendering ------------------------------------------------------------------------------

function applyLanguage() {
  document.documentElement.lang = lang;
  document.title = t().pageTitle;
  for (const el of document.querySelectorAll("[data-i18n]")) {
    const value = t()[el.dataset.i18n];
    if (typeof value === "string") el.textContent = value;
  }
  for (const b of document.querySelectorAll("[data-lang]")) {
    b.setAttribute("aria-pressed", String(b.dataset.lang === lang));
  }
  renderInputs();
  if (lastVerdict) renderVerdict(lastVerdict);
  if (sealed) renderSealed();
}

function renderTabs() {
  for (const name of ["verify", "seal"]) {
    $(`#tab-${name}`).setAttribute("aria-selected", String(tab === name));
    $(`#panel-${name}`).hidden = tab !== name;
  }
}

function renderInputs() {
  const hints = { document: t().docHint, seal: t().sealHint };
  for (const slot of document.querySelectorAll(".slot[data-slot]")) {
    const file = files[slot.dataset.slot];
    slot.querySelector(".slot-file").textContent = file ? file.name : hints[slot.dataset.slot];
    slot.classList.toggle("filled", Boolean(file));
  }
  const cert = files.cert ?? defaultCert;
  // Show who the certificate belongs to (its CN), not a file name.
  $("#cert-name").textContent = cert ? (certificate_name(cert.bytes) ?? cert.name) : "…";

  const sealSlot = $("#seal-doc-slot");
  sealSlot.querySelector(".slot-file").textContent = toSeal ? toSeal.name : t().docToSealHint;
  sealSlot.classList.toggle("filled", Boolean(toSeal));
  $("#seal-button").disabled = !toSeal;
}

function renderVerdict(v) {
  const box = $("#result");
  box.className = `result ${v.status}`;
  $("#verdict-title").textContent = t().status[v.status];
  let message = t().messages[v.status] ?? v.message; // malformed: verifier detail, in English
  if (v.status === "unknown_issuer") {
    const trusted = $("#cert-name").textContent;
    message = (v.sealIssuer === trusted ? t().messages.impersonation : message)(v.sealIssuer);
  }
  $("#verdict-message").textContent = message;
  $("#load-issuer").hidden = v.status !== "unknown_issuer";
  // Only name an issuer that the verification actually established.
  $("#r-signer").textContent =
    v.status === "valid" || v.status === "modified"
      ? v.signer || "—"
      : v.status === "unknown_issuer"
        ? `${v.sealIssuer} (${t().unconfirmed})`
        : "—";
  $("#r-time").textContent = formatTime(v.signingTime);
  $("#r-hash").textContent = shortHash(v.hash);
  $("#r-hash").title = v.hash;
  box.hidden = false;
}

function renderSealed() {
  $("#s-issuer").textContent = sealed.issuer;
  $("#s-time").textContent = formatTime(sealed.time);
  $("#s-hash").textContent = shortHash(sealed.hash);
  $("#s-hash").title = sealed.hash;
  $("#seal-result").hidden = false;
}

// --- verify ---------------------------------------------------------------------------------

function runVerify() {
  const cert = files.cert ?? defaultCert;
  const ready = Boolean(files.document && files.seal && cert);
  $("#tamper").disabled = !ready;
  if (!ready) {
    $("#result").hidden = true;
    lastVerdict = null;
    return null;
  }
  const v = verify(files.document.bytes, files.seal.bytes, cert.bytes);
  lastVerdict = {
    status: v.status,
    message: v.message,
    signer: v.signer,
    sealIssuer: v.seal_issuer,
    signingTime: v.signing_time,
    hash: v.document_sha512,
  };
  v.free();
  renderVerdict(lastVerdict);
  return lastVerdict;
}

// --- seal -----------------------------------------------------------------------------------

function sealDocument() {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  let out;
  try {
    out = seal_with_ephemeral_key(toSeal.bytes, seed, Date.now() / 1000);
  } catch (e) {
    console.error(e);
    alert(`${t().sealError}\n${e}`);
    return;
  } finally {
    seed.fill(0);
  }
  const cert = { name: "issuer.crt", bytes: new TextEncoder().encode(out.certificate_pem) };
  const seal = { name: `${toSeal.name}.p7s`, bytes: out.seal };
  const issuer = out.issuer;
  out.free();

  // Read back what was sealed, so the panel shows exactly what a verifier will see.
  const v = verify(toSeal.bytes, seal.bytes, cert.bytes);
  sealed = { document: toSeal, seal, cert, issuer, time: v.signing_time, hash: v.document_sha512 };
  v.free();

  const fingerprint = issuer.split(" ").pop();
  setDownload("#download-seal", seal.name, seal.bytes, "application/pkcs7-signature");
  setDownload("#download-cert", `pq-seal-demo-${fingerprint}.crt`, cert.bytes, "application/x-pem-file");
  renderSealed();
}

function setDownload(selector, name, bytes, type) {
  const link = $(selector);
  if (link.href) URL.revokeObjectURL(link.href);
  link.href = URL.createObjectURL(new Blob([bytes], { type }));
  link.download = name;
}

// --- files ----------------------------------------------------------------------------------

function slotFor(name) {
  const n = name.toLowerCase();
  if (n.endsWith(".p7s")) return "seal";
  if (/\.(crt|pem|cer|der)$/.test(n)) return "cert";
  return "document";
}

async function readFile(file) {
  return { name: file.name, bytes: new Uint8Array(await file.arrayBuffer()) };
}

async function fetchFile(path) {
  const res = await fetch(path);
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
  return { name: path.split("/").pop(), bytes: new Uint8Array(await res.arrayBuffer()) };
}

function onFileInput(input, handler) {
  input.addEventListener("change", async () => {
    if (input.files[0]) await handler(await readFile(input.files[0]));
    input.value = "";
  });
}

for (const slot of document.querySelectorAll(".slot[data-slot]")) {
  onFileInput(slot.querySelector("input"), (file) => {
    files[slot.dataset.slot] = file;
    renderInputs();
    runVerify();
  });
}
onFileInput($("#cert-input"), (file) => {
  files.cert = file;
  renderInputs();
  runVerify();
});
onFileInput($("#seal-doc-input"), (file) => {
  toSeal = file;
  renderInputs();
});

// Drop anywhere on the page. Verify tab: each file goes to its slot by extension.
// Seal tab: the (first) file is the document to seal.
for (const type of ["dragenter", "dragover"]) {
  document.addEventListener(type, (e) => {
    e.preventDefault();
    $(`#panel-${tab} .drop-target`).classList.add("dragging");
  });
}
for (const type of ["dragleave", "drop"]) {
  document.addEventListener(type, (e) => {
    e.preventDefault();
    for (const el of document.querySelectorAll(".drop-target")) el.classList.remove("dragging");
  });
}
document.addEventListener("drop", async (e) => {
  const dropped = [...e.dataTransfer.files];
  if (!dropped.length) return;
  if (tab === "seal") {
    toSeal = await readFile(dropped[0]);
    renderInputs();
    return;
  }
  for (const file of dropped) files[slotFor(file.name)] = await readFile(file);
  renderInputs();
  runVerify();
});

// --- actions --------------------------------------------------------------------------------

for (const name of ["verify", "seal"]) {
  $(`#tab-${name}`).addEventListener("click", () => {
    tab = name;
    renderTabs();
  });
}

$("#example").addEventListener("click", async () => {
  files.document = await fetchFile(EXAMPLE.document);
  files.seal = await fetchFile(EXAMPLE.seal);
  files.cert = null;
  renderInputs();
  runVerify();
});

$("#tamper").addEventListener("click", () => {
  const bytes = files.document.bytes.slice();
  const pos = Math.floor(Math.random() * bytes.length);
  bytes[pos] ^= 0x01;
  const base = files.document.name.replace(/ \(.*\)$/, "");
  files.document = { name: `${base} (${t().tampered(pos)})`, bytes };
  renderInputs();
  runVerify();
});

$("#reset").addEventListener("click", () => {
  files.document = files.seal = files.cert = null;
  renderInputs();
  runVerify();
});

$("#seal-button").addEventListener("click", sealDocument);
$("#load-issuer").addEventListener("click", () => $("#cert-input").click());

$("#verify-now").addEventListener("click", () => {
  files.document = sealed.document;
  files.seal = sealed.seal;
  files.cert = sealed.cert;
  tab = "verify";
  renderTabs();
  renderInputs();
  runVerify();
});

for (const b of document.querySelectorAll("[data-lang]")) {
  b.addEventListener("click", () => {
    lang = b.dataset.lang;
    localStorage.setItem("lang", lang);
    applyLanguage();
  });
}

// On <user>.github.io/<repo>/, link back to the repository.
if (location.hostname.endsWith(".github.io")) {
  const user = location.hostname.split(".")[0];
  const repo = location.pathname.split("/").filter(Boolean)[0];
  if (repo) {
    $("#repo").href = `https://github.com/${user}/${repo}`;
    $("#repo").hidden = false;
  }
}

// --- start ----------------------------------------------------------------------------------

renderTabs();
try {
  await init();
  defaultCert = await fetchFile(EXAMPLE.cert);
  applyLanguage();
} catch (e) {
  console.error(e);
  $("#result").className = "result malformed";
  $("#verdict-title").textContent = t().loadError;
  $("#verdict-message").textContent = String(e);
  $("#result").hidden = false;
}
