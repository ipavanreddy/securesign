/**
 * SetuSign end-to-end demo — runs the whole signing pipeline on a laptop with
 * NO hardware, using the software token in place of the dongle.
 *
 *     npm run demo
 *
 * It: builds a sample PDF, signs it through the DocumentSigner (hash → PIN →
 * on-token sign → detached CMS), verifies the raw signature with the DSC's
 * public key, writes the artefacts to out/, and — if openssl is present —
 * independently verifies the CMS container.
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  DocumentSigner,
  SoftHsmToken,
  TokenPinError,
  cmsToPem,
  sha256,
} from "../core/index.js";
import { DEMO_PIN, DEMO_TOKEN_DIR, ensureDemoToken } from "./keygen.js";
import { makeSamplePdf } from "./sample-pdf.js";

const OUT = join(process.cwd(), "out");

function rule(title: string): void {
  console.log(`\n\x1b[36m── ${title} ${"─".repeat(Math.max(0, 58 - title.length))}\x1b[0m`);
}

async function main(): Promise<void> {
  mkdirSync(OUT, { recursive: true });
  ensureDemoToken();
  const token = SoftHsmToken.load(DEMO_TOKEN_DIR);

  console.log("\x1b[1mSetuSign — DSC signing pipeline (software-token demo)\x1b[0m");
  console.log(`Token: ${token.label}`);

  // Build a document to sign.
  const pdf = makeSamplePdf("SetuSign — Sample Signed Agreement", [
    "This one-page agreement is signed by the SetuSign reference pipeline.",
    "The document hash is computed on the device; only the hash reaches the",
    "token. The private key never leaves the secure element.",
    "",
    "Challenge: SecureSign Innovation Challenge (RTIH / APTS / NIC).",
  ]);
  const pdfPath = join(OUT, "sample-agreement.pdf");
  writeFileSync(pdfPath, pdf);
  console.log(`Document: ${pdfPath} (${pdf.length} bytes)`);

  // --- 1 · two-factor: a wrong PIN is rejected -----------------------------
  rule("1 · PIN is enforced (two-factor)");
  try {
    await token.login("000000");
  } catch (e) {
    if (e instanceof TokenPinError) {
      console.log(`  ✔ wrong PIN rejected — ${e.triesRemaining} tries remaining`);
    } else throw e;
  }

  // --- 2 · sign ------------------------------------------------------------
  rule("2 · Sign the document");
  const signer = new DocumentSigner(token);
  const result = await signer.sign({
    documentName: "sample-agreement.pdf",
    content: pdf,
    pin: DEMO_PIN,
  });
  console.log(`  ✔ signed at ${result.signedAt.toISOString()}`);
  console.log(`  algorithm    : ${result.algorithm}`);
  console.log(`  raw signature: ${result.rawSignature.length} bytes`);
  console.log(`  CMS (p7s)    : ${result.cms.length} bytes`);

  // --- 3 · certificate details --------------------------------------------
  rule("3 · Signing certificate (DSC)");
  const cert = await token.getCertificate();
  console.log(`  subject : ${cert.subject}`);
  console.log(`  issuer  : ${cert.issuer}`);
  console.log(`  serial  : ${cert.serialNumber}`);
  console.log(`  valid   : ${cert.notBefore.toISOString()} … ${cert.notAfter.toISOString()}`);

  // --- 4 · verify the raw signature against the DSC public key -------------
  rule("4 · Verify (primitive: raw signature vs DSC public key)");
  const digest = sha256(pdf);
  const rawOk = signer.verify(digest, result);
  console.log(`  document SHA-256 : ${digest.toString("hex")}`);
  console.log(`  raw signature    : ${rawOk ? "\x1b[32mVALID ✔\x1b[0m" : "\x1b[31mINVALID ✗\x1b[0m"}`);

  // --- write artefacts -----------------------------------------------------
  const p7sPath = join(OUT, "sample-agreement.pdf.p7s");
  writeFileSync(p7sPath, result.cms);
  writeFileSync(join(OUT, "sample-agreement.cms.pem"), cmsToPem(result.cms));
  writeFileSync(join(OUT, "signing-cert.pem"), result.certificatePem);

  // --- 5 · independent CMS verification via openssl ------------------------
  rule("5 · Verify (container: detached CMS via openssl)");
  try {
    const out = execFileSync(
      "openssl",
      ["smime", "-verify", "-binary", "-inform", "DER", "-in", p7sPath,
       "-content", pdfPath, "-noverify", "-out", "/dev/null"],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    // openssl writes "Verification successful" to stderr; exit 0 is the proof.
    const stderr = (out as unknown as { stderr?: string })?.stderr;
    console.log(`  \x1b[32m${(stderr || out || "").trim() || "Verification successful (openssl exit 0)"}\x1b[0m`);
  } catch (e: any) {
    const msg = (e.stderr || e.stdout || String(e)).toString().trim();
    console.log(`  ${msg.includes("success") ? "\x1b[32m" : "\x1b[33m"}${msg}\x1b[0m`);
  }

  rule("Artefacts");
  console.log(`  ${p7sPath}`);
  console.log(`  ${join(OUT, "sample-agreement.cms.pem")}`);
  console.log(`  ${join(OUT, "signing-cert.pem")}`);
  console.log("\nInspect the CMS:  openssl pkcs7 -inform DER -in out/sample-agreement.pdf.p7s -print -noout\n");
}

main().catch((e) => {
  console.error("\x1b[31mDemo failed:\x1b[0m", e);
  process.exit(1);
});
