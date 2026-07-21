/**
 * Provision the demo software token: an RSA-2048 key + a DSC-shaped X.509
 * certificate, written to examples/demo-token/.
 *
 * ⚠  This stands in for what a CCA-licensed CA issues onto a real secure
 *    element. The certificate here is self-signed by a fake "Demo CA" and the
 *    key sits on disk — neither is true of production. It exists only so the
 *    pipeline can run without hardware.
 */
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { join } from "node:path";
import forge from "node-forge";

export const DEMO_TOKEN_DIR = join(process.cwd(), "examples", "demo-token");
export const DEMO_PIN = "123456";

export function generateDemoToken(dir: string = DEMO_TOKEN_DIR): void {
  mkdirSync(dir, { recursive: true });

  // Fast native keygen; import into forge to mint the certificate.
  const { privateKey: pkcs1Pem } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
  });
  const privateKey = forge.pki.privateKeyFromPem(pkcs1Pem);
  const publicKey = forge.pki.setRsaPublicKey(privateKey.n, privateKey.e);

  const cert = forge.pki.createCertificate();
  cert.publicKey = publicKey;
  cert.serialNumber = "0" + forge.util.bytesToHex(forge.random.getBytesSync(8));
  cert.validity.notBefore = new Date(Date.now() - 24 * 3600 * 1000);
  cert.validity.notAfter = new Date(Date.now() + 365 * 24 * 3600 * 1000);

  cert.setSubject([
    { name: "commonName", value: "ANANYA SHARMA" },
    { shortName: "OU", value: "Class 3 Individual" },
    { name: "organizationName", value: "SetuSign Demo Subscriber" },
    { shortName: "ST", value: "Andhra Pradesh" },
    { name: "countryName", value: "IN" },
  ]);
  cert.setIssuer([
    { name: "commonName", value: "SetuSign Demo CA (NOT a licensed CCA CA)" },
    { name: "organizationName", value: "SetuSign" },
    { name: "countryName", value: "IN" },
  ]);
  cert.setExtensions([
    { name: "basicConstraints", cA: false },
    { name: "keyUsage", digitalSignature: true, nonRepudiation: true },
    { name: "extKeyUsage", clientAuth: true, emailProtection: true },
  ]);
  cert.sign(privateKey, forge.md.sha256.create());

  writeFileSync(join(dir, "key.pem"), pkcs1Pem);
  writeFileSync(join(dir, "cert.pem"), forge.pki.certificateToPem(cert));
  writeFileSync(
    join(dir, "token.json"),
    JSON.stringify(
      {
        label: "SetuSign Token — ANANYA SHARMA",
        pin: DEMO_PIN,
        maxTries: 3,
        triesRemaining: 3,
        locked: false,
      },
      null,
      2,
    ),
  );
}

/** Create the token only if it does not already exist. */
export function ensureDemoToken(dir: string = DEMO_TOKEN_DIR): void {
  if (!existsSync(join(dir, "token.json"))) generateDemoToken(dir);
}

// Run directly: `npm run keygen`
if (import.meta.url === `file://${process.argv[1]}`) {
  generateDemoToken();
  console.log(`✔ Demo token written to ${DEMO_TOKEN_DIR}`);
  console.log(`  PIN: ${DEMO_PIN}  (3 tries, then locked — like a real token)`);
}
