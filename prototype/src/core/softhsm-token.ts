/**
 * SetuSign core — software secure-element simulator.
 *
 * ┌─────────────────────────────────────────────────────────────────────────┐
 * │  SIMULATION ONLY.  This class stands in for the physical Type-C dongle    │
 * │  so the entire pipeline can run on a laptop with no hardware. It uses a   │
 * │  software RSA key on disk. In production the identical `SigningToken`     │
 * │  contract is fulfilled by {@link Pkcs11Token}, where the key lives in a   │
 * │  FIPS 140-2 secure element and is NEVER exportable. Do not use this for   │
 * │  real signatures.                                                         │
 * └─────────────────────────────────────────────────────────────────────────┘
 *
 * It still faithfully models the parts that matter for the demo:
 *   • a PIN with a retry counter and lockout (like ISO-7816 SW 63 Cx / 69 83),
 *   • on-"chip" signing: only `signDigest` touches the key, and it wraps the
 *     digest in a PKCS#1 v1.5 DigestInfo exactly like a real PSO:CDS.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import forge from "node-forge";
import type { SigningToken } from "./token.js";
import type { CertificateInfo, SignatureAlgorithm } from "./types.js";
import { TokenLockedError, TokenPinError } from "./types.js";

interface TokenProfile {
  label: string;
  pin: string;
  maxTries: number;
  triesRemaining: number;
  locked: boolean;
}

export class SoftHsmToken implements SigningToken {
  private authenticated = false;

  private constructor(
    private readonly dir: string,
    private profile: TokenProfile,
    private readonly certPem: string,
    private readonly keyPem: string,
  ) {}

  /** Load a token profile produced by `npm run keygen`. */
  static load(dir: string): SoftHsmToken {
    const profile = JSON.parse(
      readFileSync(join(dir, "token.json"), "utf8"),
    ) as TokenProfile;
    const certPem = readFileSync(join(dir, "cert.pem"), "utf8");
    const keyPem = readFileSync(join(dir, "key.pem"), "utf8");
    return new SoftHsmToken(dir, profile, certPem, keyPem);
  }

  get label(): string {
    return this.profile.label;
  }

  async isPresent(): Promise<boolean> {
    return true; // the simulator is always "plugged in"
  }

  async login(pin: string): Promise<void> {
    if (this.profile.locked) throw new TokenLockedError();
    if (pin !== this.profile.pin) {
      this.profile.triesRemaining -= 1;
      if (this.profile.triesRemaining <= 0) {
        this.profile.locked = true;
        this.persist();
        throw new TokenLockedError();
      }
      this.persist();
      throw new TokenPinError(this.profile.triesRemaining);
    }
    // Correct PIN resets the counter, as a real token does.
    this.profile.triesRemaining = this.profile.maxTries;
    this.persist();
    this.authenticated = true;
  }

  async getCertificate(): Promise<CertificateInfo> {
    const cert = forge.pki.certificateFromPem(this.certPem);
    return {
      subject: dnToString(cert.subject),
      issuer: dnToString(cert.issuer),
      serialNumber: cert.serialNumber,
      notBefore: cert.validity.notBefore,
      notAfter: cert.validity.notAfter,
      pem: this.certPem,
    };
  }

  async signDigest(
    digest: Buffer,
    algorithm: SignatureAlgorithm,
  ): Promise<Buffer> {
    if (!this.authenticated) {
      throw new Error("signDigest called before a successful login(pin).");
    }
    if (algorithm !== "RSA_SHA256") {
      throw new Error(`Simulator key only supports RSA_SHA256, got ${algorithm}`);
    }
    const key = forge.pki.privateKeyFromPem(this.keyPem);
    // Wrap the pre-computed digest in a DigestInfo and RSA PKCS#1 v1.5 sign it.
    // This is exactly what a token's PSO:CDS does with CKM_RSA_PKCS.
    const md = {
      algorithm: "sha256",
      digest: () => forge.util.createBuffer(digest.toString("binary")),
    } as unknown as forge.md.MessageDigest;
    const raw = key.sign(md); // binary string
    return Buffer.from(raw, "binary");
  }

  async logout(): Promise<void> {
    this.authenticated = false;
  }

  private persist(): void {
    writeFileSync(
      join(this.dir, "token.json"),
      JSON.stringify(this.profile, null, 2),
    );
  }
}

function dnToString(dn: forge.pki.Certificate["subject"]): string {
  return dn.attributes
    .map((a) => `${a.shortName ?? a.name}=${a.value}`)
    .join(", ");
}
