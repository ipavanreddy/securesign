/**
 * SetuSign core — the document signer (orchestration).
 *
 * This is the one class an app or the bridge calls. It runs the exact pipeline
 * shown in the architecture diagram, and it is deliberately dumb about the
 * transport: give it any {@link SigningToken} — the USB-C dongle or the
 * simulator — and it produces the same result.
 *
 *     hash → login → sign(signed-attrs) on token → wrap CMS → return
 */
import type { SigningToken } from "./token.js";
import { buildDetachedCms } from "./cms.js";
import { sha256, verifyRawSignature, isCertificateTimeValid } from "./verify.js";
import type { SignResult } from "./types.js";

export interface SignOptions {
  documentName: string;
  content: Buffer;
  pin: string;
  /** Injected for determinism/testing; defaults to now. */
  now?: Date;
}

export class DocumentSigner {
  constructor(private readonly token: SigningToken) {}

  async sign(opts: SignOptions): Promise<SignResult> {
    const now = opts.now ?? new Date();

    // 1 · plug & detect
    if (!(await this.token.isPresent())) {
      throw new Error("No token present. Plug in the SetuSign dongle.");
    }

    // 2 · hash the document on-device (only the hash reaches the token)
    const digest = sha256(opts.content);

    // 3 · authenticate the cardholder (PIN → VERIFY)
    await this.token.login(opts.pin);
    try {
      // 4 · read the DSC and sanity-check its validity window
      const cert = await this.token.getCertificate();
      if (!isCertificateTimeValid(cert, now)) {
        throw new Error(
          `Certificate not valid at ${now.toISOString()} ` +
            `(valid ${cert.notBefore.toISOString()} … ${cert.notAfter.toISOString()}).`,
        );
      }

      // 5 · primitive signature over the document digest (PSO:CDS)
      const rawSignature = await this.token.signDigest(digest, "RSA_SHA256");

      // 6 · standards-compliant container — token signs the signed-attributes
      const cms = await buildDetachedCms(opts.content, cert.pem, this.token, now);

      return {
        documentName: opts.documentName,
        algorithm: "RSA_SHA256",
        rawSignature,
        cms,
        certificatePem: cert.pem,
        signedAt: now,
      };
    } finally {
      // 7 · always end the authenticated session
      await this.token.logout();
    }
  }

  /** Local self-check: does the raw signature validate against the DSC? */
  verify(digest: Buffer, result: SignResult): boolean {
    return verifyRawSignature(digest, result.rawSignature, result.certificatePem);
  }
}
