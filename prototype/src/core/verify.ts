/**
 * SetuSign core — hashing + signature verification helpers.
 *
 * `verifyRawSignature` proves the primitive that the whole system rests on:
 * the signature the token produced over a digest validates against the public
 * key inside the DSC. It is transport- and container-agnostic.
 */
import { createHash } from "node:crypto";
import forge from "node-forge";
import type { CertificateInfo } from "./types.js";

/** SHA-256 of a buffer. */
export function sha256(data: Buffer): Buffer {
  return createHash("sha256").update(data).digest();
}

/**
 * Verify an RSA PKCS#1 v1.5 signature produced over `digest` by the key that
 * matches `certPem`. Returns true iff the certificate's public key validates
 * the signature (i.e. the DigestInfo it recovers matches SHA-256(digest)).
 */
export function verifyRawSignature(
  digest: Buffer,
  signature: Buffer,
  certPem: string,
): boolean {
  const cert = forge.pki.certificateFromPem(certPem);
  const publicKey = cert.publicKey as forge.pki.rsa.PublicKey;
  try {
    return publicKey.verify(
      digest.toString("binary"),
      signature.toString("binary"),
    );
  } catch {
    return false;
  }
}

/** True if `now` falls within the certificate's validity window. */
export function isCertificateTimeValid(cert: CertificateInfo, now: Date): boolean {
  return now >= cert.notBefore && now <= cert.notAfter;
}
