/**
 * SetuSign core — the token abstraction.
 *
 * A `SigningToken` is the single, stack-agnostic contract that every backend
 * implements: the real hardware dongle (via PKCS#11 / CCID / APDU) and the
 * software simulator used for development and demos. Because the whole system
 * depends only on this interface, the same signing core runs on Android, iOS,
 * a laptop, or CI — the transport underneath is an implementation detail.
 *
 * The contract is deliberately narrow and models a real PKCS#11 / ISO-7816
 * session lifecycle:
 *
 *     isPresent()  →  login(pin)  →  getCertificate()  →  signDigest(...)  →  logout()
 *
 * `signDigest` is the ONLY operation that touches the private key, and it runs
 * *inside* the secure element. The key is never exported — not to the app, not
 * to the OS, not to a server.
 */
import type { CertificateInfo, SignatureAlgorithm } from "./types.js";

export interface SigningToken {
  /** Human label, e.g. "SetuSign Token — ANANYA SHARMA". */
  readonly label: string;

  /** True if the physical token is connected and the applet is selectable. */
  isPresent(): Promise<boolean>;

  /**
   * Authenticate the cardholder. Maps to ISO-7816 VERIFY (INS 0x20).
   * Throws {@link TokenPinError} / {@link TokenLockedError} on failure.
   */
  login(pin: string): Promise<void>;

  /** Read the X.509 DSC from the token (PKCS#15 certificate object). */
  getCertificate(): Promise<CertificateInfo>;

  /**
   * Sign a pre-computed digest inside the secure element.
   * Maps to ISO-7816 PERFORM SECURITY OPERATION: COMPUTE DIGITAL SIGNATURE
   * (PSO:CDS, INS 0x2A / P1P2 0x9E9A). The token wraps the digest in a
   * PKCS#1 v1.5 DigestInfo and returns the raw RSA/ECDSA signature.
   *
   * @param digest  the SHA-256 hash to sign (32 bytes)
   * @param algorithm  requested signature algorithm (must match the key)
   */
  signDigest(digest: Buffer, algorithm: SignatureAlgorithm): Promise<Buffer>;

  /** End the authenticated session; a fresh PIN is required afterwards. */
  logout(): Promise<void>;
}
