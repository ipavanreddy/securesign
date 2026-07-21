/**
 * SetuSign core — shared types.
 *
 * These types describe the boundary between an *application* (native app or
 * mobile web view) and the *token* (the Type-C DSC dongle's secure element).
 * The application only ever produces a document hash and consumes a signature;
 * private key material never crosses this boundary.
 */

/** Signature algorithms a CCA-compliant DSC token is expected to support. */
export type SignatureAlgorithm = "RSA_SHA256" | "ECDSA_P256_SHA256";

/** Hash algorithms used for the document digest (SHA-256 is the CCA baseline). */
export type HashAlgorithm = "SHA-256";

/** A parsed view of the X.509 Digital Signature Certificate held on the token. */
export interface CertificateInfo {
  /** RFC 4514 subject DN, e.g. "CN=ANANYA SHARMA, ..., C=IN". */
  subject: string;
  /** Issuer DN — a CCA-licensed CA in production. */
  issuer: string;
  serialNumber: string;
  notBefore: Date;
  notAfter: Date;
  /** PEM-encoded certificate for embedding into the signature. */
  pem: string;
}

/**
 * A request to sign one document. The digest is computed on the device
 * (SHA-256), exactly like desktop DSC signing — the raw document never has to
 * leave the app, only its hash reaches the token.
 */
export interface SignRequest {
  documentName: string;
  hashAlgorithm: HashAlgorithm;
  /** SHA-256 digest of the document bytes. */
  digest: Buffer;
  /** Original document bytes — needed only to build a detached CMS/PAdES. */
  content: Buffer;
}

/** The output of a successful signing operation. */
export interface SignResult {
  documentName: string;
  algorithm: SignatureAlgorithm;
  /** Raw signature bytes produced by the secure element (PSO: Compute DS). */
  rawSignature: Buffer;
  /** Detached PKCS#7 / CMS SignedData (DER) wrapping the signature + cert. */
  cms: Buffer;
  /** PEM of the signing certificate. */
  certificatePem: string;
  signedAt: Date;
}

/** Error raised when the wrong PIN is supplied. Mirrors ISO-7816 SW 63 Cx. */
export class TokenPinError extends Error {
  constructor(public readonly triesRemaining: number) {
    super(`Incorrect PIN — ${triesRemaining} attempt(s) remaining`);
    this.name = "TokenPinError";
  }
}

/** Error raised when the token is locked after too many wrong PINs (SW 69 83). */
export class TokenLockedError extends Error {
  constructor() {
    super("Token is locked. Unblock with the PUK via the issuer utility.");
    this.name = "TokenLockedError";
  }
}

/** Error raised when no token is plugged in / detected. */
export class TokenNotPresentError extends Error {
  constructor() {
    super("No SetuSign token detected on the USB-C bus.");
    this.name = "TokenNotPresentError";
  }
}
