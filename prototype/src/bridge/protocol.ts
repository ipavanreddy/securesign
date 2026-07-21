/**
 * SetuSign Bridge — wire protocol.
 *
 * The bridge is the answer to "irrespective of the development stack" and to
 * "mobile web views". A mobile web page (or an app in any framework) cannot
 * talk to a USB security token directly, so it talks to the SetuSign companion
 * agent instead, over a secure LOCAL channel that never leaves the device:
 *
 *   • Web view / SPA   → HTTPS to https://127.0.0.1:<port>/v1/sign  (this file)
 *   • Android app      → Intent  in.rtih.setusign.SIGN  (same JSON payload)
 *   • iOS app          → Universal Link setusign://sign  (same JSON payload)
 *
 * Every channel carries the SAME request/response shape, so integrating
 * SetuSign is the same three lines of code regardless of platform or framework.
 */

/** POST /v1/sign — request body. */
export interface BridgeSignRequest {
  /** Display name of the document being signed. */
  documentName: string;
  /** The document bytes, base64-encoded. */
  documentBase64: string;
  /** Cardholder PIN. In production the agent prompts for this in secure UI. */
  pin: string;
  /** Optional caller identifier for the audit log. */
  origin?: string;
}

/** POST /v1/sign — success response. */
export interface BridgeSignResponse {
  ok: true;
  algorithm: string;
  /** Detached CMS / PKCS#7 SignedData, base64 (DER). */
  cmsBase64: string;
  /** Raw signature bytes, base64. */
  signatureBase64: string;
  certificate: {
    subject: string;
    issuer: string;
    serialNumber: string;
    notBefore: string;
    notAfter: string;
  };
  signedAt: string;
}

export interface BridgeError {
  ok: false;
  code:
    | "NO_TOKEN"
    | "BAD_PIN"
    | "TOKEN_LOCKED"
    | "BAD_REQUEST"
    | "INTERNAL";
  message: string;
  /** Present for BAD_PIN. */
  triesRemaining?: number;
}

/** GET /v1/token — is a token present, and who does it belong to? */
export interface BridgeTokenStatus {
  present: boolean;
  label?: string;
  subject?: string;
}

export const BRIDGE_DEFAULT_PORT = 7443;
