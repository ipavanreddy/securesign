/**
 * @setusign/core — the universal, transport-agnostic DSC signing engine.
 *
 * The same engine backs the Android SDK, the iOS SDK, and the companion bridge.
 * Everything hangs off the {@link SigningToken} contract, so swapping the
 * software simulator for the physical dongle changes nothing above this line.
 */
export * from "./types.js";
export * from "./token.js";
export { SoftHsmToken } from "./softhsm-token.js";
export { Pkcs11Token, APDU, SETUSIGN_AID } from "./pkcs11-token.js";
export { buildDetachedCms, cmsToPem } from "./cms.js";
export { DocumentSigner } from "./signer.js";
export type { SignOptions } from "./signer.js";
export { sha256, verifyRawSignature, isCertificateTimeValid } from "./verify.js";
export { planPadesEmbedding, xadesProfile } from "./pades.js";
