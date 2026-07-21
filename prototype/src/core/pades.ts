/**
 * SetuSign core — PAdES / XAdES embedding (reference).
 *
 * The prototype's runnable path emits a DETACHED CMS (`.p7s`) over the document,
 * which is a valid, verifiable signature accepted across Indian e-governance
 * systems. Embedding that same CMS *inside* the file — PAdES for PDF, XAdES for
 * XML — is the production packaging step and is specified here.
 *
 * PAdES-B-B embedding (PDF, ISO 32000 + ETSI EN 319 142) works like this:
 *
 *   1. Add a signature field + widget annotation via an incremental update.
 *   2. Add a signature dictionary:
 *        /Type /Sig  /Filter /Adobe.PPKLite  /SubFilter /ETSI.CAdES.detached
 *        /ByteRange [ 0 a b c ]   /Contents <....hex-padded DER CMS....>
 *   3. /ByteRange covers the WHOLE file except the /Contents hex window, so the
 *      CMS signs everything but itself.
 *   4. The CMS here is exactly what {@link buildDetachedCms} produces, except the
 *      messageDigest attribute is computed over the ByteRange bytes rather than
 *      the raw file — the SigningToken flow is otherwise identical.
 *
 * We keep this a thin reference (no PDF mutation) rather than pull in a full PDF
 * writer, so the crypto core stays the focus. A production build wires the CMS
 * from this repo into `@signpdf/signpdf` (or NIC's PDF library) at step 2.
 */
import { sha256 } from "./verify.js";

export interface PadesPlan {
  subFilter: string;
  byteRangePlaceholder: string;
  contentsBytes: number;
  documentDigestHex: string;
}

/** Describe the PAdES embedding that would wrap a given CMS into a PDF. */
export function planPadesEmbedding(pdf: Buffer, cmsDerLength: number): PadesPlan {
  return {
    subFilter: "ETSI.CAdES.detached",
    byteRangePlaceholder: "/ByteRange [0 /********** /********** /**********]",
    // /Contents is a hex string; reserve 2×DER length + head-room, then pad.
    contentsBytes: cmsDerLength * 2 + 2048,
    documentDigestHex: sha256(pdf).toString("hex"),
  };
}

/** Build the XAdES-style `<ds:Signature>` wrapper name for XML documents. */
export function xadesProfile(): string {
  return "XAdES-B-B (ETSI EN 319 132), enveloped ds:Signature with SignedProperties";
}
