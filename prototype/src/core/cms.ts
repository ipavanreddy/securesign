/**
 * SetuSign core — detached CMS / PKCS#7 SignedData builder (RFC 5652).
 *
 * This is the "external signer" pattern: we assemble the CMS structure, hash the
 * SignedAttributes, and hand ONLY that hash to the token for signing. The token
 * (secure element) returns the signature; the private key never leaves it. This
 * is exactly how a real DSC signature is produced — the difference between the
 * simulator and the hardware is only *which* SigningToken.signDigest() runs.
 *
 * The output is a standards-compliant, verifiable detached signature:
 *     openssl smime -verify -binary -inform DER -in doc.p7s -content doc -noverify
 */
import forge from "node-forge";
import type { SigningToken } from "./token.js";
import { sha256 } from "./verify.js";

const { asn1, pki, util } = forge;
const C = asn1.Class;
const T = asn1.Type;

const OID = {
  data: "1.2.840.113549.1.7.1",
  signedData: "1.2.840.113549.1.7.2",
  contentType: "1.2.840.113549.1.9.3",
  messageDigest: "1.2.840.113549.1.9.4",
  signingTime: "1.2.840.113549.1.9.5",
  sha256: "2.16.840.1.101.3.4.2.1",
  rsaEncryption: "1.2.840.113549.1.1.1",
} as const;

const oidNode = (oid: string) =>
  asn1.create(C.UNIVERSAL, T.OID, false, asn1.oidToDer(oid).getBytes());
const nullNode = () => asn1.create(C.UNIVERSAL, T.NULL, false, "");
const seq = (children: forge.asn1.Asn1[]) =>
  asn1.create(C.UNIVERSAL, T.SEQUENCE, true, children);
const setOf = (children: forge.asn1.Asn1[]) =>
  asn1.create(C.UNIVERSAL, T.SET, true, children);
const intNode = (n: number) =>
  asn1.create(C.UNIVERSAL, T.INTEGER, false, asn1.integerToDer(n).getBytes());
const octet = (binary: string) =>
  asn1.create(C.UNIVERSAL, T.OCTETSTRING, false, binary);

/** One CMS Attribute: SEQUENCE { attrType OID, attrValues SET OF value }. */
const attribute = (oid: string, value: forge.asn1.Asn1) =>
  seq([oidNode(oid), setOf([value])]);

/** DER bytes of a node, for SET-OF sorting. */
const der = (node: forge.asn1.Asn1) => asn1.toDer(node).getBytes();

/** DER SET-OF ordering: byte-wise, shorter-as-prefix sorts first. */
function derCompare(a: forge.asn1.Asn1, b: forge.asn1.Asn1): number {
  const x = der(a);
  const y = der(b);
  const n = Math.min(x.length, y.length);
  for (let i = 0; i < n; i++) {
    const d = x.charCodeAt(i) - y.charCodeAt(i);
    if (d !== 0) return d;
  }
  return x.length - y.length;
}

/**
 * Build a detached CMS SignedData over `content`, signed by `token`.
 *
 * @param content   the document bytes (kept detached — not embedded)
 * @param certPem   the signer's X.509 DSC (PEM)
 * @param token     an authenticated SigningToken (login() already called)
 * @param signingTime  timestamp for the signing-time attribute
 */
export async function buildDetachedCms(
  content: Buffer,
  certPem: string,
  token: SigningToken,
  signingTime: Date,
): Promise<Buffer> {
  const messageDigest = sha256(content); // == SHA-256(document)

  // --- SignedAttributes: contentType, signingTime, messageDigest ---------
  const attrs = [
    attribute(OID.contentType, oidNode(OID.data)),
    attribute(
      OID.signingTime,
      asn1.create(C.UNIVERSAL, T.UTCTIME, false, asn1.dateToUtcTime(signingTime)),
    ),
    attribute(OID.messageDigest, octet(messageDigest.toString("binary"))),
  ].sort(derCompare); // DER requires SET OF to be sorted

  // The signature is computed over the EXPLICIT SET OF encoding (tag 0x31),
  // per RFC 5652 §5.4 — not over the [0] IMPLICIT tag used in the structure.
  const attrsForSigning = setOf(attrs);
  const tbsHash = sha256(Buffer.from(der(attrsForSigning), "binary"));
  const signature = await token.signDigest(tbsHash, "RSA_SHA256");

  // In the structure, SignedAttributes carries an IMPLICIT [0] tag.
  const signedAttrs = asn1.create(C.CONTEXT_SPECIFIC, 0, true, attrs);

  // --- IssuerAndSerialNumber, pulled straight from the certificate --------
  const certAsn1 = asn1.fromDer(pki.pemToDer(certPem));
  const tbs = certAsn1.value[0] as forge.asn1.Asn1;
  const tbsChildren = tbs.value as forge.asn1.Asn1[];
  const first = tbsChildren[0]!;
  const versioned = first.tagClass === C.CONTEXT_SPECIFIC && first.type === 0;
  const serialNode = tbsChildren[versioned ? 1 : 0]!;
  const issuerNode = tbsChildren[versioned ? 3 : 2]!;
  const issuerAndSerial = seq([issuerNode, serialNode]);

  const digestAlgId = seq([oidNode(OID.sha256)]); // params absent (RFC 5754)
  const sigAlgId = seq([oidNode(OID.rsaEncryption), nullNode()]);

  // --- SignerInfo ---------------------------------------------------------
  const signerInfo = seq([
    intNode(1), // version (issuerAndSerialNumber ⇒ 1)
    issuerAndSerial,
    digestAlgId,
    signedAttrs,
    sigAlgId,
    octet(signature.toString("binary")),
  ]);

  // --- SignedData ---------------------------------------------------------
  const signedData = seq([
    intNode(1),
    setOf([seq([oidNode(OID.sha256)])]), // digestAlgorithms
    seq([oidNode(OID.data)]), // encapContentInfo (detached ⇒ no eContent)
    asn1.create(C.CONTEXT_SPECIFIC, 0, true, [certAsn1]), // certificates [0]
    setOf([signerInfo]), // signerInfos
  ]);

  // --- ContentInfo wrapper ------------------------------------------------
  const contentInfo = seq([
    oidNode(OID.signedData),
    asn1.create(C.CONTEXT_SPECIFIC, 0, true, [signedData]), // [0] EXPLICIT
  ]);

  return Buffer.from(asn1.toDer(contentInfo).getBytes(), "binary");
}

/** Convenience: PEM-armour a DER CMS as a `.p7s`-style block. */
export function cmsToPem(der: Buffer): string {
  const msg = {
    type: "PKCS7",
    body: util.createBuffer(der.toString("binary")).getBytes(),
  };
  return forge.pem.encode(msg as forge.pem.ObjectPEM);
}
