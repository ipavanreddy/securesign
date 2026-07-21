import Foundation
import CryptoKit

/// Detached CMS / PKCS#7 SignedData with an EXTERNAL signer (reference).
///
/// Identical strategy to prototype/src/core/cms.ts and Android's CmsBuilder.kt:
/// build the SignedAttributes, hash them, and let the TOKEN produce the
/// signature. The key never leaves the secure element.
///
/// Production wires this to `swift-asn1` / `swift-certificates` to emit the DER;
/// the crypto boundary — `signSignedAttributes` calling the token — is the part
/// that matters and is shown fully.
enum CMSBuilder {
    static func detached(
        content: Data,
        certificatePEM: String,
        signingTime: Date,
        signSignedAttributes: (Data) async throws -> Data
    ) async throws -> Data {
        let messageDigest = Data(SHA256.hash(data: content))

        // SignedAttributes: contentType (id-data), signingTime, messageDigest.
        // Encoded as an EXPLICIT SET OF (tag 0x31) for signing (RFC 5652 §5.4),
        // then re-tagged [0] IMPLICIT inside the SignerInfo.
        let signedAttributes = ASN1.signedAttributes(
            messageDigest: messageDigest,
            signingTime: signingTime
        )
        let tbs = Data(SHA256.hash(data: ASN1.der(signedAttributes, tag: .set)))

        // ← the only line that touches the token
        let signature = try await signSignedAttributes(tbs)

        return ASN1.signedData(
            certificatePEM: certificatePEM,
            signedAttributes: signedAttributes,
            signature: signature
        )
    }
}

/// Minimal placeholders for the DER layer that `swift-asn1` provides in
/// production. Kept as stubs so the signing *flow* above reads end-to-end.
enum ASN1 {
    enum Tag { case set }
    struct Attributes {}
    static func signedAttributes(messageDigest: Data, signingTime: Date) -> Attributes { Attributes() }
    static func der(_ attrs: Attributes, tag: Tag) -> Data { Data() }
    static func signedData(certificatePEM: String, signedAttributes: Attributes, signature: Data) -> Data { Data() }
}

enum X509 {
    /// Parse a DER certificate into `CertificateInfo` (via swift-certificates).
    static func parse(der: Data) throws -> CertificateInfo {
        // Production: let cert = try Certificate(derEncoded: Array(der))
        // and read subject/issuer/serial/validity from it.
        throw SetuSignError.noToken
    }
}
