import Foundation
import CryptoKit

/// SetuSign — iOS public API.
///
/// Same contract as the Android SDK and the reference core: one `sign(_:pin:)`
/// call, any app framework. The private key stays on the token; only the
/// SHA-256 digest crosses the boundary.
///
/// iOS is the constrained platform. Direct third-party USB smart-card access is
/// limited, so `TokenTransport` prefers CryptoTokenKit and falls back to an
/// External Accessory (MFi) or a BLE dual-interface path on the *same* secure
/// element (see `CryptoTokenTransport.swift`). The API above the transport is
/// identical regardless of which link is used.
public struct CertificateInfo: Sendable {
    public let subject: String
    public let issuer: String
    public let serialNumber: String
    public let notBefore: Date
    public let notAfter: Date
    public let pem: String
}

public struct SignResult: Sendable {
    public let algorithm: String        // "RSA_SHA256"
    public let rawSignature: Data
    public let cms: Data                 // detached PKCS#7 (PAdES-ready)
    public let certificate: CertificateInfo
    public let signedAt: Date
}

public enum SetuSignError: Error {
    case noToken
    case badPin(triesRemaining: Int)
    case tokenLocked
    case certificateExpired
}

public actor SetuSign {
    private let transport: TokenTransport

    /// Attach to the first SetuSign token reachable over any supported link.
    public static func attach() async throws -> SetuSign {
        guard let transport = try await CryptoTokenTransport.discover() else {
            throw SetuSignError.noToken
        }
        return SetuSign(transport: transport)
    }

    init(transport: TokenTransport) { self.transport = transport }

    public var isPresent: Bool { get async { await transport.isConnected } }

    /// Read the DSC without signing (e.g. to show the signer's name in UI).
    public func certificate() async throws -> CertificateInfo {
        let session = TokenSession(transport: transport)
        try await session.select()
        return try await session.getCertificate()
    }

    /// Sign `document` with the token and return a detached CMS + raw signature.
    public func sign(_ document: Data, pin: String) async throws -> SignResult {
        let digest = Data(SHA256.hash(data: document))
        let session = TokenSession(transport: transport)
        try await session.select()
        try await session.login(pin: pin)                       // VERIFY 00 20 00 81
        let cert = try await session.getCertificate()
        guard Date() >= cert.notBefore, Date() <= cert.notAfter else {
            throw SetuSignError.certificateExpired
        }
        let raw = try await session.signDigest(digest)          // PSO:CDS 00 2A 9E 9A
        let cms = try await CMSBuilder.detached(
            content: document,
            certificatePEM: cert.pem,
            signingTime: Date()
        ) { signedAttrsDigest in
            try await session.signDigest(signedAttrsDigest)     // token signs the attrs
        }
        return SignResult(
            algorithm: "RSA_SHA256",
            rawSignature: raw,
            cms: cms,
            certificate: cert,
            signedAt: Date()
        )
    }
}
