import Foundation

/// An APDU signing session on the token — the iOS mapping of the SigningToken
/// contract to the SetuSign applet command set (see /firmware/applet-notes.md).
struct TokenSession {
    let transport: TokenTransport

    /// SetuSign PKI applet AID.
    static let aid = Data([0xA0, 0x00, 0x00, 0x05, 0x53, 0x53, 0x49, 0x47, 0x4E])

    func select() async throws {
        try expectOK(await transport.transmit(APDU.selectAID(Self.aid)))
    }

    func login(pin: String) async throws {
        let resp = try await transport.transmit(APDU.verifyPIN(Data(pin.utf8)))
        switch statusWord(resp) {
        case 0x9000: return
        case 0x6983: throw SetuSignError.tokenLocked
        case let sw where sw & 0xFFF0 == 0x63C0:
            throw SetuSignError.badPin(triesRemaining: sw & 0x000F)
        default: throw SetuSignError.noToken
        }
    }

    func getCertificate() async throws -> CertificateInfo {
        try expectOK(await transport.transmit(APDU.selectEF(Data([0x50, 0x37]))))
        var der = Data(), offset = 0
        while true {
            let resp = try await transport.transmit(APDU.readBinary(offset: offset, le: 0xFF))
            let body = resp.prefix(resp.count - 2)
            der.append(body)
            if statusWord(resp) != 0x9000 || body.count < 0xFF { break }
            offset += body.count
        }
        return try X509.parse(der: der)
    }

    /// PSO: COMPUTE DIGITAL SIGNATURE over a SHA-256 DigestInfo.
    func signDigest(_ digest: Data) async throws -> Data {
        try expectOK(await transport.transmit(APDU.mseSetDST))
        let resp = try await transport.transmit(
            APDU.psoComputeSignature(APDU.sha256DigestInfo(digest))
        )
        guard statusWord(resp) == 0x9000 else { throw SetuSignError.noToken }
        return resp.prefix(resp.count - 2)
    }

    private func statusWord(_ r: Data) -> Int {
        Int(r[r.count - 2]) << 8 | Int(r[r.count - 1])
    }
    private func expectOK(_ r: Data) throws {
        guard statusWord(r) == 0x9000 else { throw SetuSignError.noToken }
    }
}

/// ISO-7816 APDU builders (mirror of Android's Apdu.kt and the TS reference).
enum APDU {
    static func selectAID(_ aid: Data) -> Data { Data([0x00, 0xA4, 0x04, 0x00, UInt8(aid.count)]) + aid }
    static func selectEF(_ fid: Data) -> Data { Data([0x00, 0xA4, 0x02, 0x0C, UInt8(fid.count)]) + fid }
    static func verifyPIN(_ pin: Data) -> Data { Data([0x00, 0x20, 0x00, 0x81, UInt8(pin.count)]) + pin }
    static let mseSetDST = Data([0x00, 0x22, 0x41, 0xB6, 0x06, 0x80, 0x01, 0x12, 0x84, 0x01, 0x01])
    static func psoComputeSignature(_ di: Data) -> Data {
        Data([0x00, 0x2A, 0x9E, 0x9A, UInt8(di.count)]) + di + Data([0x00])
    }
    static func readBinary(offset: Int, le: Int) -> Data {
        Data([0x00, 0xB0, UInt8(offset >> 8 & 0xFF), UInt8(offset & 0xFF), UInt8(le)])
    }
    static func sha256DigestInfo(_ digest: Data) -> Data {
        Data([0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
              0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20]) + digest
    }
}
