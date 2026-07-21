import Foundation
import CryptoTokenKit

/// The transport contract — a byte-in / byte-out APDU channel to the token.
/// The rest of the SDK is written against this and does not care which physical
/// link is underneath.
public protocol TokenTransport: Sendable {
    var isConnected: Bool { get async }
    /// Send one ISO-7816 command APDU, receive the response APDU.
    func transmit(_ apdu: Data) async throws -> Data
}

/// Primary transport: CryptoTokenKit over the USB-C CCID interface.
///
/// iOS exposes smart cards through `TKSmartCard`, which speaks APDUs to a CCID
/// reader. On USB-C iPhones/iPads the SetuSign class-compliant token enumerates
/// here directly. Where the OS restricts direct USB access, the SDK falls back
/// to `ExternalAccessoryTransport` (MFi) or `BleTransport` — all three implement
/// this same `TokenTransport`, so `SetuSign` above is unchanged.
public actor CryptoTokenTransport: TokenTransport {
    private let smartCard: TKSmartCard

    public var isConnected: Bool { get async { smartCard.isValid } }

    init(smartCard: TKSmartCard) { self.smartCard = smartCard }

    /// Discover the first SetuSign token via any available link.
    public static func discover() async throws -> TokenTransport? {
        guard let manager = TKSmartCardSlotManager.default else { return nil }
        for slotName in manager.slotNames {
            guard let slot = await manager.getSlot(withName: slotName),
                  slot.state == .valid,
                  let card = slot.makeSmartCard() else { continue }
            try await card.beginSession()
            return CryptoTokenTransport(smartCard: card)
        }
        // Fallbacks for constrained USB scenarios (reference — not shown):
        //   return try await ExternalAccessoryTransport.discover()
        //   return try await BleTransport.discover()
        return nil
    }

    public func transmit(_ apdu: Data) async throws -> Data {
        // TKSmartCard handles CCID framing; we exchange raw APDUs.
        let (data, sw1, sw2) = try await smartCard.transmit(apdu)
        return data + Data([sw1, sw2])
    }
}

// MARK: - CryptoTokenKit async shim

private extension TKSmartCard {
    func beginSession() async throws {
        try await withCheckedThrowingContinuation { cont in
            self.beginSession { ok, error in
                if ok { cont.resume() } else { cont.resume(throwing: error ?? SetuSignError.noToken) }
            }
        }
    }

    func transmit(_ apdu: Data) async throws -> (Data, UInt8, UInt8) {
        let response = try await self.transmit(request: apdu)
        let sw1 = response[response.count - 2]
        let sw2 = response[response.count - 1]
        return (response.prefix(response.count - 2), sw1, sw2)
    }
}
