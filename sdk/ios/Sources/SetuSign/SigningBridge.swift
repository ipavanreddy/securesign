import Foundation

/// The iOS "bridge" — how a mobile web view or another app requests a signature
/// without embedding the SDK. Mirrors Android's `SigningBridgeActivity` and the
/// loopback bridge in /prototype, carrying the same JSON contract.
///
///  • Web view (WKWebView / SFSafariViewController):
///       navigate to  setusign://sign?doc=<base64url>&name=file.pdf
///    The SetuSign companion app is invoked via its Universal Link, collects the
///    PIN in trusted UI, signs, and returns to the caller with the CMS.
///
///  • App-to-app: the same Universal Link, opened with `UIApplication.open`.
///
/// The web view never sees the PIN or the key — only the finished signature.
public enum SigningBridge {

    public struct Request {
        public let documentName: String
        public let document: Data
    }

    public struct Response: Codable {
        public let ok: Bool
        public let cmsBase64: String?
        public let signedAt: Date?
        public let code: String?
    }

    /// Parse an inbound `setusign://sign?...` Universal Link into a request.
    public static func parse(_ url: URL) -> Request? {
        guard url.scheme == "setusign", url.host == "sign",
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems,
              let doc = items.first(where: { $0.name == "doc" })?.value,
              let data = Data(base64URLEncoded: doc)
        else { return nil }
        let name = items.first(where: { $0.name == "name" })?.value ?? "document"
        return Request(documentName: name, document: data)
    }

    /// Handle the request end to end: prompt for PIN (host-provided), sign, reply.
    public static func handle(_ request: Request, pin: String) async -> Response {
        do {
            let setusign = try await SetuSign.attach()
            let result = try await setusign.sign(request.document, pin: pin)
            return Response(
                ok: true,
                cmsBase64: result.cms.base64EncodedString(),
                signedAt: result.signedAt,
                code: nil
            )
        } catch SetuSignError.badPin {
            return Response(ok: false, cmsBase64: nil, signedAt: nil, code: "BAD_PIN")
        } catch {
            return Response(ok: false, cmsBase64: nil, signedAt: nil, code: "NO_TOKEN")
        }
    }
}

private extension Data {
    init?(base64URLEncoded s: String) {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        self.init(base64Encoded: b)
    }
}
