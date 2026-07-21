# SetuSign — iOS SDK (reference)

Swift reference implementation of the SetuSign signing SDK for iOS. Same public
API as Android (`sign(_:pin:)`), same external-signer CMS, same APDU command
set — but iOS is the **constrained platform**, and this SDK is where that is
handled.

> Reference source for review. A buildable `.xcframework` needs Xcode,
> `swift-certificates`/`swift-asn1`, entitlements, and a physical token; the DER
> layer here is stubbed so the signing *flow* reads end-to-end.

## Why iOS is the hard problem (and how SetuSign solves it)

Desktop and Android reach a USB smart-card token freely. iOS deliberately does
not. So SetuSign uses a **layered transport** — all implementing one
`TokenTransport` protocol, so the API above never changes:

| Order | Transport | When it's used |
|---|---|---|
| 1 | **CryptoTokenKit** (`TKSmartCard`) over USB-C CCID | USB-C iPhone/iPad, class-compliant reader path |
| 2 | **External Accessory** (MFi) | when direct USB access is restricted; token ships an MFi coprocessor |
| 3 | **BLE dual-interface** | locked-down cases; the *same* secure element over Bluetooth LE |

This is the core iOS insight of the submission: a *generic* solution cannot
assume raw USB on iOS, so the token is designed to be reachable by whichever
Apple-sanctioned channel is available, without changing the certificate, the key,
or the signature.

## Integration (3 lines, any framework)

```swift
let setusign = try await SetuSign.attach()          // discover the token
let result   = try await setusign.sign(pdf, pin: pin) // hash → PIN → on-token sign → CMS
upload(result.cms)                                    // detached PKCS#7 (PAdES-ready)
```

## Files

| File | Role |
|---|---|
| `SetuSign.swift` | Public actor — `attach()`, `certificate()`, `sign()` |
| `CryptoTokenTransport.swift` | CryptoTokenKit transport + fallback discovery |
| `TokenSession.swift` | APDU session (VERIFY / READ BINARY / PSO:CDS) + builders |
| `CMSBuilder.swift` | External-signer detached CMS (DER via swift-asn1 in prod) |
| `SigningBridge.swift` | `setusign://` Universal-Link bridge for web views / other apps |
| `Package.swift` | SwiftPM manifest |

## Entitlements (production)

- `com.apple.developer.smartcard` / CryptoTokenKit usage
- External Accessory protocol string for the MFi fallback
- Core Bluetooth usage for the BLE fallback
