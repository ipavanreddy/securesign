# SetuSign — Technical Architecture

The system is four layers over one contract. Everything above the token is a
*view* over the same signing operation; the physical dongle and the software
simulator are interchangeable because both implement the `SigningToken` interface.

## 1. Layered architecture

```
┌───────────────────────────────────────────────────────────────────────────┐
│  1 · APPLICATION                                                            │
│    Native apps (Kotlin/Swift/Flutter/React Native)   Mobile web views       │
│                         │                                    │              │
│               SDK (native binding)              Bridge (loopback + deep link)│
├───────────────────────────────────────────────────────────────────────────┤
│  2 · UNIVERSAL SIGNING CORE                                                 │
│    hash → login → PSO:CDS on token → detached CMS (PKCS#7) → PAdES/XAdES     │
│    PKCS#11  ·  ISO-7816 APDU  ·  PC/SC (CCID)                                │
├───────────────────────────────────────────────────────────────────────────┤
│  3 · TRANSPORT                                                              │
│    USB Type-C — Android USB Host API · iOS CryptoTokenKit / MFi / BLE        │
├───────────────────────────────────────────────────────────────────────────┤
│  4 · SECURE ELEMENT (the dongle)                                           │
│    FIPS 140-2 · on-chip RSA-2048/ECC · non-exportable key · X.509 DSC        │
└───────────────────────────────────────────────────────────────────────────┘
        PKI & trust:  CCA-licensed CA · CRL/OCSP · RFC-3161 timestamp
```

See the one-page block diagram in `submission/SetuSignTechnicalArchitecture.pdf`.

## 2. The one contract everything hangs off

```ts
interface SigningToken {
  isPresent(): Promise<boolean>;
  login(pin): Promise<void>;                          // VERIFY  00 20 00 81
  getCertificate(): Promise<CertificateInfo>;         // SELECT EF + READ BINARY
  signDigest(digest, algo): Promise<Buffer>;          // PSO:CDS 00 2A 9E 9A
  logout(): Promise<void>;
}
```

`signDigest` is the **only** operation that touches the private key, and it runs
inside the secure element. Two implementations satisfy the interface:

- `SoftHsmToken` — software simulator (development, CI, this repo's demo).
- `Pkcs11Token` — production, real PKCS#11 → CCID → APDU to the hardware.

Because the `DocumentSigner`, the bridge, and both mobile SDKs depend only on
this interface, **swapping the simulator for the dongle changes nothing above the
transport line.** That is the design property that lets us prove the system in
software today.

## 3. Data flow (one signature)

```mermaid
sequenceDiagram
    participant App as App / Web view
    participant Core as Signing core
    participant Tok as Token (SE)
    App->>Core: sign(document, pin)
    Core->>Core: digest = SHA-256(document)      %% only the hash leaves the app
    Core->>Tok: login(pin)                        %% VERIFY → 2FA
    Tok-->>Core: OK (or 63Cx tries left)
    Core->>Tok: getCertificate()                  %% read DSC
    Tok-->>Core: X.509 DSC
    Core->>Core: build SignedAttributes (RFC 5652)
    Core->>Tok: signDigest( SHA-256(signedAttrs) ) %% PSO:CDS on-chip
    Tok-->>Core: raw signature                     %% key never leaves the SE
    Core->>Core: assemble detached CMS / PKCS#7
    Core-->>App: { cms, rawSignature, certificate }
```

## 4. Why "irrespective of the development stack" holds

| Caller | How it reaches the token | Same contract? |
|---|---|---|
| Native Android/iOS | SDK facade `sign()` | ✅ |
| Flutter / React Native | platform channel → same SDK | ✅ |
| **Mobile web view** | `POST /v1/sign` to the loopback bridge | ✅ |
| Another app | `setusign://sign` deep link / Android intent | ✅ |

Every route carries the identical JSON request/response (`bridge/protocol.ts`).
The web-view route is the important one: a page with **no crypto** posts a
document and receives a signature — the token, PIN and key stay behind the bridge.

## 5. The CMS is built with an *external* signer

Real DSC signing never exposes the key, so the CMS cannot be built by handing a
private key to a library. Instead we assemble the `SignedAttributes`, hash them,
and send **only that hash** to the token (`PSO:CDS`). The token returns the
signature; we drop it into the `SignerInfo`. This is implemented identically in:

- `prototype/src/core/cms.ts` (TypeScript, hand-rolled DER — openssl-verifiable),
- `sdk/android/.../CmsBuilder.kt` (BouncyCastle `ContentSigner`),
- `sdk/ios/.../CMSBuilder.swift` (swift-asn1).

## 6. Platform strategy

- **Android** — USB Host API exposes bulk endpoints; a class-compliant CCID
  reader needs no driver. Genuinely one-tap after the USB-permission grant.
- **iOS** — the constrained platform. A layered `TokenTransport`
  (CryptoTokenKit → External Accessory/MFi → BLE dual-interface on the same
  secure element) keeps the token reachable without changing the key or cert.
  See `sdk/ios/README.md`.

## 7. Repository map

| Path | What |
|---|---|
| `prototype/src/core` | the universal signing core (runnable) |
| `prototype/src/bridge` | companion agent (loopback API) |
| `prototype/web-demo` | mobile web-view demo (zero crypto) |
| `sdk/android`, `sdk/ios` | production SDK reference source |
| `firmware/applet-notes.md` | secure element + APDU command set |
| `docs/cca-compliance.md` | CCA / IT-Act requirement mapping |

## 8. Prototype ↔ production

| Concern | Prototype (this repo) | Production |
|---|---|---|
| Key custody | software key on disk (sim) | on-chip, non-exportable |
| Transport | in-process | USB-C CCID / CryptoTokenKit |
| CMS | hand-rolled DER, openssl-verified | BouncyCastle / swift-asn1 |
| PAdES/XAdES | specified (`core/pades.ts`) | embedded into PDF/XML |
| Trust | self-signed demo CA | CCA-licensed CA + CRL/OCSP |
