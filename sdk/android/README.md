# SetuSign — Android SDK (reference)

Kotlin reference implementation of the SetuSign signing SDK for Android. It is
the production counterpart to the runnable `/prototype` core: same pipeline, same
external-signer CMS, but the token operations are **real ISO-7816 APDUs over the
USB-C CCID link** instead of a software simulator.

> Reference source for review. Building a signed `.aar` needs Android Gradle +
> BouncyCastle and a physical dongle; it is intentionally not wired to CI here.

## Integration (3 lines, any stack)

```kotlin
val setusign = SetuSign.attach(context)          // detect the USB-C token
val result   = setusign.sign(pdfBytes, pin)      // hash → PIN → on-token sign → CMS
sendToServer(result.cms)                          // detached PKCS#7 (PAdES-ready)
```

Flutter / React Native / Capacitor call the same `SetuSign` facade through a
thin platform channel — no crypto in the JS/Dart layer.

## Files

| File | Role |
|---|---|
| `SetuSign.kt` | Public facade — `attach()`, `certificate()`, `sign()` |
| `CcidTransport.kt` | USB Host API + CCID framing (`PC_to_RDR_XfrBlock`) |
| `Pkcs11Session.kt` | APDU session: `login` (VERIFY), `getCertificate`, `signDigest` (PSO:CDS) |
| `Apdu.kt` | ISO-7816 command builders + SetuSign AID |
| `CmsBuilder.kt` | Detached CMS via BouncyCastle with an **external** token signer |
| `SigningBridgeActivity.kt` | App-to-app intent + `setusign://` web-view bridge |
| `AndroidManifest.xml` | USB-host feature, intent filters, USB-attach auto-launch |

## Why Android is the "easy" platform

Android's USB Host API exposes bulk endpoints directly, and a class-compliant
CCID reader needs no vendor driver. The token is reachable the moment the user
grants USB permission — so "plug and play" is genuinely one tap. iOS is the hard
platform; see `../ios`.

## Dependencies (production)

- `org.bouncycastle:bcpkix-jdk18on` — CMS / PKCS#7, X.509
- Kotlin coroutines — non-blocking APDU I/O
