# SetuSign — Signing Flow (APDU level)

The concrete exchange behind one `sign(document, pin)` call, and how the result
is verified. This is what `prototype/src/core` executes and what the SDKs issue
as real APDUs.

## 1. Happy path

| # | Actor | Action | APDU / operation | Result |
|---|---|---|---|---|
| 1 | App | detect token | CCID card-present | token ready |
| 2 | Core | `digest = SHA-256(document)` | on device | 32 bytes |
| 3 | Core → Token | SELECT applet | `00 A4 04 00 09 A0000005 53534947 4E` | `9000` |
| 4 | Core → Token | VERIFY PIN | `00 20 00 81 06 <PIN>` | `9000` / `63Cx` / `6983` |
| 5 | Core → Token | SELECT EF.Cert | `00 A4 02 0C 02 50 37` | `9000` |
| 6 | Core → Token | READ BINARY (loop) | `00 B0 <off> FF` | DSC (DER) |
| 7 | Core | build SignedAttributes | contentType, signingTime, messageDigest | DER |
| 8 | Core → Token | MSE:SET | `00 22 41 B6 06 80 01 12 84 01 01` | `9000` |
| 9 | Core → Token | PSO:CDS over `SHA-256(signedAttrs)` | `00 2A 9E 9A 13 <DigestInfo> 00` | raw signature |
| 10 | Core | assemble detached CMS | RFC 5652 SignerInfo | `.p7s` |
| 11 | Core → App | return `{ cms, rawSignature, certificate }` | — | done |

Only the **hash** is ever sent to the token (steps 2 → 9). The document never
leaves the app; the private key never leaves the chip.

## 2. Verification (two independent proofs, both in the demo)

1. **Primitive** — `verifyRawSignature(SHA-256(document), rawSignature, DSC)`
   using the certificate's public key. Confirms the token's signature is valid.
2. **Container** — the detached CMS is verified with a third-party tool:
   ```
   openssl smime -verify -binary -inform DER \
     -in out/sample-agreement.pdf.p7s -content out/sample-agreement.pdf -noverify
   → Verification successful
   ```

## 3. Web-view route (same result, no crypto in the page)

```mermaid
sequenceDiagram
    participant Web as Mobile web view
    participant Bridge as SetuSign bridge (on device)
    participant Token as Token (SE)
    Web->>Bridge: POST /v1/sign { documentBase64, pin }
    Bridge->>Token: VERIFY → PSO:CDS  (steps 3–9 above)
    Token-->>Bridge: signature
    Bridge-->>Web: { ok, cmsBase64, certificate }
    Web->>Web: render "Document Signed ✓"
```

## 4. Error handling

| Condition | Token status word | Surfaced as |
|---|---|---|
| Wrong PIN | `63 Cx` | `BadPin(triesRemaining = x)` |
| Token locked | `69 83` | `TokenLocked` (unblock via PUK) |
| No token | (no card present) | `NoToken` |
| Certificate expired | (validity check) | `certificateExpired` |

## 5. Production packaging (PAdES / XAdES)

The detached CMS above is the payload PAdES/XAdES embed. For PDF (PAdES-B-B): add
a signature dictionary with `/SubFilter /ETSI.CAdES.detached` and a `/ByteRange`
covering the whole file except the `/Contents` window; the `messageDigest`
attribute is then computed over the ByteRange bytes. The SigningToken flow is
otherwise identical. See `prototype/src/core/pades.ts`.
