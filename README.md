# SetuSign — Type-C DSC signing for mobile

**A submission for the SECURESIGN INNOVATION CHALLENGE** — RTIH · APTS · Andhra
Pradesh Innovation Society · NIC.

> **Challenge.** Develop a *generic Type-C DSC dongle solution* that integrates
> with mobile apps and mobile web views (any development stack) on Android and
> iOS, lets users apply their Digital Signature Certificate to sign documents
> with a plug-and-play, desktop-like experience, and conforms to CCA guidelines.

**SetuSign** (*setu* = "bridge") answers it with a class-compliant Type-C DSC
dongle + a universal mobile signing SDK + a companion bridge that even mobile
**web views** can call. This repo contains the concept, the full technical
design, reference SDKs, the hardware/applet spec, and a **runnable prototype**
that signs and verifies a document end-to-end with no hardware.

![Web-view signing demo](docs/images/web-view-demo.png)

## Run it in 30 seconds

```bash
cd prototype
npm install

npm run demo      # sign a PDF end-to-end; verify raw signature + CMS (openssl)
npm run bridge    # then open http://127.0.0.1:7443 — the mobile web-view demo
```

`npm run demo` produces a **detached CMS (PKCS#7)** and independently verifies it
with `openssl smime -verify` — a real, standards-compliant signature, using a
software secure-element simulator in place of the dongle.

## What's inside

| Path | What |
|---|---|
| `docs/concept-note.md` | the concept note (problem, solution, novelty, impact) |
| `docs/technical-architecture.md` | the full architecture + data flow |
| `docs/cca-compliance.md` | CCA / IT-Act requirement → mechanism mapping |
| `docs/signing-flow.md` | APDU-level signing sequence + verification |
| `docs/submission/` | the ready-to-upload PDFs (presentation, architecture, concept note) |
| `prototype/` | **runnable** signing core + companion bridge + web-view demo |
| `sdk/android` · `sdk/ios` | production SDK reference source (Kotlin / Swift) |
| `firmware/applet-notes.md` | secure element profile + ISO-7816 APDU command set |

## How it works (one line per layer)

1. **App / web view** calls `sign()` (SDK) or `POST /v1/sign` (bridge).
2. **Signing core** hashes the document and drives the token; builds a detached
   CMS with an *external* signer — the token signs, the key never leaves it.
3. **Transport** is USB-C CCID (Android USB Host · iOS CryptoTokenKit / MFi / BLE).
4. **Secure element** signs the hash on-chip (FIPS 140-2, non-exportable key).

Everything above the token depends on one `SigningToken` interface, so the
software simulator and the real dongle are interchangeable. Full detail in
[`docs/technical-architecture.md`](docs/technical-architecture.md).

## Honesty note (important for reviewers)

The prototype runs with a **software key** and a **self-signed Demo CA** so the
pipeline works on any laptop. Those are precisely the two things production
replaces: a **CCA-issued DSC** on a **certified, non-exportable secure element**.
Nothing above the transport changes when the real token is plugged in — that is
the whole point of the single-contract design. What *is* real here: the signing
pipeline, the two-factor PIN + lockout, SHA-256 + RSA-2048, X.509 handling, and a
CMS that verifies with third-party tooling.

## Status

- ✅ Concept, architecture, CCA mapping, hardware/APDU spec
- ✅ Runnable core: sign + detached CMS, verified via openssl
- ✅ Companion bridge + mobile web-view demo
- ✅ Android (Kotlin) + iOS (Swift) SDK reference source
- ⏭ Next: fabricate the dongle, wire the native PKCS#11 module, PAdES/XAdES
  embedding, formal CCA IVG validation

---

*This folder lives inside the Orbit repository purely for version control and
sharing; SetuSign is an independent project and does not depend on Orbit.*
