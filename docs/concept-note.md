# SetuSign — Concept Note

**SecureSign Innovation Challenge · RTIH / APTS / Andhra Pradesh Innovation Society / NIC**

> *Setu* (सेतु) means "bridge". SetuSign bridges the Digital Signature
> Certificate a citizen already owns to the phone in their hand.

---

## 1. The problem

Applying a **Digital Signature Certificate (DSC)** is a solved, plug-and-play
experience on a **desktop**: insert the USB token, enter the PIN, the document is
signed. On a **phone** it is, for most people, impossible.

Three hard gaps cause this:

1. **No system middleware on mobile.** Desktops ship PKCS#11 / CSP drivers that
   every browser and app can use. Android and iOS ship none — so each app is
   left to solve token signing from scratch, and almost none do.
2. **iOS restricts USB security tokens.** Direct third-party access to a USB
   smart-card token is heavily constrained on iOS, so a solution that assumes raw
   USB simply does not work there.
3. **Mobile web views cannot reach hardware at all.** A government portal opened
   in a mobile browser (JavaScript) has no path to a USB token — yet a huge share
   of e-governance is delivered exactly that way.

The result: crores of DSC holders — company directors, CAs, government officials,
vendors — can sign at their desk but not from their phone. Mobile-first
e-governance stops at the signature.

## 2. The solution

**SetuSign is a generic Type-C DSC dongle plus a thin, universal software layer**
that makes on-token signing reachable from *any* mobile surface, on Android and
iOS, irrespective of the app's development stack — with a desktop-grade
plug-and-play experience, and full conformance to CCA guidelines.

It has three parts:

1. **A class-compliant Type-C dongle.** The token presents as a standard **CCID
   smart-card reader** wrapped around a **FIPS 140-2 secure element**. Because it
   is class-compliant, Android's USB Host stack and iOS CryptoTokenKit talk to it
   with **no vendor driver** — this is what makes it *generic*. The DSC private
   key is generated on-chip and is **non-exportable**.
2. **A universal signing SDK.** One signing engine (PKCS#11 + ISO-7816 APDU),
   shipped as an Android AAR and an iOS framework, exposing a single `sign()`
   call. Native, Flutter, and React Native apps integrate the same way.
3. **A companion bridge.** A small on-device agent that exposes signing to
   **mobile web views** and **any-stack apps** over a secure local channel
   (loopback HTTPS + `setusign://` deep link / Android intent / iOS Universal
   Link). This is the piece that unlocks the web-view case no token vendor solves
   today.

## 3. What is new / unique

- **Generic, not single-vendor.** Existing mobile DSC attempts are one vendor's
  token wired into one app. SetuSign is a class-compliant token + an open SDK +
  a stack-agnostic bridge — one integration serves every app in the ecosystem.
- **The web-view bridge.** Bringing hardware-backed DSC signing to a plain mobile
  web page is the headline novelty; it is what "irrespective of the development
  stack" actually requires.
- **An explicit iOS strategy.** A layered transport (CryptoTokenKit → External
  Accessory/MFi → BLE dual-interface on the *same* secure element) so the token
  is reachable on iOS without changing the key, certificate, or signature.
- **Hardware key custody with a desktop-simple UX.** Plug, tap Sign, enter PIN —
  while the private key never leaves certified hardware.

## 4. Feasibility — a working prototype accompanies this note

This is not only a concept. The repository ships a **runnable reference
prototype** that executes the entire signing pipeline on a laptop using a
software secure-element simulator in place of the physical dongle:

- `npm run demo` — hashes a document, signs it through the token contract,
  builds a **detached CMS (PKCS#7)**, and verifies it two ways: the raw signature
  against the DSC public key, and the CMS via **`openssl smime -verify`** (passes).
- `npm run bridge` — starts the companion agent and a **mobile web-view demo**
  that signs a document with *zero cryptography in the page*.

The production hardware path (real PKCS#11 over USB-C CCID, and the Android/iOS
SDKs) is written to the **same token contract**, so swapping the simulator for a
real dongle changes nothing above the transport. See `docs/technical-architecture.md`.

## 5. CCA compliance (by design)

On-chip non-exportable keys, PIN-based two-factor with lockout, RSA-2048/ECC-P256
+ SHA-256, X.509 v3 certificates from a CCA-licensed CA, PKCS#7/CMS output ready
for **PAdES/XAdES**, CRL/OCSP revocation, and optional RFC-3161 timestamping —
producing signatures legally valid under the **IT Act, 2000**. Full mapping in
`docs/cca-compliance.md`.

## 6. Applications & impact

Mobile, legally valid signing for e-Office file approvals, MCA / Income-Tax / GST
filings, e-tenders on GeM and state portals, and banking/insurance/land-record
workflows. Because specialisation is a matter of integrating one SDK or one
bridge call, a single generic dongle becomes shared **public digital
infrastructure** — vendor-neutral, working with any CCA-licensed certificate and
any application, on the device every citizen already carries.
