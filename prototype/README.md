# SetuSign prototype

Runnable reference for the SetuSign signing pipeline. Executes the whole flow on
a laptop with **no hardware**, using a software secure-element simulator
(`SoftHsmToken`) in place of the Type-C dongle.

## Requirements

- Node.js ≥ 18
- `openssl` (optional — used to independently verify the CMS; the demo degrades
  gracefully without it)

## Commands

```bash
npm install

npm run keygen    # provision the demo token (RSA-2048 + DSC-shaped cert). PIN: 123456
npm run demo      # sign a sample PDF end-to-end and verify (raw sig + CMS)
npm run bridge    # companion agent + web-view demo at http://127.0.0.1:7443
```

`npm run demo` auto-provisions the token if needed, then prints each stage:
two-factor PIN, on-token signing, the DSC details, raw-signature verification,
and `openssl` CMS verification. Artefacts land in `out/`:

- `sample-agreement.pdf` — the document
- `sample-agreement.pdf.p7s` — detached CMS (DER)
- `sample-agreement.cms.pem` — the same, PEM-armoured
- `signing-cert.pem` — the DSC used

Inspect the signature:

```bash
openssl pkcs7 -inform DER -in out/sample-agreement.pdf.p7s -print_certs -noout
openssl asn1parse -inform DER -in out/sample-agreement.pdf.p7s | head
```

## Layout

```
src/core/     universal signing engine
  token.ts          the SigningToken contract (the seam)
  softhsm-token.ts  software simulator (this repo)     ─┐ interchangeable
  pkcs11-token.ts   production hardware adapter (ref)   ─┘
  cms.ts            detached CMS, external signer (RFC 5652)
  signer.ts         orchestration
  verify.ts         hashing + signature verification
  pades.ts          PAdES/XAdES embedding (reference)
src/bridge/   companion agent (loopback HTTP API)
src/cli/      keygen + end-to-end demo + minimal PDF writer
web-demo/     the mobile web-view page (zero crypto)
```

## Note

`examples/demo-token/` (generated key + cert) and `out/` are git-ignored — they
are produced by `keygen`/`demo`, and the on-disk key exists only because this is
a simulator. Never treat these as real credentials.
