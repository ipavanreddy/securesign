# SetuSign — CCA Compliance Mapping

How SetuSign conforms to the **Controller of Certifying Authorities (CCA, India)**
guidelines and the **Information Technology Act, 2000**. The design goal is that a
signature produced on a phone via SetuSign is legally and technically
indistinguishable from one produced on a desktop token.

## 1. Requirement → mechanism

| # | CCA / IT-Act requirement | How SetuSign meets it |
|---|---|---|
| 1 | Signature creation data (private key) under **sole control** of the signatory | Key generated **on-chip**, `CKA_EXTRACTABLE=false`; never leaves the secure element. Signing needs the physical token + PIN. |
| 2 | Secure signature creation **device** | FIPS 140-2 Level 2/3 secure element; Common Criteria EAL4+ crypto chip. |
| 3 | **Two-factor** authentication | Possession (token) + knowledge (PIN). `VERIFY` gates `PSO:CDS`; 3-try lockout, PUK unblock. |
| 4 | Approved **algorithms** | RSA-2048 (and ECC P-256) with SHA-256, per CCA's algorithms & key-size guidance. |
| 5 | **X.509 v3** certificate from a **CCA-licensed CA** | DSC issued by eMudhra / (n)Code / Capricorn etc., loaded into `EF.Cert`; SetuSign is CA-neutral. |
| 6 | **Certificate validation** at signing | Chain-to-CCA-root check + **CRL / OCSP** revocation check before the signature is accepted. |
| 7 | Signature **format** for documents | PKCS#7 / CMS SignedData, embedded as **PAdES** (PDF, ETSI EN 319 142) and **XAdES** (XML, EN 319 132). |
| 8 | **Long-term validity** | Optional **RFC-3161** trusted timestamp (TSA) for LTV. |
| 9 | Hash performed on the **document**, signed on the **device** | SHA-256 computed on-device; only the 19-byte DigestInfo reaches the token. |
| 10 | **Interface validation** | Token applet + signing interface designed to pass **CCA IVG** (Interface Validation Guidelines) for e-Sign/DSC components; no key escrow, auditable. |
| 11 | Legal validity | Produces a **digital signature** under **IT Act, 2000 §3/§3A** and §5 (legal recognition). |

## 2. Standards referenced

`CCA IVG` · `IT Act, 2000 §3A/§5` · `FIPS 140-2` · `Common Criteria EAL4+` ·
`X.509 v3` · `PKCS#11` · `PKCS#7 / CMS (RFC 5652)` · `PAdES (EN 319 142)` ·
`XAdES (EN 319 132)` · `SHA-256 (FIPS 180-4)` · `RSA-2048 / ECDSA P-256` ·
`RFC 3161 (TSA)` · `ISO/IEC 7816-4/-8` · `USB CCID`

## 3. What the prototype demonstrates vs. what certification requires

**Demonstrated in this repo (software):** on-token signing boundary, two-factor
PIN with lockout, SHA-256 + RSA-2048, X.509 DSC handling, standards-compliant
**detached CMS that verifies with openssl**, and the PAdES/XAdES embedding plan.

**Requires the hardware + formal process (out of scope for a prototype):** FIPS
140-2 / CC certification of the specific secure element, a production DSC from a
CCA-licensed CA, and formal CCA IVG interface validation. The software is written
to these boundaries so certification is an integration + audit exercise, not a
redesign.

> **Honesty note.** The demo uses a self-signed *Demo CA* and a software key so
> the pipeline can run without hardware. Those two facts — self-signed cert and
> on-disk key — are exactly what production replaces with a CCA-issued DSC on a
> certified, non-exportable secure element.
