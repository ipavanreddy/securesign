# SetuSign Token — Secure Element & Applet Specification

The hardware half of SetuSign: a Type-C dongle that is a **class-compliant CCID
smart-card reader** wrapped around a **certified secure element**. This file is
the contract every software layer (TS core, Android/iOS SDKs) is written to.

```
   USB-C plug ── USB CCID controller ── Secure Element (crypto chip)
                 (class 0x0B, driver-  (JavaCard/PKCS#15 applet;
                  less on Android/iOS)  FIPS 140-2, private key on-chip)
```

## 1. Hardware profile

| Item | Spec |
|---|---|
| Connector | USB Type-C (reversible), USB 2.0 full-speed |
| USB class | CCID (0x0B) — **class-compliant, no vendor driver** |
| Secure element | FIPS 140-2 Level 2/3; Common Criteria EAL4+ crypto chip |
| Key generation | On-chip RSA-2048 (and ECC P-256); `CKA_EXTRACTABLE = false` |
| Storage | PKCS#15 file system: PrKDF, PuKDF, CDF, AODF |
| PIN | 6–8 digits; retry counter 3; PUK unblock |
| Optional | BLE 5.0 dual-interface (same SE) for constrained iOS USB |

Class-compliance is the whole trick: because the token presents as a **standard
CCID reader**, Android's USB Host stack and iOS CryptoTokenKit both talk to it
with no proprietary middleware — that is what makes the solution *generic*.

## 2. PKCS#15 objects

| Object | File | Notes |
|---|---|---|
| Cardholder PIN (AODF) | EF.AODF | reference `0x81`, 3 tries |
| Signing private key (PrKDF) | on-chip | `sign`, non-extractable, non-repudiation |
| DSC certificate (CDF) | `EF.Cert` (id `0x5037`) | X.509 v3 from a CCA-licensed CA |

## 3. Applet command set (ISO-7816-4/-8)

Registered AID: `A0 00 00 05 53 53 49 47 4E` ("SSIGN").

| Step | Command | APDU (CLA INS P1 P2) | Notes |
|---|---|---|---|
| Select applet | SELECT | `00 A4 04 00 Lc <AID>` | returns FCI |
| Verify PIN | VERIFY | `00 20 00 81 Lc <PIN>` | SW `9000` ok · `63 Cx` x tries left · `69 83` locked |
| Select cert file | SELECT EF | `00 A4 02 0C 02 50 37` | EF.Cert |
| Read certificate | READ BINARY | `00 B0 <off> <off> FF` | loop until short/`6B00` |
| Set signing env | MSE:SET | `00 22 41 B6 06 80 01 12 84 01 01` | key #1, RSASSA-PKCS1+SHA-256 |
| Sign digest | PSO:CDS | `00 2A 9E 9A Lc <DigestInfo> 00` | returns raw signature |

The host **never** sends the document — only the 19-byte SHA-256 `DigestInfo`.
The chip performs the RSA private-key operation internally and returns the
signature. This is what the whole system verifies against the DSC public key.

### DigestInfo sent to PSO:CDS (SHA-256)

```
30 31 30 0D 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20 <32-byte digest>
└SEQ  └SEQ └OID sha-256 (2.16.840.1.101.3.4.2.1)  └NULL └OCTET STRING─┘
```

## 4. Security invariants (map to CCA / FIPS)

1. The private key is generated on-chip and can never be read out (`sensitive`,
   `non-extractable`). No API, no APDU, no fault path exports it.
2. `PSO:CDS` is gated on a successful `VERIFY` in the same session → two-factor
   (token possession + PIN knowledge).
3. PIN retry counter locks the key object after 3 failures (`69 83`); recovery
   only via PUK using the issuer utility.
4. Signature algorithm is fixed to RSASSA-PKCS1-v1.5 / SHA-256 (and ECDSA
   P-256), matching CCA-approved algorithms.

## 5. Provisioning (by the CA / RA)

1. Trigger on-chip key-pair generation (`GENERATE KEY PAIR`).
2. Export **only the public key** in a PKCS#10 CSR.
3. CCA-licensed CA issues the X.509 DSC; load it into `EF.Cert`.
4. Set the cardholder PIN + PUK; ship the sealed token to the subscriber.

The software in this repo (`/prototype`, `/sdk`) is written entirely against
§3 — swap the software simulator for a token implementing this applet and
nothing above the transport changes.
