/**
 * SetuSign core — production hardware adapter (reference implementation).
 *
 * This is the class the shipping product uses. It fulfils the exact same
 * {@link SigningToken} contract as the simulator, but every operation is a real
 * PKCS#11 call that is carried, over the wire, as an ISO-7816 APDU exchange
 * with the dongle's secure element across the USB-C CCID link:
 *
 *     App / SDK  ──PKCS#11──▶  SetuSign module  ──CCID/APDU──▶  Secure Element
 *
 * On a laptop with a real dongle + the SetuSign PKCS#11 module you would wire
 * `pkcs11js` here. In this prototype repo it is intentionally not invoked at
 * runtime (no hardware in CI); it documents the production path precisely.
 *
 * PKCS#11 ⇄ APDU mapping (what each SigningToken method becomes on the token):
 *
 *   isPresent()      C_GetSlotList / C_GetSlotInfo   ← CCID card-present bit
 *   login(pin)       C_Login(CKU_USER, pin)          → VERIFY  00 20 00 81 Lc <PIN>
 *   getCertificate() C_FindObjects(CKO_CERTIFICATE)  → SELECT EF.Cert + READ BINARY
 *   signDigest()     C_SignInit(CKM_RSA_PKCS)+C_Sign → PSO:CDS 00 2A 9E 9A Lc <DigestInfo>
 *   logout()         C_Logout                        → (session reset)
 *
 * The private key object carries CKA_SIGN=true, CKA_EXTRACTABLE=false,
 * CKA_SENSITIVE=true — so C_Sign runs on-chip and the key can never be read out.
 */
import type { SigningToken } from "./token.js";
import type { CertificateInfo, SignatureAlgorithm } from "./types.js";
import { TokenNotPresentError } from "./types.js";

/** ISO-7816 APDU command set exposed by the SetuSign applet (see /firmware). */
export const APDU = {
  /** SELECT by AID — selects the SetuSign PKI applet. */
  SELECT_AID: (aid: Buffer) =>
    Buffer.concat([Buffer.from([0x00, 0xa4, 0x04, 0x00, aid.length]), aid]),
  /** VERIFY cardholder PIN (reference P2 = 0x81). */
  VERIFY_PIN: (pin: Buffer) =>
    Buffer.concat([Buffer.from([0x00, 0x20, 0x00, 0x81, pin.length]), pin]),
  /** MANAGE SECURITY ENVIRONMENT — select signing key + algorithm. */
  MSE_SET_DST: Buffer.from([0x00, 0x22, 0x41, 0xb6, 0x06, 0x80, 0x01, 0x12, 0x84, 0x01, 0x01]),
  /** PSO: COMPUTE DIGITAL SIGNATURE over a DigestInfo. */
  PSO_CDS: (digestInfo: Buffer) =>
    Buffer.concat([Buffer.from([0x00, 0x2a, 0x9e, 0x9a, digestInfo.length]), digestInfo, Buffer.from([0x00])]),
} as const;

/** Default AID for the SetuSign applet (registered application identifier). */
export const SETUSIGN_AID = Buffer.from([0xa0, 0x00, 0x00, 0x05, 0x53, 0x53, 0x49, 0x47, 0x4e]);

export interface Pkcs11TokenOptions {
  /** Path to the SetuSign PKCS#11 module (.so/.dylib/.dll), e.g. libsetusign-pkcs11. */
  modulePath: string;
  /** Slot to use; defaults to the first slot with a token present. */
  slot?: number;
}

export class Pkcs11Token implements SigningToken {
  readonly label = "SetuSign Token (hardware)";

  constructor(private readonly opts: Pkcs11TokenOptions) {}

  async isPresent(): Promise<boolean> {
    return this.withModule(async (pkcs11) => {
      const slots = pkcs11.C_GetSlotList(true);
      return slots.length > 0;
    });
  }

  async login(_pin: string): Promise<void> {
    this.notWired();
  }

  async getCertificate(): Promise<CertificateInfo> {
    this.notWired();
  }

  async signDigest(_digest: Buffer, _algorithm: SignatureAlgorithm): Promise<Buffer> {
    // Production sequence (with pkcs11js bound):
    //   const info  = pkcs11.C_SignInit(session, { mechanism: CKM_RSA_PKCS }, keyHandle);
    //   const digestInfo = wrapDigestInfo("sha256", digest); // DER SEQUENCE
    //   return Buffer.from(pkcs11.C_Sign(session, digestInfo, Buffer.alloc(256)));
    this.notWired();
  }

  async logout(): Promise<void> {
    /* C_Logout(session) */
  }

  /** Load the native PKCS#11 module lazily so the repo installs without it. */
  private async withModule<T>(fn: (pkcs11: any) => Promise<T>): Promise<T> {
    let mod: any;
    try {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      mod = await import("pkcs11js");
    } catch {
      throw new TokenNotPresentError();
    }
    const pkcs11 = new mod.PKCS11();
    pkcs11.load(this.opts.modulePath);
    pkcs11.C_Initialize();
    try {
      return await fn(pkcs11);
    } finally {
      pkcs11.C_Finalize();
    }
  }

  private notWired(): never {
    throw new Error(
      "Pkcs11Token is the production path and requires a physical SetuSign " +
        "dongle plus the native PKCS#11 module. Use SoftHsmToken for the demo.",
    );
  }
}
