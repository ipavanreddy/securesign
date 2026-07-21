package `in`.rtih.setusign

/** Registered AID of the SetuSign PKI applet. */
val SETUSIGN_AID = byteArrayOf(
    0xA0.toByte(), 0x00, 0x00, 0x05, 0x53, 0x53, 0x49, 0x47, 0x4E,
)

/**
 * ISO-7816 APDU command builders for the SetuSign applet.
 * Mirrors the reference constants in prototype/src/core/pkcs11-token.ts and the
 * applet command table in /firmware/applet-notes.md.
 */
object Apdu {
    /** SELECT by AID (P1=04, P2=00). */
    fun selectAid(aid: ByteArray) =
        byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, aid.size.toByte()) + aid

    /** SELECT EF by file identifier (P1=02, P2=0C). */
    fun selectEf(fid: ByteArray) =
        byteArrayOf(0x00, 0xA4.toByte(), 0x02, 0x0C, fid.size.toByte()) + fid

    /** VERIFY cardholder PIN (P2=81). */
    fun verifyPin(pin: ByteArray) =
        byteArrayOf(0x00, 0x20, 0x00, 0x81.toByte(), pin.size.toByte()) + pin

    /** MANAGE SECURITY ENVIRONMENT — set the signing key + RSA/SHA-256 template. */
    val MSE_SET_DST = byteArrayOf(
        0x00, 0x22, 0x41, 0xB6.toByte(), 0x06,
        0x80.toByte(), 0x01, 0x12,          // algorithm reference: RSASSA-PKCS1 + SHA-256
        0x84.toByte(), 0x01, 0x01,          // key reference #1
    )

    /** PSO: COMPUTE DIGITAL SIGNATURE (P1P2=9E9A) over a DigestInfo. */
    fun psoComputeSignature(digestInfo: ByteArray) =
        byteArrayOf(0x00, 0x2A, 0x9E.toByte(), 0x9A.toByte(), digestInfo.size.toByte()) +
            digestInfo + byteArrayOf(0x00)

    /** READ BINARY from [offset], expecting [le] bytes. */
    fun readBinary(offset: Int, le: Int) = byteArrayOf(
        0x00, 0xB0.toByte(),
        ((offset shr 8) and 0xFF).toByte(), (offset and 0xFF).toByte(),
        le.toByte(),
    )

    /** DER DigestInfo for SHA-256: SEQ { SEQ { OID sha256, NULL }, OCTET STRING d }. */
    fun wrapSha256DigestInfo(digest: ByteArray): ByteArray {
        val prefix = byteArrayOf(
            0x30, 0x31, 0x30, 0x0D, 0x06, 0x09,
            0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
            0x05, 0x00, 0x04, 0x20,
        )
        require(digest.size == 32) { "SHA-256 digest must be 32 bytes" }
        return prefix + digest
    }
}
