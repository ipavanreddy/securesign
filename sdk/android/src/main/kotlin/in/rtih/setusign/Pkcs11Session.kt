package `in`.rtih.setusign

import java.io.Closeable
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * A signing session on the token, expressed as ISO-7816 APDUs over [CcidTransport].
 *
 * This is the concrete mapping of the abstract SigningToken contract to the
 * SetuSign applet's command set (see /firmware/applet-notes.md). Every method is
 * one or a few APDU round-trips; the private key never leaves the chip.
 */
class Pkcs11Session(private val transport: CcidTransport) : Closeable {

    init {
        // SELECT the SetuSign PKI applet by AID.
        check(transport.transmit(Apdu.selectAid(SETUSIGN_AID)))
    }

    /** VERIFY the cardholder PIN. Throws on wrong PIN / lockout. */
    fun login(pin: String) {
        val resp = transport.transmit(Apdu.verifyPin(pin.toByteArray(Charsets.US_ASCII)))
        when (val sw = statusWord(resp)) {
            0x9000 -> Unit
            0x6983 -> throw SetuSignException.TokenLocked
            else -> {
                // 0x63Cx → x tries remaining
                if (sw and 0xFFF0 == 0x63C0) throw SetuSignException.BadPin(sw and 0x000F)
                error("VERIFY failed: SW=${sw.toString(16)}")
            }
        }
    }

    /** Read the X.509 DSC from EF.Cert (SELECT EF + READ BINARY loop). */
    fun getCertificate(): CertificateInfo {
        val der = readCertificateFile()
        val x509 = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        return CertificateInfo(
            subject = x509.subjectX500Principal.name,
            issuer = x509.issuerX500Principal.name,
            serialNumber = x509.serialNumber.toString(16),
            notBefore = x509.notBefore,
            notAfter = x509.notAfter,
            pem = toPem(der),
        )
    }

    /**
     * PERFORM SECURITY OPERATION: COMPUTE DIGITAL SIGNATURE over [digest].
     * MSE:SET selects the key + algorithm; PSO:CDS returns the raw signature.
     */
    fun signDigest(digest: ByteArray): ByteArray {
        check(transport.transmit(Apdu.MSE_SET_DST))
        val digestInfo = Apdu.wrapSha256DigestInfo(digest)
        val resp = transport.transmit(Apdu.psoComputeSignature(digestInfo))
        require(statusWord(resp) == 0x9000) { "PSO:CDS failed" }
        return resp.copyOfRange(0, resp.size - 2)  // strip SW1SW2
    }

    override fun close() { /* session reset on next SELECT */ }

    // --- helpers -----------------------------------------------------------
    private fun readCertificateFile(): ByteArray {
        // SELECT EF.Cert then READ BINARY in chunks until SW=6B00/9000.
        check(transport.transmit(Apdu.selectEf(EF_CERT)))
        val out = ArrayList<Byte>()
        var offset = 0
        while (true) {
            val resp = transport.transmit(Apdu.readBinary(offset, 0xFF))
            val sw = statusWord(resp)
            out.addAll(resp.copyOfRange(0, resp.size - 2).toList())
            if (sw != 0x9000 || resp.size - 2 < 0xFF) break
            offset += resp.size - 2
        }
        return out.toByteArray()
    }

    private fun statusWord(resp: ByteArray): Int =
        ((resp[resp.size - 2].toInt() and 0xFF) shl 8) or (resp[resp.size - 1].toInt() and 0xFF)

    private fun check(resp: ByteArray): Boolean =
        (statusWord(resp) == 0x9000).also { require(it) { "APDU failed: ${statusWord(resp).toString(16)}" } }

    private fun toPem(der: ByteArray): String {
        val b64 = java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der)
        return "-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----\n"
    }

    private companion object {
        val EF_CERT = byteArrayOf(0x50, 0x37)  // reference EF identifier for the DSC
    }
}
