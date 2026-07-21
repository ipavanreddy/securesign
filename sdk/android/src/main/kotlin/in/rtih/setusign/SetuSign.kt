package `in`.rtih.setusign

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.MessageDigest
import java.util.Date

/**
 * SetuSign — Android public API.
 *
 * One call to sign a document with the DSC on a Type-C SetuSign dongle. The
 * caller's stack does not matter (native, Flutter platform channel, React Native
 * native module, Capacitor plugin) — everyone goes through this facade.
 *
 * Pipeline (identical to the reference core in /prototype):
 *   detect (USB CCID) → login (VERIFY PIN) → hash on device → PSO:CDS on token
 *   → wrap detached CMS (BouncyCastle) → return.
 *
 * The private key is generated on the secure element and is non-exportable; only
 * the SHA-256 digest ever crosses into the token.
 */
class SetuSign private constructor(
    private val transport: CcidTransport,
) {
    companion object {
        /** Attach to the first SetuSign token on the USB-C bus (asks for USB permission). */
        suspend fun attach(context: Context): SetuSign = withContext(Dispatchers.IO) {
            val transport = CcidTransport.open(context)
                ?: throw SetuSignException.NoToken
            SetuSign(transport)
        }
    }

    /** Is a SetuSign token currently connected? */
    val isPresent: Boolean get() = transport.isConnected

    /** Read the DSC certificate without signing (e.g. to show the signer's name). */
    suspend fun certificate(): CertificateInfo = withContext(Dispatchers.IO) {
        Pkcs11Session(transport).use { it.getCertificate() }
    }

    /**
     * Sign [document] and return a detached CMS plus the raw signature.
     *
     * @throws SetuSignException.BadPin with the remaining try count
     * @throws SetuSignException.TokenLocked once tries are exhausted
     */
    suspend fun sign(document: ByteArray, pin: String): SignResult =
        withContext(Dispatchers.IO) {
            val digest = MessageDigest.getInstance("SHA-256").digest(document)
            Pkcs11Session(transport).use { session ->
                session.login(pin)                              // VERIFY 00 20 00 81
                val cert = session.getCertificate()             // read EF.Cert
                val raw = session.signDigest(digest)            // PSO:CDS 00 2A 9E 9A
                val cms = CmsBuilder.detached(                  // RFC 5652 via BouncyCastle
                    content = document,
                    certificatePem = cert.pem,
                    signingTime = Date(),
                ) { signedAttrsDigest -> session.signDigest(signedAttrsDigest) }
                SignResult(
                    algorithm = "RSA_SHA256",
                    rawSignature = raw,
                    cms = cms,
                    certificate = cert,
                    signedAt = Date(),
                )
            }
        }
}

data class CertificateInfo(
    val subject: String,
    val issuer: String,
    val serialNumber: String,
    val notBefore: Date,
    val notAfter: Date,
    val pem: String,
)

data class SignResult(
    val algorithm: String,
    val rawSignature: ByteArray,
    val cms: ByteArray,
    val certificate: CertificateInfo,
    val signedAt: Date,
)

sealed class SetuSignException(message: String) : Exception(message) {
    data object NoToken : SetuSignException("No SetuSign token on the USB-C bus.")
    data class BadPin(val triesRemaining: Int) :
        SetuSignException("Incorrect PIN — $triesRemaining attempt(s) remaining")
    data object TokenLocked : SetuSignException("Token locked; unblock with the PUK.")
}
