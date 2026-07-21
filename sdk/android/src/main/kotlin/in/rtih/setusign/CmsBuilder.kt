package `in`.rtih.setusign

import org.bouncycastle.cert.jcajce.JcaCertStore
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.SignerInfoGenerator
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date

/**
 * Builds a detached CMS / PKCS#7 SignedData with an EXTERNAL signer.
 *
 * BouncyCastle assembles the SignedAttributes; instead of holding a private key,
 * our [ContentSigner] captures the to-be-signed bytes, hashes them, and hands
 * the digest to the token (PSO:CDS). The key stays on the secure element — this
 * is the same external-signer pattern as prototype/src/core/cms.ts, just on the
 * JVM. Output verifies with `openssl smime -verify`.
 */
object CmsBuilder {
    fun detached(
        content: ByteArray,
        certificatePem: String,
        signingTime: Date,
        signDigestOnToken: (ByteArray) -> ByteArray,
    ): ByteArray {
        val cert = parse(certificatePem)

        val tokenSigner = object : ContentSigner {
            private val buffer = ByteArrayOutputStream()
            override fun getAlgorithmIdentifier(): AlgorithmIdentifier =
                AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption)
            override fun getOutputStream(): OutputStream = buffer
            override fun getSignature(): ByteArray {
                val digest = MessageDigest.getInstance("SHA-256").digest(buffer.toByteArray())
                return signDigestOnToken(digest)   // ← the only line that touches the token
            }
        }

        // Wires the SHA-256 SignedAttributes (incl. signingTime) around our
        // external token signer; BouncyCastle drives the ContentSigner above.
        val signerInfo: SignerInfoGenerator = JcaSignerInfoGeneratorBuilder(
            JcaDigestCalculatorProviderBuilder().build(),
        ).build(tokenSigner, JcaX509CertificateHolder(cert))

        val gen = CMSSignedDataGenerator().apply {
            addSignerInfoGenerator(signerInfo)
            addCertificates(JcaCertStore(listOf(cert)))
        }
        // detached ⇒ encapsulate = false
        return gen.generate(CMSProcessableByteArray(content), false).encoded
    }

    private fun parse(pem: String): X509Certificate =
        CertificateFactory.getInstance("X.509")
            .generateCertificate(pem.byteInputStream()) as X509Certificate
}
