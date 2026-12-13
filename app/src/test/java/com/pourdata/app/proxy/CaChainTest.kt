package com.pourdata.app.proxy

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Security
import java.util.Date

class CaChainTest {

    @Test
    fun `leaf issuerX500Principal matches CA subjectX500Principal byte-for-byte and verifies`() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
        val kpg = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
        val caKeys = kpg.generateKeyPair()
        val leafKeys = kpg.generateKeyPair()
        val now = System.currentTimeMillis()
        val notBefore = Date(now - 60_000L)
        val notAfter = Date(now + 86_400_000L)

        val caSubject = X500Name("CN=PourData Root CA, O=PourData, C=US")
        val caBuilder = JcaX509v3CertificateBuilder(
            caSubject,
            BigInteger.ONE,
            notBefore,
            notAfter,
            caSubject,
            caKeys.public
        )
        caBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        val caSigner = JcaContentSignerBuilder("SHA256WithRSAEncryption")
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(caKeys.private)
        val caCert = JcaX509CertificateConverter()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .getCertificate(caBuilder.build(caSigner))

        val issuer = X500Name.getInstance(caCert.subjectX500Principal.encoded)
        val leafSubject = X500NameBuilder(BCStyle.INSTANCE)
            .addRDN(BCStyle.CN, "example.com".take(64))
            .build()
        val leafBuilder = JcaX509v3CertificateBuilder(
            issuer,
            BigInteger.TEN,
            notBefore,
            notAfter,
            leafSubject,
            leafKeys.public
        )
        val leafSigner = JcaContentSignerBuilder("SHA256WithRSAEncryption")
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(caKeys.private)
        val leafCert = JcaX509CertificateConverter()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .getCertificate(leafBuilder.build(leafSigner))

        assertEquals(caCert.subjectX500Principal, leafCert.issuerX500Principal)
        leafCert.verify(caCert.publicKey)
    }

    @Test
    fun `isIpLiteral validates strict IPv4 and IPv6 literals and rejects invalid octets`() {
        assertTrue(CaCertificateManager.isIpLiteral("1.1.1.1"))
        assertTrue(CaCertificateManager.isIpLiteral("0.0.0.0"))
        assertTrue(CaCertificateManager.isIpLiteral("255.255.255.255"))
        assertTrue(CaCertificateManager.isIpLiteral("2606:4700:4700::1111"))
        assertTrue(CaCertificateManager.isIpLiteral("[::1]"))

        assertFalse(CaCertificateManager.isIpLiteral("999.1.1.1"))
        assertFalse(CaCertificateManager.isIpLiteral("256.0.0.1"))
        assertFalse(CaCertificateManager.isIpLiteral("1.2.3.4.5"))
        assertFalse(CaCertificateManager.isIpLiteral("example.com"))
        assertFalse(CaCertificateManager.isIpLiteral("not:an:ip"))
        assertFalse(CaCertificateManager.isIpLiteral(""))
    }

    @Test
    fun `normalizeSanHost trims trailing dot and IPv6 brackets`() {
        assertEquals("example.com", CaCertificateManager.normalizeSanHost("example.com."))
        assertEquals("::1", CaCertificateManager.normalizeSanHost("[::1]"))
    }
}
