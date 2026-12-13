package com.pourdata.app.proxy

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Date
import java.nio.file.Files

class CaCertificateManagerTest {

    private val tempDirs = mutableListOf<File>()

    @After
    fun tearDown() {
        tempDirs.forEach { it.deleteRecursively() }
        tempDirs.clear()
    }

    private fun generateSelfSignedCert(cn: String, serial: Long): X509Certificate {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
        val kpg = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
        val keys = kpg.generateKeyPair()
        val now = System.currentTimeMillis()
        val subject = X500Name("CN=$cn")
        val builder = JcaX509v3CertificateBuilder(
            subject,
            BigInteger.valueOf(serial),
            Date(now - 60_000L),
            Date(now + 86_400_000L),
            subject,
            keys.public
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        }
        val signer = JcaContentSignerBuilder("SHA256WithRSAEncryption")
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(keys.private)
        return JcaX509CertificateConverter()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .getCertificate(builder.build(signer))
    }

    @Test
    fun `loadCertsFromDirectories loads deduplicated certs and excludes local MITM CA`() {
        val dir1 = Files.createTempDirectory("pourdata_ca_dir1").toFile().also { tempDirs.add(it) }
        val dir2 = Files.createTempDirectory("pourdata_ca_dir2").toFile().also { tempDirs.add(it) }

        val root1 = generateSelfSignedCert("Root One", 1L)
        val root2 = generateSelfSignedCert("Root Two", 2L)
        val excluded = generateSelfSignedCert("PourData Excluded", 3L)

        val pem1 = "-----BEGIN CERTIFICATE-----\n" +
            Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(root1.encoded) +
            "\n-----END CERTIFICATE-----\n"
        File(dir1, "11111111.0").writeText(pem1)
        File(dir1, "excluded.0").writeBytes(excluded.encoded)
        File(dir2, "11111111_dup.0").writeBytes(root1.encoded)
        File(dir2, "22222222.0").writeBytes(root2.encoded)
        File(dir2, "not_a_cert.txt").writeText("garbage")

        val loaded = CaCertificateManager.loadCertsFromDirectories(listOf(dir1, dir2), excludeCert = excluded)
        assertEquals(2, loaded.size)
        val cns = loaded.map { it.subjectX500Principal.name }.toSet()
        assertTrue(cns.contains("CN=Root One"))
        assertTrue(cns.contains("CN=Root Two"))
    }
}
