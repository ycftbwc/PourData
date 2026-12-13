package com.pourdata.app.proxy

import android.content.Context
import android.util.Base64
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.math.BigInteger
import java.net.Inet6Address
import java.net.InetAddress
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class CaCertificateManager(private val context: Context) {

    private data class LeafCertEntry(
        val certificate: X509Certificate,
        val privateKey: PrivateKey
    )

    private val lock = Any()
    @Volatile
    private var cachedUpstreamSslSocketFactory: SSLSocketFactory? = null
    private val random = SecureRandom()

    private var rootCaCert: X509Certificate? = null
    private var rootCaKey: PrivateKey? = null

    private val leafCache = object : LinkedHashMap<String, LeafCertEntry>(
        MAX_LEAF_CACHE_SIZE + 1,
        0.75f,
        true
    ) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, LeafCertEntry>?): Boolean {
            return size > MAX_LEAF_CACHE_SIZE
        }
    }

    private val bcProvider = BouncyCastleProvider()

    init {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(bcProvider)
        }
    }

    fun ensureRootCa() {
        synchronized(lock) {
            if (rootCaCert != null && rootCaKey != null) return

            val caDir = File(context.filesDir, "ca").apply { mkdirs() }
            val p12File = File(caDir, CA_FILENAME)

            if (p12File.exists()) {
                try {
                    val ks = KeyStore.getInstance("PKCS12")
                    FileInputStream(p12File).use { fis ->
                        ks.load(fis, CA_PASSWORD)
                    }
                    val key = ks.getKey(CA_ALIAS, CA_PASSWORD) as? PrivateKey
                    val cert = ks.getCertificate(CA_ALIAS) as? X509Certificate
                    if (key != null && cert != null) {
                        rootCaKey = key
                        rootCaCert = cert
                        return
                    }
                } catch (_: Exception) {
                    // Regenerate if corrupted
                }
            }

            leafCache.clear()
            val keyPair = generateRsaKeyPair(2048)
            val now = System.currentTimeMillis()
            val notBefore = Date(now - 24L * 60L * 60L * 1000L)
            val notAfter = Date(now + 10L * 365L * 24L * 60L * 60L * 1000L)
            val serial = BigInteger(127, random).add(BigInteger.ONE)
            val subject = X500Name("CN=PourData Local CA, O=PourData, C=US")

            val builder: X509v3CertificateBuilder = JcaX509v3CertificateBuilder(
                subject,
                serial,
                notBefore,
                notAfter,
                subject,
                keyPair.public
            )

            val extUtils = JcaX509ExtensionUtils()
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            builder.addExtension(
                Extension.keyUsage,
                true,
                KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign or KeyUsage.digitalSignature)
            )
            builder.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                extUtils.createSubjectKeyIdentifier(keyPair.public)
            )

            val signer = JcaContentSignerBuilder("SHA256WithRSAEncryption")
                .setProvider(bcProvider)
                .build(keyPair.private)
            val cert = JcaX509CertificateConverter()
                .setProvider(bcProvider)
                .getCertificate(builder.build(signer))

            val ks = KeyStore.getInstance("PKCS12")
            ks.load(null, null)
            ks.setKeyEntry(CA_ALIAS, keyPair.private, CA_PASSWORD, arrayOf(cert))
            FileOutputStream(p12File).use { fos ->
                ks.store(fos, CA_PASSWORD)
            }

            rootCaCert = cert
            rootCaKey = keyPair.private
        }
    }

    fun getRootCaCertificate(): X509Certificate {
        ensureRootCa()
        return synchronized(lock) { rootCaCert!! }
    }

    fun getRootCaPemString(): String {
        ensureRootCa()
        val cert = synchronized(lock) { rootCaCert!! }
        val encoded = Base64.encodeToString(cert.encoded, Base64.NO_WRAP)
        return buildString {
            append("-----BEGIN CERTIFICATE-----\n")
            var idx = 0
            while (idx < encoded.length) {
                val end = minOf(idx + 64, encoded.length)
                append(encoded.substring(idx, end)).append('\n')
                idx = end
            }
            append("-----END CERTIFICATE-----\n")
        }
    }

    fun getRootCaPemBytes(): ByteArray {
        return getRootCaPemString().toByteArray(Charsets.US_ASCII)
    }

    fun exportRootCaPem(): File {
        val exportsDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val outFile = File(exportsDir, EXPORT_FILENAME)
        outFile.writeText(getRootCaPemString())
        return outFile
    }

    fun isUserCaInstalled(): Boolean {
        return try {
            ensureRootCa()
            val caCert = synchronized(lock) { rootCaCert } ?: return false
            val caBytes = caCert.encoded

            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null, null)
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                val cert = ks.getCertificate(alias) as? X509Certificate ?: continue
                if (cert.encoded.contentEquals(caBytes)) {
                    return true
                }
            }
            false
        } catch (_: Exception) {
            false
        }
    }

    fun getRootCaFingerprintSha256(): String {
        ensureRootCa()
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(rootCaCert!!.encoded)
        return digest.joinToString(":") { "%02X".format(it) }
    }

    fun createServerSslContext(hostname: String): SSLContext {
        ensureRootCa()
        val normalizedHost = hostname.trim().lowercase().ifEmpty { "localhost" }
        val leaf = getOrCreateLeafCert(normalizedHost)
        val caCert = synchronized(lock) { rootCaCert!! }

        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setKeyEntry(
            "leaf",
            leaf.privateKey,
            LEAF_PASSWORD,
            arrayOf(leaf.certificate, caCert)
        )

        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, LEAF_PASSWORD)

        return SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, null, random)
        }
    }

    private fun getOrCreateLeafCert(hostname: String): LeafCertEntry {
        synchronized(lock) {
            leafCache[hostname]?.let { return it }

            val caCert = rootCaCert!!
            val caKey = rootCaKey!!

            val keyPair = generateRsaKeyPair(2048)
            val now = System.currentTimeMillis()
            val notBefore = Date(now - 60L * 60L * 1000L)
            val notAfter = Date(now + 90L * 24L * 60L * 60L * 1000L)
            val serial = BigInteger(127, random).add(BigInteger.ONE)

            val cleanHost = normalizeSanHost(hostname)
            val issuer = X500Name.getInstance(caCert.subjectX500Principal.encoded)
            val subject = X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.CN, cleanHost.take(64))
                .build()

            val builder = JcaX509v3CertificateBuilder(
                issuer,
                serial,
                notBefore,
                notAfter,
                subject,
                keyPair.public
            )

            val extUtils = JcaX509ExtensionUtils()
            builder.addExtension(Extension.basicConstraints, false, BasicConstraints(false))
            builder.addExtension(
                Extension.keyUsage,
                true,
                KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyEncipherment)
            )
            builder.addExtension(
                Extension.extendedKeyUsage,
                false,
                ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth)
            )
            builder.addExtension(
                Extension.authorityKeyIdentifier,
                false,
                extUtils.createAuthorityKeyIdentifier(caCert)
            )
            builder.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                extUtils.createSubjectKeyIdentifier(keyPair.public)
            )

            val sanType = if (isIpLiteral(cleanHost)) GeneralName.iPAddress else GeneralName.dNSName
            val san = GeneralNames(GeneralName(sanType, cleanHost))
            builder.addExtension(Extension.subjectAlternativeName, false, san)

            val signer = JcaContentSignerBuilder("SHA256WithRSAEncryption")
                .setProvider(bcProvider)
                .build(caKey)
            val cert = JcaX509CertificateConverter()
                .setProvider(bcProvider)
                .getCertificate(builder.build(signer))

            val entry = LeafCertEntry(cert, keyPair.private)
            leafCache[hostname] = entry
            return entry
        }
    }

    private fun generateRsaKeyPair(bits: Int): KeyPair {
        val gen = KeyPairGenerator.getInstance("RSA")
        gen.initialize(bits, random)
        return gen.generateKeyPair()
    }

    fun invalidateUpstreamSslCache() {
        cachedUpstreamSslSocketFactory = null
    }

    fun snapshotSystemRootsIfMissing() {
        val backupDir = File(context.filesDir, SYSTEM_CACERTS_BACKUP_DIR)
        val existingCount = backupDir.listFiles()?.count { it.isFile && it.length() > 0 } ?: 0
        if (existingCount >= MIN_TRUSTED_CA_COUNT) return

        val excludeCert = runCatching { getRootCaCertificate() }.getOrNull()
        val sourceDirs = listOf(
            File("/apex/com.android.conscrypt/cacerts"),
            File("/system/etc/security/cacerts")
        )
        val validFiles = mutableListOf<File>()
        val cf = CertificateFactory.getInstance("X.509")
        for (dir in sourceDirs) {
            if (!dir.isDirectory || !dir.canRead()) continue
            val files = dir.listFiles() ?: continue
            for (file in files) {
                if (!file.isFile || !file.canRead()) continue
                val parsed = runCatching {
                    FileInputStream(file).use { cf.generateCertificate(it) as? X509Certificate }
                }.getOrNull() ?: continue
                if (excludeCert != null && parsed.encoded.contentEquals(excludeCert.encoded)) {
                    continue
                }
                validFiles.add(file)
                if (validFiles.size >= MAX_BACKUP_CERT_FILES) break
            }
            if (validFiles.size >= MAX_BACKUP_CERT_FILES) break
        }
        if (validFiles.size < MIN_TRUSTED_CA_COUNT) return

        if (!backupDir.exists()) {
            backupDir.mkdirs()
        }
        for (src in validFiles) {
            runCatching {
                val dst = File(backupDir, src.name)
                if (!dst.exists() || dst.length() == 0L) {
                    src.copyTo(dst, overwrite = true)
                }
            }
        }
    }

    fun getUpstreamSslSocketFactory(): SSLSocketFactory {
        cachedUpstreamSslSocketFactory?.let { return it }
        synchronized(lock) {
            cachedUpstreamSslSocketFactory?.let { return it }
            val defaultFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val defaultCount = runCatching {
                val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                tmf.init(null as KeyStore?)
                tmf.trustManagers
                    .filterIsInstance<X509TrustManager>()
                    .sumOf { it.acceptedIssuers.size }
            }.getOrDefault(0)

            if (defaultCount >= MIN_TRUSTED_CA_COUNT) {
                cachedUpstreamSslSocketFactory = defaultFactory
                return defaultFactory
            }

            val excludeCert = runCatching { getRootCaCertificate() }.getOrNull()
            val dirs = listOf(
                File("/apex/com.android.conscrypt/cacerts"),
                File("/system/etc/security/cacerts"),
                File("/data/misc/user/0/cacerts-added"),
                File(context.filesDir, SYSTEM_CACERTS_BACKUP_DIR)
            )
            val certs = loadCertsFromDirectories(dirs, excludeCert = excludeCert)
            if (certs.size < MIN_TRUSTED_CA_COUNT) {
                return defaultFactory
            }

            val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                certs.forEachIndexed { idx, cert ->
                    setCertificateEntry("ca_$idx", cert)
                }
            }
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(ks)
            }
            val sslContext = SSLContext.getInstance("TLS").apply {
                init(null, tmf.trustManagers, SecureRandom())
            }
            val customFactory = sslContext.socketFactory
            cachedUpstreamSslSocketFactory = customFactory
            return customFactory
        }
    }

    companion object {
        private const val CA_FILENAME = "pourdata_ca.p12"
        private const val EXPORT_FILENAME = "pourdata-ca.crt"
        private const val CA_ALIAS = "pourdata_root_ca"
        private val CA_PASSWORD = "pourdata_ca_password".toCharArray()
        private val LEAF_PASSWORD = "pourdata_leaf".toCharArray()
        private const val MAX_LEAF_CACHE_SIZE = 128
        private const val SYSTEM_CACERTS_BACKUP_DIR = "system_cacerts_backup"
        private const val MIN_TRUSTED_CA_COUNT = 10
        private const val MAX_BACKUP_CERT_FILES = 500

        internal fun loadCertsFromDirectories(
            dirs: List<File>,
            excludeCert: X509Certificate? = null
        ): List<X509Certificate> {
            val cf = CertificateFactory.getInstance("X.509")
            val result = ArrayList<X509Certificate>()
            val seenEncoded = HashSet<String>()
            for (dir in dirs) {
                if (!dir.isDirectory || !dir.canRead()) continue
                val files = dir.listFiles() ?: continue
                for (file in files) {
                    if (!file.isFile || !file.canRead()) continue
                    val cert = runCatching {
                        FileInputStream(file).use { cf.generateCertificate(it) as? X509Certificate }
                    }.getOrNull() ?: continue
                    val encoded = cert.encoded
                    if (excludeCert != null && encoded.contentEquals(excludeCert.encoded)) {
                        continue
                    }
                    val key = java.util.Base64.getEncoder().encodeToString(encoded)
                    if (seenEncoded.add(key)) {
                        result.add(cert)
                    }
                }
            }
            return result
        }

        internal fun normalizeSanHost(hostname: String): String {
            return hostname.trim().removePrefix("[").removeSuffix("]").trimEnd('.')
        }

        internal fun isIpLiteral(host: String): Boolean {
            val h = host.trim().removePrefix("[").removeSuffix("]")
            if (h.isEmpty()) return false
            val parts = h.split('.')
            if (parts.size == 4 && parts.all { part ->
                    part.isNotEmpty() && part.all { it.isDigit() } && (part.toIntOrNull() in 0..255)
                }
            ) {
                return true
            }
            if (!h.contains(':') || !h.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) {
                return false
            }
            return try {
                InetAddress.getByName(h) is Inet6Address
            } catch (_: Exception) {
                false
            }
        }
    }
}
