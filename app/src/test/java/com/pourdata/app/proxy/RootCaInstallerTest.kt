package com.pourdata.app.proxy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

class RootCaInstallerTest {

    @Test
    fun subjectHashOldFilename_matchesOpenSslVector() {
        // Generated with:
        // openssl req -x509 -newkey rsa:2048 -nodes -subj "/C=US/O=PourData/CN=PourData Local CA" -days 3650
        // Verified with: openssl x509 -subject_hash_old -noout -in cert.pem -> 5d03d168
        val pem = """
            -----BEGIN CERTIFICATE-----
            MIIDWTCCAkGgAwIBAgIUDXCsvTV13xTaESrZkIKWaNfnVIcwDQYJKoZIhvcNAQEL
            BQAwPDELMAkGA1UEBhMCVVMxETAPBgNVBAoMCFBvdXJEYXRhMRowGAYDVQQDDBFQ
            b3VyRGF0YSBMb2NhbCBDQTAeFw0yNjEyMTIxOTExMTFaFw0zNjEyMDkxOTExMTFa
            MDwxCzAJBgNVBAYTAlVTMREwDwYDVQQKDAhQb3VyRGF0YTEaMBgGA1UEAwwRUG91
            ckRhdGEgTG9jYWwgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCU
            rBEMFwwMtFBGBx7h18fsVk3IHx5se/6eEJ19MZ37f2yh7+MGIhRDqwq/3zCL0Tgj
            qFURIHdB78imbl8nH9bfam1GWd5eRWtkoDYcJC7nwCCiUf/lnv7M3aJK8ZF2h6HZ
            CHZxtz7BytUWAh4MJb+7vZ4L9IYg6C3sGZltqKxcjuQJBO8bRIZbMFDaKnamFZc+
            SEo8abOjZZtzKLH8F51xwNRRYi/2A236geCkgQosPIvi2GDxr8UxodW+NrDPTrD2
            veZv7NsW6PYD5PZgsI0bvvF2cCjM4g2T0p5Sx4RQyRY2p3BLk4CO6cutx8r5A0nx
            qe1fOYcoE2hX3hmXVVTNAgMBAAGjUzBRMB0GA1UdDgQWBBRLbkDf4ESJRQzKwkbL
            FGYKPltK6DAfBgNVHSMEGDAWgBRLbkDf4ESJRQzKwkbLFGYKPltK6DAPBgNVHRMB
            Af8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAheQE68rQuOMed/PUzcHdlJOq0
            Uw0mfbZNThC41zmYqirUrQKYR/rzCYKCmSQ1jO4f2MNWqaeY9fNGjTZ6Z2/M1CXx
            cJccODeYGP7vw0AhJgceXB7RxSjPiR/sHhSX+sOrAYttGwPAHO9uC2aTHHdNWpmE
            BhD7KBS2Az4Set1gBCBJAmu/5uP/7apG+ShJ3qeYS93NcccqG+oinurAxkWhY8M0
            hdyPjCcH6/UdtgQf371TkI2rcCEDbJBLLMMlKxELkUnSn2534omb69BqG5aIODYN
            PcNQQUNjylMyAehPuWIRUWjqj1olHql9CZA0eLu/3F1m1V65z4WBCmAqdAid
            -----END CERTIFICATE-----
        """.trimIndent()

        val cf = CertificateFactory.getInstance("X.509")
        val cert = cf.generateCertificate(ByteArrayInputStream(pem.toByteArray(Charsets.US_ASCII))) as X509Certificate

        assertEquals("5d03d168.0", RootCaInstaller.subjectHashOldFilename(cert))
        assertEquals("5d03d168.0", RootCaInstaller.subjectHashOldFilename(cert.subjectX500Principal.encoded))
    }

    @Test
    fun buildProbeContextSnippet_probesLiveSelinuxContextWithApi34Fallback() {
        val snippet = RootCaInstaller.buildProbeContextSnippet()
        assertTrue(snippet.contains("ls -Z"))
        assertTrue(snippet.contains("ls -Zd"))
        assertTrue(snippet.contains("u:object_r:system_security_cacerts_file:s0"))
        assertTrue(snippet.contains("u:object_r:system_file:s0"))
        assertTrue(snippet.contains("ro.build.version.sdk"))
    }

    @Test
    fun buildInstallScript_includesTombstoneCleanupSafetyGuardAndZygoteInjection() {
        val script = RootCaInstaller.buildInstallScript("/data/user/0/com.pourdata.app/cache/ca.pem", "5d03d168.0")
        assertTrue(script.contains("HASH_BASE='5d03d168'"))
        assertTrue(script.contains("rm -f /data/misc/user/*/cacerts-removed/\${HASH_BASE}.*"))
        assertTrue(script.contains("-le ${RootCaInstaller.MIN_CA_COUNT_GUARD}"))
        assertTrue(script.contains("trap cleanup EXIT"))
        assertTrue(script.contains("mount --bind \"\${APEX_DIR}\" \"\${BIND_DIR}\"") || script.contains("mount --bind \"\$APEX_DIR\" \"\$BIND_DIR\""))
        assertTrue(script.contains("zygote zygote64 webview_zygote usap32 usap64"))
        assertTrue(script.contains("nsenter --mount="))
    }

    @Test
    fun buildVerifyZygoteScript_checksAllZygotesAndTombstones() {
        val script = RootCaInstaller.buildVerifyZygoteScript("5d03d168.0")
        assertTrue(script.contains("HASH_BASE='5d03d168'"))
        assertTrue(script.contains("/data/misc/user/*/cacerts-removed/\${HASH_BASE}.*"))
        assertTrue(script.contains("for _zname in zygote zygote64 webview_zygote"))
        assertTrue(script.contains("VERIFIED:\$HASH_NAME"))
    }

    @Test
    fun buildInstallScript_includesDerUserStoreAndNamespaceTraversal() {
        val script = RootCaInstaller.buildInstallScript("/tmp/ca.pem", "5d03d168.0", "/tmp/ca.der")
        assertTrue(script.contains("DER_SRC='/tmp/ca.der'"))
        assertTrue(script.contains("cacerts-added"))
        assertTrue(script.contains("rm -f /data/misc/user/*/cacerts-added/\${HASH_BASE}.*"))
        assertTrue(script.contains("[ -f \"\$_f\" ]"))
        assertTrue(script.contains("ps -A"))
        assertTrue(script.contains("/proc/[0-9]*/ns/mnt"))
    }

    @Test
    fun buildVerifyZygoteScript_respectsIncludeUserStoreFlag() {
        val withUserStore = RootCaInstaller.buildVerifyZygoteScript("5d03d168.0", includeUserStore = true)
        assertTrue(withUserStore.contains("/data/misc/user/0/cacerts-added/"))

        val withoutUserStore = RootCaInstaller.buildVerifyZygoteScript("5d03d168.0", includeUserStore = false)
        assertFalse(withoutUserStore.contains("/data/misc/user/0/cacerts-added/"))
    }
    @Test
    fun buildProbeContextSnippet_ignoresBrokenTmpfsAndUnlabeledContexts() {
        val snippet = RootCaInstaller.buildProbeContextSnippet()
        assertTrue(snippet.contains("u:object_r:tmpfs:*|u:object_r:unlabeled:*"))
    }

    @Test
    fun buildInstallScript_supportsBackupDirAndContextMount() {
        val script = RootCaInstaller.buildInstallScript(
            certSourcePath = "/tmp/ca.pem",
            filename = "5d03d168.0",
            derSourcePath = "/tmp/ca.der",
            backupDirPath = "/data/user/0/com.pourdata.app/files/system_cacerts_backup"
        )
        assertTrue(script.contains("BACKUP_DIR='/data/user/0/com.pourdata.app/files/system_cacerts_backup'"))
        assertTrue(script.contains("restorecon -R \"\$BACKUP_DIR\""))
        assertTrue(script.contains("mode=755,context="))
    }
}
