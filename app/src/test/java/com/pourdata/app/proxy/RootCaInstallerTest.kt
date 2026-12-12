package com.pourdata.app.proxy

import org.junit.Assert.assertEquals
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
}
