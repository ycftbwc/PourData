package com.pourdata.app.proxy

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.concurrent.TimeUnit

object RootCaInstaller {

    data class InstallResult(
        val success: Boolean,
        val filename: String? = null,
        val message: String
    )

    private const val ROOT_CHECK_TIMEOUT_SECONDS = 10L
    private const val INSTALL_TIMEOUT_SECONDS = 30L

    /**
     * Computes OpenSSL's `subject_hash_old` filename (`<8-hex>.0`) for an X.509 certificate:
     * MD5 over the DER-encoded subject X.500 principal, taking the first 4 bytes as a
     * little-endian 32-bit unsigned integer formatted as 8 lowercase hex digits + ".0".
     */
    fun subjectHashOldFilename(cert: X509Certificate): String {
        return subjectHashOldFilename(cert.subjectX500Principal.encoded)
    }

    fun subjectHashOldFilename(subjectEncoded: ByteArray): String {
        val digest = MessageDigest.getInstance("MD5").digest(subjectEncoded)
        val hash = (digest[0].toInt() and 0xFF) or
            ((digest[1].toInt() and 0xFF) shl 8) or
            ((digest[2].toInt() and 0xFF) shl 16) or
            ((digest[3].toInt() and 0xFF) shl 24)
        return String.format(Locale.US, "%08x.0", hash)
    }

    suspend fun isRootAvailable(): Boolean = withContext(Dispatchers.IO) {
        try {
            val process = ProcessBuilder("su", "-c", "id")
                .redirectErrorStream(true)
                .start()
            val completed = process.waitFor(ROOT_CHECK_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            if (!completed) {
                process.destroyForcibly()
                return@withContext false
            }
            val output = process.inputStream.bufferedReader().use { it.readText() }
            process.exitValue() == 0 && output.contains("uid=0")
        } catch (_: Exception) {
            false
        }
    }

    suspend fun install(
        context: Context,
        cert: X509Certificate,
        pemContent: String
    ): InstallResult = withContext(Dispatchers.IO) {
        val filename = subjectHashOldFilename(cert)
        val cacheFile = File(context.cacheDir, "pourdata-ca-root-install.pem")
        try {
            cacheFile.writeText(pemContent, Charsets.US_ASCII)
            val escapedCachePath = cacheFile.absolutePath.replace("'", "'\\''")

            val script = """
                set -e
                CERT_SRC='$escapedCachePath'
                CERT_TMP='/data/local/tmp/pourdata-ca.pem'
                HASH_NAME='$filename'
                cp "${'$'}CERT_SRC" "${'$'}CERT_TMP"
                chmod 644 "${'$'}CERT_TMP"
                SRC=/system/etc/security/cacerts
                [ -d /apex/com.android.conscrypt/cacerts ] && SRC=/apex/com.android.conscrypt/cacerts
                TMP=/data/local/tmp/pd-ca
                rm -rf "${'$'}TMP"
                mkdir -p -m 700 "${'$'}TMP"
                cp "${'$'}SRC"/* "${'$'}TMP"/
                cp "${'$'}CERT_TMP" "${'$'}TMP/${'$'}HASH_NAME"
                chmod 644 "${'$'}TMP/${'$'}HASH_NAME"
                chown root:root "${'$'}TMP/${'$'}HASH_NAME"
                if ! mount | grep -q ' on /system/etc/security/cacerts type tmpfs'; then
                  mount -t tmpfs tmpfs /system/etc/security/cacerts
                fi
                chown root:root /system/etc/security/cacerts
                chmod 755 /system/etc/security/cacerts
                chcon u:object_r:system_file:s0 /system/etc/security/cacerts 2>/dev/null || true
                cp "${'$'}TMP"/* /system/etc/security/cacerts/
                chown root:root /system/etc/security/cacerts/*
                chmod 644 /system/etc/security/cacerts/*
                chcon u:object_r:system_file:s0 /system/etc/security/cacerts/* 2>/dev/null || true
                if [ -d /apex/com.android.conscrypt/cacerts ]; then
                  mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts
                  ZYGOTES="${'$'}(pidof zygote 2>/dev/null || true) ${'$'}(pidof zygote64 2>/dev/null || true) ${'$'}(pidof webview_zygote 2>/dev/null || true) ${'$'}(pidof usap32 2>/dev/null || true) ${'$'}(pidof usap64 2>/dev/null || true)"
                  for Z in ${'$'}ZYGOTES; do
                    nsenter --mount=/proc/${'$'}Z/ns/mnt -- /bin/mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>/dev/null || true
                    for P in ${'$'}(ps -A -o PID,PPID 2>/dev/null | awk -v z=${'$'}Z '${'$'}2==z{print ${'$'}1}'); do
                      nsenter --mount=/proc/${'$'}P/ns/mnt -- /bin/mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>/dev/null || true
                    done
                  done
                fi
                rm -rf "${'$'}TMP" "${'$'}CERT_TMP"
            """.trimIndent() + "\n"

            val process = ProcessBuilder("su", "-c", "sh")
                .redirectErrorStream(true)
                .start()
            process.outputStream.bufferedWriter(Charsets.UTF_8).use { writer ->
                writer.write(script)
                writer.flush()
            }
            val completed = process.waitFor(INSTALL_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            if (!completed) {
                process.destroyForcibly()
                return@withContext InstallResult(
                    success = false,
                    filename = filename,
                    message = "Root install timed out after ${INSTALL_TIMEOUT_SECONDS}s."
                )
            }
            val output = process.inputStream.bufferedReader().use { it.readText() }.trim()
            if (process.exitValue() != 0) {
                val detail = output.ifEmpty { "exit code ${process.exitValue()}" }
                return@withContext InstallResult(
                    success = false,
                    filename = filename,
                    message = "Root install failed: $detail"
                )
            }

            // Verify the certificate is present in /system/etc/security/cacerts/
            val verifyProcess = ProcessBuilder("su", "-c", "ls /system/etc/security/cacerts/$filename")
                .redirectErrorStream(true)
                .start()
            val verifyCompleted = verifyProcess.waitFor(ROOT_CHECK_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            if (!verifyCompleted) {
                verifyProcess.destroyForcibly()
                return@withContext InstallResult(
                    success = false,
                    filename = filename,
                    message = "Verification timed out."
                )
            }
            val verifyOutput = verifyProcess.inputStream.bufferedReader().use { it.readText() }.trim()
            if (verifyProcess.exitValue() != 0 || !verifyOutput.contains(filename)) {
                val detail = verifyOutput.ifEmpty { "file not found in system trust store" }
                return@withContext InstallResult(
                    success = false,
                    filename = filename,
                    message = "Verification failed: $detail"
                )
            }

            InstallResult(
                success = true,
                filename = filename,
                message = "Installed as system CA (until reboot)"
            )
        } catch (e: Exception) {
            InstallResult(
                success = false,
                filename = filename,
                message = "Root install error: ${e.message ?: "unknown error"}"
            )
        } finally {
            runCatching { cacheFile.delete() }
        }
    }
}
