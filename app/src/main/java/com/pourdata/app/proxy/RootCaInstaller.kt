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

    suspend fun isInstalledInZygote(cert: X509Certificate): Boolean = withContext(Dispatchers.IO) {
        val filename = subjectHashOldFilename(cert)
        try {
            val checkCmd = """
                export PATH=/system/bin:/system/xbin:/sbin:${'$'}PATH
                Z=${'$'}(pidof zygote64 2>/dev/null || pidof zygote 2>/dev/null || echo 1)
                Z=${'$'}{Z%% *}
                if command -v nsenter >/dev/null 2>&1; then
                  nsenter -t "${'$'}Z" -m /system/bin/sh -c "ls '/system/etc/security/cacerts/$filename' && { [ ! -d /apex/com.android.conscrypt/cacerts ] || ls '/apex/com.android.conscrypt/cacerts/$filename'; }"
                else
                  ls '/system/etc/security/cacerts/$filename' && { [ ! -d /apex/com.android.conscrypt/cacerts ] || ls '/apex/com.android.conscrypt/cacerts/$filename'; }
                fi
            """.trimIndent()
            val process = ProcessBuilder("su", "-c", checkCmd)
                .redirectErrorStream(true)
                .start()
            val completed = process.waitFor(ROOT_CHECK_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            if (!completed) {
                process.destroyForcibly()
                return@withContext false
            }
            val output = process.inputStream.bufferedReader().use { it.readText() }
            process.exitValue() == 0 && output.contains(filename)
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
                export PATH=/system/bin:/system/xbin:/sbin:${'$'}PATH
                CERT_SRC='$escapedCachePath'
                CERT_TMP='/data/local/tmp/pourdata-ca.pem'
                HASH_NAME='$filename'
                STAGE='/data/local/tmp/pd-ca-stage'
                SYS_DIR='/system/etc/security/cacerts'
                APEX_DIR='/apex/com.android.conscrypt/cacerts'

                cp "${'$'}CERT_SRC" "${'$'}CERT_TMP"
                chmod 644 "${'$'}CERT_TMP"

                SRC="${'$'}SYS_DIR"
                [ -d "${'$'}APEX_DIR" ] && SRC="${'$'}APEX_DIR"

                rm -rf "${'$'}STAGE"
                mkdir -p -m 755 "${'$'}STAGE"
                cp "${'$'}SRC"/* "${'$'}STAGE"/ 2>/dev/null || true
                cp "${'$'}CERT_TMP" "${'$'}STAGE/${'$'}HASH_NAME"
                chown 0:0 "${'$'}STAGE" "${'$'}STAGE"/* 2>/dev/null || true
                chmod 755 "${'$'}STAGE"
                chmod 644 "${'$'}STAGE"/*
                chcon -R u:object_r:system_file:s0 "${'$'}STAGE" 2>/dev/null || true

                APPLY_NS_CMD='
                  export PATH=/system/bin:/system/xbin:/sbin:${'$'}PATH
                  if ! grep -q " /system/etc/security/cacerts tmpfs " /proc/self/mounts 2>/dev/null; then
                    mount -t tmpfs tmpfs /system/etc/security/cacerts
                  fi
                  cp /data/local/tmp/pd-ca-stage/* /system/etc/security/cacerts/
                  chown 0:0 /system/etc/security/cacerts /system/etc/security/cacerts/* 2>/dev/null || true
                  chmod 755 /system/etc/security/cacerts
                  chmod 644 /system/etc/security/cacerts/*
                  chcon -R u:object_r:system_file:s0 /system/etc/security/cacerts 2>/dev/null || true
                  if [ -d /apex/com.android.conscrypt/cacerts ]; then
                    if ! grep -q " /apex/com.android.conscrypt/cacerts tmpfs " /proc/self/mounts 2>/dev/null; then
                      mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>/dev/null || true
                    fi
                  fi
                '

                if command -v nsenter >/dev/null 2>&1; then
                  nsenter -t 1 -m /system/bin/sh -c "${'$'}APPLY_NS_CMD" || /system/bin/sh -c "${'$'}APPLY_NS_CMD"
                else
                  /system/bin/sh -c "${'$'}APPLY_NS_CMD"
                fi

                if command -v nsenter >/dev/null 2>&1; then
                  SEEN_NS=" ${'$'}(readlink /proc/1/ns/mnt 2>/dev/null || true) "
                  for NS_LINK in /proc/[0-9]*/ns/mnt; do
                    PID="${'$'}{NS_LINK#/proc/}"
                    PID="${'$'}{PID%/ns/mnt}"
                    NS_ID="${'$'}(readlink "${'$'}NS_LINK" 2>/dev/null || true)"
                    [ -z "${'$'}NS_ID" ] && continue
                    case "${'$'}SEEN_NS" in
                      *" ${'$'}NS_ID "*) continue ;;
                    esac
                    SEEN_NS="${'$'}SEEN_NS${'$'}NS_ID "
                    nsenter -t "${'$'}PID" -m /system/bin/sh -c "${'$'}APPLY_NS_CMD" 2>/dev/null || true
                  done
                fi

                rm -rf "${'$'}STAGE" "${'$'}CERT_TMP"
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

            // Verify the certificate is present in PID 1 and zygote64/zygote mount namespaces
            val verifyCmd = """
                export PATH=/system/bin:/system/xbin:/sbin:${'$'}PATH
                Z=${'$'}(pidof zygote64 2>/dev/null || pidof zygote 2>/dev/null || echo 1)
                Z=${'$'}{Z%% *}
                if command -v nsenter >/dev/null 2>&1; then
                  nsenter -t 1 -m ls '/system/etc/security/cacerts/$filename'
                  nsenter -t "${'$'}Z" -m ls '/system/etc/security/cacerts/$filename'
                  if nsenter -t "${'$'}Z" -m /system/bin/sh -c '[ -d /apex/com.android.conscrypt/cacerts ]'; then
                    nsenter -t "${'$'}Z" -m ls '/apex/com.android.conscrypt/cacerts/$filename'
                  fi
                else
                  ls '/system/etc/security/cacerts/$filename'
                  if [ -d /apex/com.android.conscrypt/cacerts ]; then
                    ls '/apex/com.android.conscrypt/cacerts/$filename'
                  fi
                fi
            """.trimIndent()
            val verifyProcess = ProcessBuilder("su", "-c", verifyCmd)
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
