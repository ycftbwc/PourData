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

    internal data class ShellResult(
        val exitCode: Int,
        val output: String,
        val timedOut: Boolean
    )

    private const val ROOT_CHECK_TIMEOUT_SECONDS = 10L
    private const val INSTALL_TIMEOUT_SECONDS = 30L
    internal const val MIN_CA_COUNT_GUARD = 10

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
        val result = runRootShell("id\n", ROOT_CHECK_TIMEOUT_SECONDS)
        !result.timedOut && result.exitCode == 0 && result.output.contains("uid=0")
    }

    suspend fun isInstalledInZygote(
        cert: X509Certificate,
        includeUserStore: Boolean = true
    ): Boolean = withContext(Dispatchers.IO) {
        val filename = subjectHashOldFilename(cert)
        val verifyScript = buildVerifyZygoteScript(filename, includeUserStore = includeUserStore)
        val result = runRootShell(verifyScript, ROOT_CHECK_TIMEOUT_SECONDS)
        !result.timedOut && result.exitCode == 0 && result.output.contains("VERIFIED:$filename")
    }

    suspend fun restartBrowsersWithRoot(): Boolean = withContext(Dispatchers.IO) {
        val packages = listOf(
            "com.android.chrome",
            "com.chrome.beta",
            "com.chrome.dev",
            "com.chrome.canary",
            "org.chromium.chrome",
            "com.kiwibrowser.browser",
            "com.brave.browser",
            "com.microsoft.emmx",
            "com.sec.android.app.sbrowser"
        )
        val script = packages.joinToString("\n") { "am force-stop $it 2>/dev/null || true" } + "\n"
        val result = runRootShell(script, ROOT_CHECK_TIMEOUT_SECONDS)
        !result.timedOut && result.exitCode == 0
    }

    suspend fun install(
        context: Context,
        cert: X509Certificate,
        pemContent: String
    ): InstallResult = withContext(Dispatchers.IO) {
        val filename = subjectHashOldFilename(cert)
        val cacheFile = File(context.cacheDir, "pourdata-ca-root-install.pem")
        val derCacheFile = File(context.cacheDir, "pourdata-ca-root-install.der")
        val backupDir = File(context.filesDir, "system_cacerts_backup").apply { mkdirs() }
        try {
            cacheFile.writeText(pemContent, Charsets.US_ASCII)
            derCacheFile.writeBytes(cert.encoded)
            val script = buildInstallScript(
                certSourcePath = cacheFile.absolutePath,
                filename = filename,
                derSourcePath = derCacheFile.absolutePath,
                backupDirPath = backupDir.absolutePath
            )

            val installRes = runRootShell(script, INSTALL_TIMEOUT_SECONDS)
            if (installRes.timedOut) {
                return@withContext InstallResult(
                    success = false,
                    filename = filename,
                    message = "Root install timed out after ${INSTALL_TIMEOUT_SECONDS}s."
                )
            }
            if (installRes.exitCode != 0) {
                val detail = installRes.output.ifEmpty { "exit code ${installRes.exitCode}" }
                return@withContext InstallResult(
                    success = false,
                    filename = filename,
                    message = "Root install failed: $detail"
                )
            }

            val verifyScript = buildVerifyZygoteScript(filename, includeUserStore = true)
            val verifyRes = runRootShell(verifyScript, ROOT_CHECK_TIMEOUT_SECONDS)
            if (verifyRes.timedOut) {
                return@withContext InstallResult(
                    success = false,
                    filename = filename,
                    message = "Verification timed out."
                )
            }
            if (verifyRes.exitCode != 0 || !verifyRes.output.contains("VERIFIED:$filename")) {
                val detail = verifyRes.output.ifEmpty { "file not found in system/zygote/user trust store" }
                return@withContext InstallResult(
                    success = false,
                    filename = filename,
                    message = "Verification failed: $detail"
                )
            }

            InstallResult(
                success = true,
                filename = filename,
                message = "Installed into System + User trust stores (until reboot). Restart Chrome/browsers so CertVerifierService picks up the new CA."
            )
        } catch (e: Exception) {
            InstallResult(
                success = false,
                filename = filename,
                message = "Root install error: ${e.message ?: "unknown error"}"
            )
        } finally {
            runCatching { cacheFile.delete() }
            runCatching { derCacheFile.delete() }
        }
    }

    internal fun buildProbeContextSnippet(): String {
        return """
            probe_ctx() {
              _target="${'$'}1"
              _fallback="${'$'}2"
              _line="${'$'}(ls -Z "${'$'}_target"/* 2>/dev/null | head -n 1)"
              [ -z "${'$'}_line" ] && _line="${'$'}(ls -Zd "${'$'}_target" 2>/dev/null | head -n 1)"
              _ctx=""
              for _tok in ${'$'}_line; do
                case "${'$'}_tok" in
                  u:object_r:tmpfs:*|u:object_r:unlabeled:*) ;;
                  u:object_r:*) _ctx="${'$'}_tok"; break ;;
                esac
              done
              if [ -n "${'$'}_ctx" ]; then
                printf '%s\n' "${'$'}_ctx"
              else
                printf '%s\n' "${'$'}_fallback"
              fi
            }
            SDK_INT="${'$'}(getprop ro.build.version.sdk 2>/dev/null || echo 0)"
            if [ -d "${'$'}APEX_DIR" ] || [ "${'$'}SDK_INT" -ge 34 ] 2>/dev/null; then
              APEX_FALLBACK="u:object_r:system_security_cacerts_file:s0"
            else
              APEX_FALLBACK="u:object_r:system_file:s0"
            fi
            SYS_CTX="${'$'}(probe_ctx "${'$'}SYS_DIR" "u:object_r:system_file:s0")"
            APEX_CTX="${'$'}(probe_ctx "${'$'}APEX_DIR" "${'$'}APEX_FALLBACK")"
        """.trimIndent()
    }

    internal fun buildInstallScript(
        certSourcePath: String,
        filename: String,
        derSourcePath: String? = null,
        backupDirPath: String? = null
    ): String {
        val escapedCachePath = certSourcePath.replace("'", "'\\''")
        val escapedDerPath = (derSourcePath ?: "").replace("'", "'\\''")
        val escapedBackupDir = (backupDirPath ?: "").replace("'", "'\\''")
        val hashBase = filename.removeSuffix(".0")
        val probeSnippet = buildProbeContextSnippet().prependIndent("            ")
        return """
            set -e
            export PATH=/system/bin:/system/xbin:/sbin:${'$'}PATH
            CERT_SRC='$escapedCachePath'
            DER_SRC='$escapedDerPath'
            BACKUP_DIR='$escapedBackupDir'
            CERT_TMP='/data/local/tmp/pourdata-ca.pem'
            DER_TMP='/data/local/tmp/pourdata-ca.der'
            HASH_NAME='$filename'
            HASH_BASE='$hashBase'
            STAGE='/data/local/tmp/pd-ca-stage'
            BIND_DIR='/data/local/tmp/pd-ca-bind'
            SYS_DIR='/system/etc/security/cacerts'
            APEX_DIR='/apex/com.android.conscrypt/cacerts'

            cleanup() {
              umount "${'$'}BIND_DIR" 2>/dev/null || true
              rmdir "${'$'}BIND_DIR" 2>/dev/null || true
              rm -rf "${'$'}STAGE" "${'$'}CERT_TMP" "${'$'}DER_TMP"
            }
            trap cleanup EXIT

            # Remove stale user-added certs and any user-disabled tombstone entries for this CA hash
            rm -f /data/misc/user/*/cacerts-added/${'$'}{HASH_BASE}.* 2>/dev/null || true
            rm -f /data/misc/user/*/cacerts-removed/${'$'}{HASH_BASE}.* 2>/dev/null || true

            cp "${'$'}CERT_SRC" "${'$'}CERT_TMP"
            chmod 644 "${'$'}CERT_TMP"
            if [ -n "${'$'}DER_SRC" ] && [ -f "${'$'}DER_SRC" ]; then
              cp "${'$'}DER_SRC" "${'$'}DER_TMP"
              chmod 644 "${'$'}DER_TMP"
            fi

${probeSnippet}
            _user_line="${'$'}(ls -Zd "/data/misc/user/0/cacerts-added" 2>/dev/null || ls -Zd "/data/misc/user/0" 2>/dev/null || true)"
            USER_CA_CTX="u:object_r:misc_user_data_file:s0"
            for _tok in ${'$'}_user_line; do
              case "${'$'}_tok" in
                u:object_r:*) USER_CA_CTX="${'$'}_tok"; break ;;
              esac
            done

            SRC="${'$'}SYS_DIR"
            STAGE_CTX="${'$'}SYS_CTX"
            if [ -d "${'$'}APEX_DIR" ]; then
              SRC="${'$'}APEX_DIR"
              STAGE_CTX="${'$'}APEX_CTX"
            fi

            rm -rf "${'$'}STAGE"
            mkdir -p -m 755 "${'$'}STAGE"
            for _f in "${'$'}SRC"/*; do
              if [ -f "${'$'}_f" ]; then
                cp -f "${'$'}_f" "${'$'}STAGE"/
              fi
            done
            cp "${'$'}CERT_TMP" "${'$'}STAGE/${'$'}HASH_NAME"
            chown 0:0 "${'$'}STAGE" "${'$'}STAGE"/*
            chmod 755 "${'$'}STAGE"
            chmod 644 "${'$'}STAGE"/*
            chcon -R "${'$'}STAGE_CTX" "${'$'}STAGE" 2>/dev/null || true

            STAGE_COUNT=${'$'}(ls -1 "${'$'}STAGE" | wc -l)
            if [ "${'$'}STAGE_COUNT" -le $MIN_CA_COUNT_GUARD ]; then
              echo "Safety guard aborted: staged cert count (${'$'}STAGE_COUNT) <= $MIN_CA_COUNT_GUARD"
              exit 1
            fi

            if [ -n "${'$'}BACKUP_DIR" ]; then
              mkdir -p -m 755 "${'$'}BACKUP_DIR"
              for _bf in "${'$'}STAGE"/*.0; do
                [ -f "${'$'}_bf" ] || continue
                _bname="${'$'}(basename "${'$'}_bf")"
                [ "${'$'}_bname" = "${'$'}HASH_NAME" ] && continue
                cp -f "${'$'}_bf" "${'$'}BACKUP_DIR/${'$'}_bname" 2>/dev/null || true
              done
              chmod 755 "${'$'}BACKUP_DIR" 2>/dev/null || true
              chmod 644 "${'$'}BACKUP_DIR"/* 2>/dev/null || true
              _app_owner="${'$'}(stat -c '%u:%g' "${'$'}(dirname "${'$'}BACKUP_DIR")" 2>/dev/null || true)"
              if [ -n "${'$'}_app_owner" ]; then
                chown -R "${'$'}_app_owner" "${'$'}BACKUP_DIR" 2>/dev/null || true
              fi
              _app_ctx=""
              for _tok in ${'$'}(ls -Zd "${'$'}(dirname "${'$'}BACKUP_DIR")" 2>/dev/null || true); do
                case "${'$'}_tok" in
                  u:object_r:*) _app_ctx="${'$'}_tok"; break ;;
                esac
              done
              restorecon -R "${'$'}BACKUP_DIR" 2>/dev/null || true
              if [ -n "${'$'}_app_ctx" ]; then
                chcon -R "${'$'}_app_ctx" "${'$'}BACKUP_DIR" 2>/dev/null || true
              fi
            fi

            copy_store() {
              _src="${'$'}1"
              _dst="${'$'}2"
              _ctx="${'$'}3"
              if cp -a --preserve=motc "${'$'}_src"/. "${'$'}_dst"/ 2>/dev/null; then
                :
              else
                cp -f "${'$'}_src"/* "${'$'}_dst"/
                chown 0:0 "${'$'}_dst" "${'$'}_dst"/*
                chmod 755 "${'$'}_dst"
                chmod 644 "${'$'}_dst"/*
              fi
              chcon -R "${'$'}_ctx" "${'$'}_dst" 2>/dev/null || true
            }

            has_valid_store() {
              _dir="${'$'}1"
              _ctx="${'$'}2"
              [ -f "${'$'}_dir/${'$'}HASH_NAME" ] || return 1
              _cnt=${'$'}(ls -1 "${'$'}_dir" 2>/dev/null | wc -l)
              [ "${'$'}_cnt" -gt $MIN_CA_COUNT_GUARD ] || return 1
              if [ "${'$'}(getenforce 2>/dev/null)" != "Enforcing" ]; then
                return 0
              fi
              _cur_ctx=${'$'}(ls -Z "${'$'}_dir/${'$'}HASH_NAME" 2>/dev/null | head -n 1)
              case "${'$'}_cur_ctx" in
                *"${'$'}_ctx"*) return 0 ;;
              esac
              return 1
            }

            # 1. Populate /system/etc/security/cacerts
            if grep -Fq " ${'$'}SYS_DIR tmpfs " /proc/self/mounts 2>/dev/null; then
              if ! has_valid_store "${'$'}SYS_DIR" "${'$'}SYS_CTX"; then
                umount -l "${'$'}SYS_DIR" 2>/dev/null || true
              fi
            fi
            if ! grep -Fq " ${'$'}SYS_DIR tmpfs " /proc/self/mounts 2>/dev/null; then
              mount -t tmpfs -o "mode=755,context=${'$'}SYS_CTX" tmpfs "${'$'}SYS_DIR" 2>/dev/null || mount -t tmpfs -o mode=755 tmpfs "${'$'}SYS_DIR"
            fi
            if ! has_valid_store "${'$'}SYS_DIR" "${'$'}SYS_CTX"; then
              if ! copy_store "${'$'}STAGE" "${'$'}SYS_DIR" "${'$'}SYS_CTX"; then
                umount -l "${'$'}SYS_DIR" 2>/dev/null || true
                echo "Failed copying certs to ${'$'}SYS_DIR"
                exit 1
              fi
            fi
            SYS_COUNT=${'$'}(ls -1 "${'$'}SYS_DIR" 2>/dev/null | wc -l)
            if [ "${'$'}SYS_COUNT" -le $MIN_CA_COUNT_GUARD ] || [ ! -f "${'$'}SYS_DIR/${'$'}HASH_NAME" ]; then
              umount -l "${'$'}SYS_DIR" 2>/dev/null || true
              echo "System store verification failed (count=${'$'}SYS_COUNT)"
              exit 1
            fi

            # 2. Populate /apex/com.android.conscrypt/cacerts & inject into init + zygotes + app PIDs
            if [ -d "${'$'}APEX_DIR" ]; then
              if grep -Fq " ${'$'}APEX_DIR " /proc/self/mountinfo 2>/dev/null; then
                if ! has_valid_store "${'$'}APEX_DIR" "${'$'}APEX_CTX"; then
                  umount -l "${'$'}APEX_DIR" 2>/dev/null || true
                fi
              fi
              if ! grep -Fq " ${'$'}APEX_DIR " /proc/self/mountinfo 2>/dev/null; then
                mount -t tmpfs -o "mode=755,context=${'$'}APEX_CTX" tmpfs "${'$'}APEX_DIR" 2>/dev/null || mount -t tmpfs -o mode=755 tmpfs "${'$'}APEX_DIR"
                if ! copy_store "${'$'}STAGE" "${'$'}APEX_DIR" "${'$'}APEX_CTX"; then
                  umount -l "${'$'}APEX_DIR" 2>/dev/null || true
                  echo "Failed copying certs to ${'$'}APEX_DIR"
                  exit 1
                fi
              fi
              APEX_COUNT=${'$'}(ls -1 "${'$'}APEX_DIR" 2>/dev/null | wc -l)
              if [ "${'$'}APEX_COUNT" -le $MIN_CA_COUNT_GUARD ] || [ ! -f "${'$'}APEX_DIR/${'$'}HASH_NAME" ]; then
                umount -l "${'$'}APEX_DIR" 2>/dev/null || true
                echo "APEX store verification failed (count=${'$'}APEX_COUNT)"
                exit 1
              fi

              if command -v nsenter >/dev/null 2>&1; then
                umount "${'$'}BIND_DIR" 2>/dev/null || true
                mkdir -p -m 755 "${'$'}BIND_DIR"
                mount --bind "${'$'}APEX_DIR" "${'$'}BIND_DIR"

                ZYGOTE_PIDS=""
                for _zname in zygote zygote64 webview_zygote usap32 usap64; do
                  for _zp in ${'$'}(pidof "${'$'}_zname" 2>/dev/null); do
                    ZYGOTE_PIDS="${'$'}ZYGOTE_PIDS ${'$'}_zp"
                  done
                done

                _ps_out="${'$'}(ps -A -o pid=,ppid= 2>/dev/null || ps -e -o pid=,ppid= 2>/dev/null || ps -o pid=,ppid= 2>/dev/null || true)"
                CHILD_PIDS=""
                for _zp in ${'$'}ZYGOTE_PIDS; do
                  _kids=""
                  if [ -n "${'$'}_ps_out" ]; then
                    _kids=${'$'}(printf '%s\n' "${'$'}_ps_out" | awk -v ppid="${'$'}_zp" '${'$'}2==ppid { print ${'$'}1 }')
                  fi
                  if [ -z "${'$'}_kids" ]; then
                    _kids=${'$'}(ps 2>/dev/null | awk -v ppid="${'$'}_zp" '${'$'}3==ppid { print ${'$'}2 }')
                  fi
                  CHILD_PIDS="${'$'}CHILD_PIDS ${'$'}_kids"
                done

                PROC_PIDS=""
                for _ns_path in /proc/[0-9]*/ns/mnt; do
                  [ -e "${'$'}_ns_path" ] || continue
                  _p="${'$'}{_ns_path#/proc/}"
                  _p="${'$'}{_p%/ns/mnt}"
                  PROC_PIDS="${'$'}PROC_PIDS ${'$'}_p"
                done

                TARGET_PIDS="1 ${'$'}ZYGOTE_PIDS ${'$'}CHILD_PIDS ${'$'}PROC_PIDS"
                SEEN_NS=" ${'$'}(readlink /proc/self/ns/mnt 2>/dev/null || true) "
                for _pid in ${'$'}TARGET_PIDS; do
                  [ -e "/proc/${'$'}_pid/ns/mnt" ] || continue
                  _ns=${'$'}(readlink "/proc/${'$'}_pid/ns/mnt" 2>/dev/null || true)
                  [ -z "${'$'}_ns" ] && continue
                  case "${'$'}SEEN_NS" in
                    *" ${'$'}_ns "*) continue ;;
                  esac
                  _needs_inject=0
                  if ! grep -Fq " ${'$'}APEX_DIR " "/proc/${'$'}_pid/mountinfo" 2>/dev/null; then
                    _needs_inject=1
                  elif nsenter --mount="/proc/${'$'}_pid/ns/mnt" -- test ! -f "${'$'}APEX_DIR/${'$'}HASH_NAME" 2>/dev/null; then
                    _needs_inject=1
                  fi
                  if [ "${'$'}_needs_inject" -eq 1 ]; then
                    SEEN_NS="${'$'}SEEN_NS${'$'}_ns "
                    nsenter --mount="/proc/${'$'}_pid/ns/mnt" -- /system/bin/sh -c "
                      while grep -Fq ' ${'$'}APEX_DIR ' /proc/self/mountinfo 2>/dev/null && [ ! -f '${'$'}APEX_DIR/${'$'}HASH_NAME' ]; do
                        umount -l '${'$'}APEX_DIR' 2>/dev/null || break
                      done
                      if (cd '${'$'}BIND_DIR' && [ -f '${'$'}HASH_NAME' ] && mount --bind . '${'$'}APEX_DIR') 2>/dev/null; then
                        exit 0
                      fi
                      mount -t tmpfs -o 'mode=755,context=${'$'}APEX_CTX' tmpfs '${'$'}APEX_DIR' 2>/dev/null || mount -t tmpfs -o mode=755 tmpfs '${'$'}APEX_DIR' || exit 1
                      if cp -a --preserve=motc '${'$'}STAGE'/. '${'$'}APEX_DIR'/ 2>/dev/null || (cp -f '${'$'}STAGE'/* '${'$'}APEX_DIR'/ && chown 0:0 '${'$'}APEX_DIR' '${'$'}APEX_DIR'/* && chmod 755 '${'$'}APEX_DIR' && chmod 644 '${'$'}APEX_DIR'/*); then
                        chcon -R '${'$'}APEX_CTX' '${'$'}APEX_DIR' 2>/dev/null || true
                        exit 0
                      fi
                      umount -l '${'$'}APEX_DIR' 2>/dev/null || true
                      exit 1
                    " 2>/dev/null || true
                  fi
                done
              fi
            fi

            # 3. Populate Android User Trust Store (/data/misc/user/<uid>/cacerts-added/<hash>.0) for Chromium 115+
            if [ -f "${'$'}DER_TMP" ]; then
              USER_DIRS=""
              for _ud in /data/misc/user/[0-9]*; do
                if [ -d "${'$'}_ud" ]; then
                  USER_DIRS="${'$'}USER_DIRS ${'$'}_ud"
                fi
              done
              if [ -z "${'$'}USER_DIRS" ]; then
                USER_DIRS="/data/misc/user/0"
              fi
              for _ud in ${'$'}USER_DIRS; do
                _added_dir="${'$'}_ud/cacerts-added"
                mkdir -p -m 755 "${'$'}_added_dir"
                cp -f "${'$'}DER_TMP" "${'$'}_added_dir/${'$'}HASH_NAME"
                chown 1000:1000 "${'$'}_added_dir" "${'$'}_added_dir/${'$'}HASH_NAME" 2>/dev/null || chown 0:1000 "${'$'}_added_dir" "${'$'}_added_dir/${'$'}HASH_NAME" 2>/dev/null || true
                chmod 755 "${'$'}_added_dir"
                chmod 644 "${'$'}_added_dir/${'$'}HASH_NAME"
                restorecon -R "${'$'}_added_dir" 2>/dev/null || chcon -R "${'$'}USER_CA_CTX" "${'$'}_added_dir" 2>/dev/null || true
              done
            fi
        """.trimIndent() + "\n"
    }

    internal fun buildVerifyZygoteScript(
        filename: String,
        includeUserStore: Boolean = true
    ): String {
        val hashBase = filename.removeSuffix(".0")
        val userStoreCheck = if (includeUserStore) {
            """
            [ -f "/data/misc/user/0/cacerts-added/${'$'}HASH_NAME" ] || { echo "Missing in /data/misc/user/0/cacerts-added"; exit 1; }
            """.trimIndent().prependIndent("            ")
        } else {
            ""
        }
        return """
            export PATH=/system/bin:/system/xbin:/sbin:${'$'}PATH
            HASH_NAME='$filename'
            HASH_BASE='$hashBase'
            SYS_DIR='/system/etc/security/cacerts'
            APEX_DIR='/apex/com.android.conscrypt/cacerts'

            for _rem in /data/misc/user/*/cacerts-removed/${'$'}{HASH_BASE}.*; do
              if [ -e "${'$'}_rem" ]; then
                echo "Disabled tombstone present: ${'$'}_rem"
                exit 1
              fi
            done

            ZYGOTE_PIDS=""
            for _zname in zygote zygote64 webview_zygote; do
              for _zp in ${'$'}(pidof "${'$'}_zname" 2>/dev/null); do
                ZYGOTE_PIDS="${'$'}ZYGOTE_PIDS ${'$'}_zp"
              done
            done
            [ -z "${'$'}ZYGOTE_PIDS" ] && ZYGOTE_PIDS="1"

            if command -v nsenter >/dev/null 2>&1; then
              for _zp in ${'$'}ZYGOTE_PIDS; do
                [ -e "/proc/${'$'}_zp/ns/mnt" ] || continue
                nsenter --mount="/proc/${'$'}_zp/ns/mnt" -- /system/bin/sh -c "
                  [ -f '${'$'}SYS_DIR/${'$'}HASH_NAME' ] || exit 1
                  if [ -d '${'$'}APEX_DIR' ]; then
                    [ -f '${'$'}APEX_DIR/${'$'}HASH_NAME' ] || exit 1
                  fi
                " || { echo "Missing in ns pid=${'$'}_zp"; exit 1; }
              done
            else
              [ -f "${'$'}SYS_DIR/${'$'}HASH_NAME" ] || { echo "Missing in ${'$'}SYS_DIR"; exit 1; }
              if [ -d "${'$'}APEX_DIR" ]; then
                [ -f "${'$'}APEX_DIR/${'$'}HASH_NAME" ] || { echo "Missing in ${'$'}APEX_DIR"; exit 1; }
              fi
            fi
${userStoreCheck}
            echo "VERIFIED:${'$'}HASH_NAME"
        """.trimIndent() + "\n"
    }

    private fun runRootShell(script: String, timeoutSeconds: Long): ShellResult {
        val mmResult = execSu(arrayOf("su", "-mm", "-c", "sh"), script, timeoutSeconds)
        if (!mmResult.timedOut && mmResult.exitCode != 0 && isSuMmUnsupported(mmResult.output)) {
            return execSu(arrayOf("su", "-c", "sh"), script, timeoutSeconds)
        }
        return mmResult
    }

    private fun isSuMmUnsupported(output: String): Boolean {
        if (output.isBlank()) return true
        val lower = output.lowercase(Locale.US)
        return lower.contains("unknown option") ||
            lower.contains("invalid option") ||
            lower.contains("unrecognized option") ||
            lower.contains("usage:") ||
            lower.contains("-mm")
    }

    private fun execSu(command: Array<String>, script: String, timeoutSeconds: Long): ShellResult {
        return try {
            val process = ProcessBuilder(*command)
                .redirectErrorStream(true)
                .start()
            process.outputStream.bufferedWriter(Charsets.UTF_8).use { writer ->
                writer.write(script)
                writer.flush()
            }
            val completed = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
            if (!completed) {
                process.destroyForcibly()
                return ShellResult(exitCode = -1, output = "Timed out", timedOut = true)
            }
            val output = process.inputStream.bufferedReader().use { it.readText() }.trim()
            ShellResult(exitCode = process.exitValue(), output = output, timedOut = false)
        } catch (e: Exception) {
            ShellResult(exitCode = -1, output = e.message ?: "exec failed", timedOut = false)
        }
    }
}
