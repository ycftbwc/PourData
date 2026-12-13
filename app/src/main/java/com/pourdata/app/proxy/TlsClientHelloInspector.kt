package com.pourdata.app.proxy

import java.nio.charset.StandardCharsets

data class TlsClientHelloInfo(
    val sniHostname: String?,
    val alpnProtocols: List<String>,
    val isTls: Boolean
)

object TlsClientHelloInspector {

    private val HTTP_METHODS = listOf(
        "GET ",
        "POST ",
        "HEAD ",
        "PUT ",
        "DELETE ",
        "OPTIONS ",
        "PATCH ",
        "CONNECT "
    )

    private val NON_HTTP_PORTS = setOf(
        25, 110, 143, 465, 587, 993, 995, 1883, 5222, 8883
    )

    fun inspectClientHello(data: ByteArray, length: Int = data.size): TlsClientHelloInfo {
        val len = minOf(length, data.size)
        if (len < 9) {
            return TlsClientHelloInfo(sniHostname = null, alpnProtocols = emptyList(), isTls = false)
        }

        // TLS record header: type (1 byte) = 0x16 (Handshake), version (2 bytes), record length (2 bytes)
        val recordType = data[0].toInt() and 0xFF
        if (recordType != 0x16) {
            return TlsClientHelloInfo(sniHostname = null, alpnProtocols = emptyList(), isTls = false)
        }

        // Handshake header starts at offset 5: msg_type (1 byte) = 0x01 (ClientHello), length (3 bytes)
        val handshakeType = data[5].toInt() and 0xFF
        if (handshakeType != 0x01) {
            return TlsClientHelloInfo(sniHostname = null, alpnProtocols = emptyList(), isTls = true)
        }

        // ClientHello body starts at offset 9:
        // client_version (2 bytes) + random (32 bytes) = 34 bytes -> offset 43
        var pos = 9 + 2 + 32
        if (pos >= len) {
            return TlsClientHelloInfo(sniHostname = null, alpnProtocols = emptyList(), isTls = true)
        }

        // Session ID length (1 byte)
        val sessionIdLen = data[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > len) {
            return TlsClientHelloInfo(sniHostname = null, alpnProtocols = emptyList(), isTls = true)
        }

        // Cipher suites length (2 bytes)
        val cipherSuitesLen = readUint16(data, pos)
        pos += 2 + cipherSuitesLen
        if (pos + 1 > len) {
            return TlsClientHelloInfo(sniHostname = null, alpnProtocols = emptyList(), isTls = true)
        }

        // Compression methods length (1 byte)
        val compressionMethodsLen = data[pos].toInt() and 0xFF
        pos += 1 + compressionMethodsLen
        if (pos + 2 > len) {
            return TlsClientHelloInfo(sniHostname = null, alpnProtocols = emptyList(), isTls = true)
        }

        // Extensions total length (2 bytes)
        val extensionsLen = readUint16(data, pos)
        pos += 2
        val extensionsEnd = minOf(pos + extensionsLen, len)

        var sniHostname: String? = null
        val alpnProtocols = mutableListOf<String>()

        while (pos + 4 <= extensionsEnd) {
            val extType = readUint16(data, pos)
            val extLen = readUint16(data, pos + 2)
            pos += 4
            if (pos + extLen > extensionsEnd) {
                break
            }

            when (extType) {
                0x0000 -> {
                    // SNI extension
                    if (extLen >= 5 && pos + 2 <= extensionsEnd) {
                        val sniListLen = readUint16(data, pos)
                        var sniPos = pos + 2
                        val sniEnd = minOf(sniPos + sniListLen, pos + extLen)
                        while (sniPos + 3 <= sniEnd) {
                            val nameType = data[sniPos].toInt() and 0xFF
                            val nameLen = readUint16(data, sniPos + 1)
                            sniPos += 3
                            if (sniPos + nameLen > sniEnd) break
                            if (nameType == 0x00 && nameLen > 0) {
                                sniHostname = String(data, sniPos, nameLen, StandardCharsets.UTF_8)
                                break
                            }
                            sniPos += nameLen
                        }
                    }
                }
                0x0010 -> {
                    // ALPN extension
                    if (extLen >= 2 && pos + 2 <= extensionsEnd) {
                        val alpnListLen = readUint16(data, pos)
                        var alpnPos = pos + 2
                        val alpnEnd = minOf(alpnPos + alpnListLen, pos + extLen)
                        while (alpnPos + 1 <= alpnEnd) {
                            val protoLen = data[alpnPos].toInt() and 0xFF
                            alpnPos += 1
                            if (protoLen <= 0 || alpnPos + protoLen > alpnEnd) break
                            alpnProtocols.add(String(data, alpnPos, protoLen, StandardCharsets.UTF_8))
                            alpnPos += protoLen
                        }
                    }
                }
            }

            pos += extLen
        }

        return TlsClientHelloInfo(
            sniHostname = sniHostname,
            alpnProtocols = alpnProtocols,
            isTls = true
        )
    }

    fun parseTlsAlertDescription(data: ByteArray, length: Int = data.size): Int? {
        val len = minOf(length, data.size)
        if (len < 7) return null
        val recordType = data[0].toInt() and 0xFF
        if (recordType != 0x15) return null
        return data[6].toInt() and 0xFF
    }

    fun isLikelyHttpPlaintext(data: ByteArray, length: Int = data.size): Boolean {
        val len = minOf(length, data.size)
        if (len < 4) return false
        val prefix = String(data, 0, minOf(len, 16), StandardCharsets.US_ASCII)
        return HTTP_METHODS.any { prefix.startsWith(it) }
    }

    fun isNonHttpPort(port: Int): Boolean {
        return port in NON_HTTP_PORTS
    }

    /**
     * Returns true when the client advertised ALPN protocols and NONE of them is "http/1.1"
     * (e.g. "h2"-only, gRPC, or custom binary protocols) so MITM must be skipped.
     */
    fun shouldBypassAlpn(alpnProtocols: List<String>): Boolean {
        return alpnProtocols.isNotEmpty() &&
            alpnProtocols.none { it.equals("http/1.1", ignoreCase = true) }
    }

    private fun readUint16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }
}
