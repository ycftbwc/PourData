package com.pourdata.app.dns

import java.io.ByteArrayOutputStream
import java.net.InetAddress

enum class SinkholeMode {
    ZERO_IP,
    NXDOMAIN,
}

data class DnsHeader(
    val id: Int,
    val flags: Int,
    val qdCount: Int,
    val anCount: Int,
    val nsCount: Int,
    val arCount: Int,
)

data class DnsQuestion(
    val name: String,
    val qType: Int,
    val qClass: Int,
)

data class ParsedDnsQuery(
    val header: DnsHeader,
    val question: DnsQuestion,
    val questionEndOffset: Int,
    val rawBytes: ByteArray,
)

object DnsPacket {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val TYPE_SVCB = 64
    const val TYPE_HTTPS = 65
    const val CLASS_IN = 1

    private const val HEADER_SIZE = 12
    private const val SINKHOLE_TTL_SECONDS = 60

    fun parseQuery(data: ByteArray, length: Int = data.size): ParsedDnsQuery? {
        if (length < HEADER_SIZE || length > data.size) return null

        val header = DnsHeader(
            id = readUInt16(data, 0),
            flags = readUInt16(data, 2),
            qdCount = readUInt16(data, 4),
            anCount = readUInt16(data, 6),
            nsCount = readUInt16(data, 8),
            arCount = readUInt16(data, 10),
        )
        if (header.qdCount < 1) return null

        val labels = StringBuilder()
        var offset = HEADER_SIZE
        var endOfNameOffset = -1
        var jumped = false
        val visitedOffsets = HashSet<Int>()

        while (true) {
            if (offset < 0 || offset >= length) return null
            if (!visitedOffsets.add(offset)) return null

            val len = data[offset].toInt() and 0xFF
            when {
                len == 0 -> {
                    if (!jumped) {
                        endOfNameOffset = offset + 1
                    }
                    break
                }
                (len and 0xC0) == 0xC0 -> {
                    if (offset + 1 >= length) return null
                    if (!jumped) {
                        endOfNameOffset = offset + 2
                        jumped = true
                    }
                    val b2 = data[offset + 1].toInt() and 0xFF
                    offset = ((len and 0x3F) shl 8) or b2
                }
                (len and 0xC0) != 0 -> return null
                else -> {
                    if (offset + 1 + len > length) return null
                    if (labels.isNotEmpty()) labels.append('.')
                    for (i in 0 until len) {
                        labels.append((data[offset + 1 + i].toInt() and 0xFF).toChar())
                    }
                    offset += 1 + len
                }
            }
        }

        if (endOfNameOffset < 0 || endOfNameOffset + 4 > length) return null

        val qType = readUInt16(data, endOfNameOffset)
        val qClass = readUInt16(data, endOfNameOffset + 2)
        val questionEndOffset = endOfNameOffset + 4

        return ParsedDnsQuery(
            header = header,
            question = DnsQuestion(
                name = labels.toString(),
                qType = qType,
                qClass = qClass,
            ),
            questionEndOffset = questionEndOffset,
            rawBytes = data.copyOf(length),
        )
    }

    fun buildQuery(domain: String, qType: Int = TYPE_A, id: Int = 0x1234): ByteArray {
        val out = ByteArrayOutputStream()
        writeUInt16(out, id)
        writeUInt16(out, 0x0100) // Standard query, RD=1
        writeUInt16(out, 1)      // QDCOUNT=1
        writeUInt16(out, 0)      // ANCOUNT=0
        writeUInt16(out, 0)      // NSCOUNT=0
        writeUInt16(out, 0)      // ARCOUNT=0

        val cleanDomain = domain.trim().trimEnd('.')
        if (cleanDomain.isNotEmpty()) {
            for (label in cleanDomain.split('.')) {
                if (label.isEmpty()) continue
                val bytes = label.toByteArray(Charsets.US_ASCII)
                out.write(bytes.size and 0x3F)
                out.write(bytes, 0, bytes.size.coerceAtMost(63))
            }
        }
        out.write(0) // Root label
        writeUInt16(out, qType)
        writeUInt16(out, CLASS_IN)
        return out.toByteArray()
    }

    fun buildSinkholeResponse(
        query: ParsedDnsQuery,
        mode: SinkholeMode = SinkholeMode.ZERO_IP,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        val rdAndOpcode = query.header.flags and 0x7900
        val baseFlags = 0x8080 or rdAndOpcode // QR=1, RA=1

        val isZeroIpType = mode == SinkholeMode.ZERO_IP &&
            (query.question.qType == TYPE_A || query.question.qType == TYPE_AAAA)

        writeUInt16(out, query.header.id)
        if (isZeroIpType) {
            writeUInt16(out, baseFlags) // RCODE=0 (NOERROR)
            writeUInt16(out, 1)         // QDCOUNT=1
            writeUInt16(out, 1)         // ANCOUNT=1
        } else {
            writeUInt16(out, baseFlags or 0x0003) // RCODE=3 (NXDOMAIN)
            writeUInt16(out, 1)                  // QDCOUNT=1
            writeUInt16(out, 0)                  // ANCOUNT=0
        }
        writeUInt16(out, 0) // NSCOUNT=0
        writeUInt16(out, 0) // ARCOUNT=0

        // Copy original question section
        out.write(query.rawBytes, HEADER_SIZE, query.questionEndOffset - HEADER_SIZE)

        if (isZeroIpType) {
            writeUInt16(out, 0xC00C) // Pointer to question name at offset 12
            writeUInt16(out, query.question.qType)
            writeUInt16(out, CLASS_IN)
            writeUInt32(out, SINKHOLE_TTL_SECONDS.toLong())
            val rdLength = if (query.question.qType == TYPE_A) 4 else 16
            writeUInt16(out, rdLength)
            repeat(rdLength) { out.write(0) }
        }

        return out.toByteArray()
    }

    fun buildEmptyNoErrorResponse(query: ParsedDnsQuery): ByteArray {
        val out = ByteArrayOutputStream()
        val rdAndOpcode = query.header.flags and 0x7900
        val flags = 0x8080 or rdAndOpcode // QR=1, RA=1, RCODE=0 (NOERROR)

        writeUInt16(out, query.header.id)
        writeUInt16(out, flags)
        writeUInt16(out, 1) // QDCOUNT=1
        writeUInt16(out, 0) // ANCOUNT=0
        writeUInt16(out, 0) // NSCOUNT=0
        writeUInt16(out, 0) // ARCOUNT=0

        // Copy original question section
        out.write(query.rawBytes, HEADER_SIZE, query.questionEndOffset - HEADER_SIZE)
        return out.toByteArray()
    }

    fun extractResolvedAddresses(responseBytes: ByteArray, length: Int = responseBytes.size): Pair<String, List<InetAddress>>? {
        if (length < HEADER_SIZE || length > responseBytes.size) return null
        val flags = readUInt16(responseBytes, 2)
        // Must be a response (QR=1) with NOERROR (RCODE=0)
        if ((flags and 0x8000) == 0 || (flags and 0x000F) != 0) return null

        val parsedQuery = parseQuery(responseBytes, length) ?: return null
        val qdCount = parsedQuery.header.qdCount
        val anCount = parsedQuery.header.anCount
        if (anCount <= 0) return null

        var offset = parsedQuery.questionEndOffset
        // Skip any additional questions beyond the first
        for (q in 1 until qdCount) {
            offset = skipDnsName(responseBytes, offset, length)
            if (offset < 0 || offset + 4 > length) return null
            offset += 4
        }

        val addresses = ArrayList<InetAddress>(anCount)
        for (i in 0 until anCount) {
            offset = skipDnsName(responseBytes, offset, length)
            if (offset < 0 || offset + 10 > length) break
            val type = readUInt16(responseBytes, offset)
            val rrClass = readUInt16(responseBytes, offset + 2)
            // skip TTL (4 bytes)
            val rdLength = readUInt16(responseBytes, offset + 8)
            offset += 10
            if (offset + rdLength > length) break

            if (rrClass == CLASS_IN && ((type == TYPE_A && rdLength == 4) || (type == TYPE_AAAA && rdLength == 16))) {
                try {
                    val addrBytes = responseBytes.copyOfRange(offset, offset + rdLength)
                    val addr = InetAddress.getByAddress(addrBytes)
                    if (!addr.isAnyLocalAddress && !addr.isLoopbackAddress) {
                        addresses.add(addr)
                    }
                } catch (_: Exception) {
                }
            }
            offset += rdLength
        }

        val host = parsedQuery.question.name.trim().trimEnd('.').lowercase()
        return if (host.isNotEmpty() && addresses.isNotEmpty()) host to addresses else null
    }

    private fun skipDnsName(data: ByteArray, startOffset: Int, length: Int): Int {
        var offset = startOffset
        var hops = 0
        while (offset in 0 until length && hops < 128) {
            val len = data[offset].toInt() and 0xFF
            when {
                len == 0 -> return offset + 1
                (len and 0xC0) == 0xC0 -> {
                    if (offset + 1 >= length) return -1
                    return offset + 2
                }
                (len and 0xC0) != 0 -> return -1
                else -> {
                    offset += 1 + len
                    hops++
                }
            }
        }
        return -1
    }

    private fun readUInt16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }

    private fun writeUInt16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun writeUInt32(out: ByteArrayOutputStream, value: Long) {
        out.write(((value ushr 24) and 0xFF).toInt())
        out.write(((value ushr 16) and 0xFF).toInt())
        out.write(((value ushr 8) and 0xFF).toInt())
        out.write((value and 0xFF).toInt())
    }
}
