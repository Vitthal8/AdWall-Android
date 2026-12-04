package com.example.vpn

/**
 * Lightweight IPv4 + UDP DNS packet parser and 0.0.0.0 sinkhole response builder
 * for the local AdWall VpnService TUN interface.
 */
object DnsPacketParser {

    data class ParsedDnsQuery(
        val domain: String,
        val transactionId: Int,
        val queryType: Int,
        val ipHeaderLength: Int
    )

    /**
     * Parses a raw IPv4 UDP packet destined to port 53 and extracts the queried domain name.
     */
    fun parseIpv4UdpDnsQuery(packet: ByteArray, length: Int): ParsedDnsQuery? {
        if (length < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (length < ihl + 8 + 12) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != 17) return null // 17 = UDP

        val destPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
        if (destPort != 53) return null

        val dnsOffset = ihl + 8
        val transactionId = ((packet[dnsOffset].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 1].toInt() and 0xFF)
        val flags = ((packet[dnsOffset + 2].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 3].toInt() and 0xFF)

        // Ensure QR bit is 0 (query)
        if ((flags and 0x8000) != 0) return null

        val qdCount = ((packet[dnsOffset + 4].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 5].toInt() and 0xFF)
        if (qdCount <= 0) return null

        var pos = dnsOffset + 12
        val domainBuilder = StringBuilder()
        while (pos < length) {
            val labelLen = packet[pos].toInt() and 0xFF
            pos++
            if (labelLen == 0) break
            if ((labelLen and 0xC0) != 0 || pos + labelLen > length) return null
            if (domainBuilder.isNotEmpty()) domainBuilder.append('.')
            for (i in 0 until labelLen) {
                domainBuilder.append((packet[pos + i].toInt() and 0xFF).toChar())
            }
            pos += labelLen
        }

        if (domainBuilder.isEmpty() || pos + 4 > length) return null
        val qType = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)

        return ParsedDnsQuery(
            domain = domainBuilder.toString(),
            transactionId = transactionId,
            queryType = qType,
            ipHeaderLength = ihl
        )
    }

    /**
     * Builds a synthesized IPv4 UDP DNS response returning 0.0.0.0 (or NXDOMAIN) for a blocked query.
     */
    fun buildSinkholeIpv4Response(requestPacket: ByteArray, requestLength: Int): ByteArray? {
        val parsed = parseIpv4UdpDnsQuery(requestPacket, requestLength) ?: return null
        val ihl = parsed.ipHeaderLength
        val udpOffset = ihl
        val dnsOffset = ihl + 8
        val dnsQueryLen = requestLength - dnsOffset
        if (dnsQueryLen < 12) return null

        // Append 16-byte A-record answer pointing to 0.0.0.0
        val answerBytes = byteArrayOf(
            0xC0.toByte(), 0x0C.toByte(), // Name pointer to offset 12
            0x00, 0x01,                   // Type A (1)
            0x00, 0x01,                   // Class IN (1)
            0x00, 0x00, 0x00, 0x3C,       // TTL 60 seconds
            0x00, 0x04,                   // RDLENGTH 4 bytes
            0x00, 0x00, 0x00, 0x00        // 0.0.0.0 sinkhole address
        )

        val totalLength = requestLength + answerBytes.size
        val response = ByteArray(totalLength)
        System.arraycopy(requestPacket, 0, response, 0, requestLength)
        System.arraycopy(answerBytes, 0, response, requestLength, answerBytes.size)

        // Swap IPv4 source and destination IP addresses
        for (i in 0..3) {
            response[12 + i] = requestPacket[16 + i]
            response[16 + i] = requestPacket[12 + i]
        }

        // Update IPv4 total length
        response[2] = ((totalLength ushr 8) and 0xFF).toByte()
        response[3] = (totalLength and 0xFF).toByte()
        // Zero and recompute IPv4 header checksum
        response[10] = 0
        response[11] = 0
        val ipChecksum = computeIpv4Checksum(response, ihl)
        response[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        response[11] = (ipChecksum and 0xFF).toByte()

        // Swap UDP source and destination ports
        response[udpOffset] = requestPacket[udpOffset + 2]
        response[udpOffset + 1] = requestPacket[udpOffset + 3]
        response[udpOffset + 2] = requestPacket[udpOffset]
        response[udpOffset + 3] = requestPacket[udpOffset + 1]

        val udpLength = totalLength - ihl
        response[udpOffset + 4] = ((udpLength ushr 8) and 0xFF).toByte()
        response[udpOffset + 5] = (udpLength and 0xFF).toByte()
        // UDP checksum optional in IPv4 (set 0)
        response[udpOffset + 6] = 0
        response[udpOffset + 7] = 0

        // Update DNS Header flags (Standard query response, No error: 0x8180) and ANCOUNT = 1
        response[dnsOffset + 2] = 0x81.toByte()
        response[dnsOffset + 3] = 0x80.toByte()
        response[dnsOffset + 6] = 0x00
        response[dnsOffset + 7] = 0x01

        return response
    }

    private fun computeIpv4Checksum(header: ByteArray, length: Int): Int {
        var sum = 0
        var i = 0
        while (i < length) {
            val word = ((header[i].toInt() and 0xFF) shl 8) or (header[i + 1].toInt() and 0xFF)
            sum += word
            if ((sum and 0xFFFF0000.toInt()) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
            i += 2
        }
        return sum.inv() and 0xFFFF
    }
}
