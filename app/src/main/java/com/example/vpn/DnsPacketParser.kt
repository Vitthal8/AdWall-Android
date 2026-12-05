package com.example.vpn

/**
 * Full IPv4 + UDP DNS packet parser, upstream DNS response wrapper,
 * and 0.0.0.0 / NXDOMAIN sinkhole response builder for AdWallVpnService.
 */
object DnsPacketParser {

    data class ParsedDnsQuery(
        val domain: String,
        val transactionId: Int,
        val queryType: Int,
        val ipHeaderLength: Int,
        val dnsPayloadOffset: Int,
        val dnsPayloadLength: Int
    )

    /**
     * Parses a raw IPv4 UDP packet destined to port 53 and extracts the queried domain name
     * along with the raw DNS payload offset/length for upstream forwarding.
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
        val dnsPayloadLen = length - dnsOffset
        if (dnsPayloadLen < 12) return null

        val transactionId = ((packet[dnsOffset].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 1].toInt() and 0xFF)
        val flags = ((packet[dnsOffset + 2].toInt() and 0xFF) shl 8) or (packet[dnsOffset + 3].toInt() and 0xFF)

        // Ensure QR bit is 0 (standard query)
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
            ipHeaderLength = ihl,
            dnsPayloadOffset = dnsOffset,
            dnsPayloadLength = dnsPayloadLen
        )
    }

    /**
     * Extracts the raw DNS payload bytes from a TUN IPv4 UDP packet to forward over a protected DatagramSocket.
     */
    fun extractDnsPayload(packet: ByteArray, parsed: ParsedDnsQuery): ByteArray {
        val payload = ByteArray(parsed.dnsPayloadLength)
        System.arraycopy(packet, parsed.dnsPayloadOffset, payload, 0, parsed.dnsPayloadLength)
        return payload
    }

    /**
     * Wraps a raw DNS response payload received from an upstream DNS server (e.g. 1.1.1.1 / 8.8.8.8)
     * into a valid IPv4 + UDP packet addressed back to the requesting client on the TUN interface.
     */
    fun buildUpstreamIpv4Response(
        requestPacket: ByteArray,
        ipHeaderLength: Int,
        dnsResponsePayload: ByteArray,
        dnsResponseLength: Int
    ): ByteArray {
        val udpHeaderLen = 8
        val totalLength = ipHeaderLength + udpHeaderLen + dnsResponseLength
        val response = ByteArray(totalLength)

        // Copy original IP header
        System.arraycopy(requestPacket, 0, response, 0, ipHeaderLength)

        // Swap IPv4 source and destination IP addresses
        for (i in 0..3) {
            response[12 + i] = requestPacket[16 + i]
            response[16 + i] = requestPacket[12 + i]
        }

        // Set IPv4 total length and clear fragmentation flags
        response[2] = ((totalLength ushr 8) and 0xFF).toByte()
        response[3] = (totalLength and 0xFF).toByte()
        response[6] = 0x40.toByte()
        response[7] = 0x00.toByte()
        response[8] = 64.toByte() // TTL

        // Recompute IPv4 header checksum
        response[10] = 0
        response[11] = 0
        val ipChecksum = computeIpv4Checksum(response, ipHeaderLength)
        response[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        response[11] = (ipChecksum and 0xFF).toByte()

        // Build UDP header (swap source and destination ports)
        val udpOffset = ipHeaderLength
        response[udpOffset] = requestPacket[udpOffset + 2]
        response[udpOffset + 1] = requestPacket[udpOffset + 3]
        response[udpOffset + 2] = requestPacket[udpOffset]
        response[udpOffset + 3] = requestPacket[udpOffset + 1]

        val udpLength = udpHeaderLen + dnsResponseLength
        response[udpOffset + 4] = ((udpLength ushr 8) and 0xFF).toByte()
        response[udpOffset + 5] = (udpLength and 0xFF).toByte()
        // UDP checksum 0 (valid for IPv4)
        response[udpOffset + 6] = 0
        response[udpOffset + 7] = 0

        // Copy DNS response payload
        System.arraycopy(
            dnsResponsePayload,
            0,
            response,
            ipHeaderLength + udpHeaderLen,
            dnsResponseLength
        )

        return response
    }

    /**
     * Builds a synthesized IPv4 UDP DNS response for a blocked domain:
     * - For Type A (1) queries: returns 0.0.0.0
     * - For Type AAAA (28) IPv6 queries: returns :: (16 zero bytes)
     * - For HTTPS/SVCB (65) or other record types: returns NXDOMAIN (RCode 3) with 0 answers so browsers immediately abort ad connections.
     */
    fun buildSinkholeIpv4Response(requestPacket: ByteArray, requestLength: Int): ByteArray? {
        val parsed = parseIpv4UdpDnsQuery(requestPacket, requestLength) ?: return null
        val ihl = parsed.ipHeaderLength
        val dnsOffset = parsed.dnsPayloadOffset
        val dnsQueryLen = parsed.dnsPayloadLength
        if (dnsQueryLen < 12) return null

        // Locate end of Question section (QNAME + QTYPE + QCLASS) to strip EDNS0 OPT pseudo-records
        var pos = dnsOffset + 12
        while (pos < requestLength) {
            val labelLen = requestPacket[pos].toInt() and 0xFF
            pos++
            if (labelLen == 0) break
            pos += labelLen
        }
        val cleanQuestionEnd = (pos + 4).coerceAtMost(requestLength)
        val cleanDnsQueryLen = cleanQuestionEnd - dnsOffset

        val answerBytes: ByteArray = when (parsed.queryType) {
            1 -> { // Type A -> 0.0.0.0
                byteArrayOf(
                    0xC0.toByte(), 0x0C.toByte(),
                    0x00, 0x01,
                    0x00, 0x01,
                    0x00, 0x00, 0x00, 0x3C,
                    0x00, 0x04,
                    0x00, 0x00, 0x00, 0x00
                )
            }
            28 -> { // Type AAAA (IPv6) -> :: (16 bytes of 0x00)
                byteArrayOf(
                    0xC0.toByte(), 0x0C.toByte(),
                    0x00, 0x1C,
                    0x00, 0x01,
                    0x00, 0x00, 0x00, 0x3C,
                    0x00, 0x10,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                )
            }
            else -> { // HTTPS (65), SVCB (64), CNAME, etc. -> Empty answer with NXDOMAIN
                ByteArray(0)
            }
        }

        val dnsResponseLen = cleanDnsQueryLen + answerBytes.size
        val dnsPayload = ByteArray(dnsResponseLen)
        System.arraycopy(requestPacket, dnsOffset, dnsPayload, 0, cleanDnsQueryLen)
        if (answerBytes.isNotEmpty()) {
            System.arraycopy(answerBytes, 0, dnsPayload, cleanDnsQueryLen, answerBytes.size)
        }

        // Standard query response flags
        if (answerBytes.isNotEmpty()) {
            // QR=1, AA=1, RA=1, RCODE=0 (No error, pointing to 0.0.0.0 / ::)
            dnsPayload[2] = 0x85.toByte()
            dnsPayload[3] = 0x80.toByte()
            dnsPayload[6] = 0x00
            dnsPayload[7] = 0x01 // ANCOUNT = 1
        } else {
            // QR=1, RA=1, RCODE=3 (NXDOMAIN)
            dnsPayload[2] = 0x81.toByte()
            dnsPayload[3] = 0x83.toByte()
            dnsPayload[6] = 0x00
            dnsPayload[7] = 0x00 // ANCOUNT = 0
        }
        // Clear NSCOUNT and ARCOUNT (since we stripped any trailing EDNS OPT records)
        dnsPayload[8] = 0x00
        dnsPayload[9] = 0x00
        dnsPayload[10] = 0x00
        dnsPayload[11] = 0x00

        return buildUpstreamIpv4Response(
            requestPacket = requestPacket,
            ipHeaderLength = ihl,
            dnsResponsePayload = dnsPayload,
            dnsResponseLength = dnsResponseLen
        )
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
