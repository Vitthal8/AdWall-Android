package com.example

import com.example.data.CustomDomainRuleEntity
import com.example.data.DnsRuleMatcher
import com.example.data.RuleType
import com.example.vpn.DnsPacketParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ExampleUnitTest {

    @Test
    fun `dns rule matcher blocks built-in trackers and respects custom allowlist`() {
        val matcher = DnsRuleMatcher()

        val initialDecision = matcher.evaluate("firebaselogging.googleapis.com")
        assertTrue(initialDecision.isBlocked)
        assertEquals("Trackers", initialDecision.category)

        val unityAdsDecision = matcher.evaluate("cdn-store-icons-akamai-prd.unityads.unity3d.com")
        assertTrue(unityAdsDecision.isBlocked)
        assertEquals("Ads", unityAdsDecision.category)

        // Add custom allowlist rule overriding the built-in block
        matcher.updateCustomRules(
            listOf(
                CustomDomainRuleEntity(
                    domain = "firebaselogging.googleapis.com",
                    ruleType = RuleType.ALLOW.name
                )
            )
        )

        val afterWhitelist = matcher.evaluate("firebaselogging.googleapis.com")
        assertFalse(afterWhitelist.isBlocked)
        assertEquals("Allowlisted", afterWhitelist.category)
    }

    @Test
    fun `dns rule matcher never blocks essential connectivity domains like whatsapp or mtalk`() {
        val matcher = DnsRuleMatcher()

        val criticalDomains = listOf(
            "mtalk.google.com",
            "g.whatsapp.net",
            "graph.facebook.com",
            "locationhistoryaggregates-pa.googleapis.com",
            "www.youtube.com",
            "connectivitycheck.gstatic.com"
        )

        for (domain in criticalDomains) {
            val decision = matcher.evaluate(domain)
            assertFalse("Essential domain $domain must never be blocked", decision.isBlocked)
        }
    }

    @Test
    fun `dns packet parser extracts domain and synthesizes 0_0_0_0 sinkhole response`() {
        val packet = byteArrayOf(
            // IPv4 Header (20 bytes)
            0x45, 0x00, 0x00, 0x35, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
            0x0A, 0x6F, 0xDE.toByte(), 0x01, // Src: 10.111.222.1
            0x0A, 0x6F, 0xDE.toByte(), 0x02, // Dst: 10.111.222.2
            // UDP Header (8 bytes) -> SrcPort 51234, DstPort 53 (0x0035)
            0xC8.toByte(), 0x22, 0x00, 0x35, 0x00, 0x21, 0x00, 0x00,
            // DNS Header (12 bytes) -> ID 0x1A2B, Flags 0x0100, QDCOUNT 1
            0x1A, 0x2B, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // QNAME: 3 'a' 'd' 's' 3 'c' 'o' 'm' 0
            0x03, 'a'.code.toByte(), 'd'.code.toByte(), 's'.code.toByte(),
            0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0x00,
            // QTYPE A (1), QCLASS IN (1)
            0x00, 0x01, 0x00, 0x01
        )

        val parsed = DnsPacketParser.parseIpv4UdpDnsQuery(packet, packet.size)
        assertNotNull(parsed)
        assertEquals("ads.com", parsed?.domain)

        val sinkholeResponse = DnsPacketParser.buildSinkholeIpv4Response(packet, packet.size)
        assertNotNull(sinkholeResponse)
        val resp = sinkholeResponse!!
        assertEquals(0.toByte(), resp[resp.size - 4])
        assertEquals(0.toByte(), resp[resp.size - 3])
        assertEquals(0.toByte(), resp[resp.size - 2])
        assertEquals(0.toByte(), resp[resp.size - 1])
    }
}
