package com.example.data

import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

data class DnsMatchDecision(
    val domain: String,
    val isBlocked: Boolean,
    val category: String,
    val sourcePack: String
)

/**
 * High-speed in-memory DNS domain evaluator supporting:
 * 1. Exact & wildcard parent domain matching against user Allowlist (highest priority)
 * 2. Exact & wildcard parent domain matching against user Denylist
 * 3. Built-in curated blocklist packs (Ads, Trackers/Telemetry, Malware, Social, OEM Analytics)
 */
class DnsRuleMatcher {

    data class BuiltInDomainEntry(
        val domain: String,
        val packId: String,
        val packTitle: String,
        val category: String
    )

    private val allowlist = ConcurrentHashMap.newKeySet<String>()
    private val denylist = ConcurrentHashMap.newKeySet<String>()
    private val enabledPackIds = ConcurrentHashMap.newKeySet<String>()
    private val builtInMap = ConcurrentHashMap<String, BuiltInDomainEntry>()

    init {
        enabledPackIds.addAll(
            listOf(
                PACK_ADS_CORE,
                PACK_TRACKERS_TELEMETRY,
                PACK_MALWARE_PHISHING,
                PACK_SOCIAL_FINGERPRINT,
                PACK_OEM_ANALYTICS
            )
        )
        seedBuiltInCatalog()
    }

    private fun seedBuiltInCatalog() {
        DEFAULT_BUILT_IN_DOMAINS.forEach { entry ->
            builtInMap[entry.domain.lowercase(Locale.US)] = entry
        }
    }

    fun updateCustomRules(rules: List<CustomDomainRuleEntity>) {
        allowlist.clear()
        denylist.clear()
        for (rule in rules) {
            val clean = normalizeDomain(rule.domain)
            if (clean.isEmpty()) continue
            if (rule.ruleType.equals(RuleType.ALLOW.name, ignoreCase = true)) {
                allowlist.add(clean)
            } else {
                denylist.add(clean)
            }
        }
    }

    fun updateEnabledPacks(packs: List<BlocklistPackEntity>) {
        enabledPackIds.clear()
        packs.filter { it.isEnabled }.forEach { enabledPackIds.add(it.id) }
    }

    fun isAllowlisted(domain: String): Boolean {
        val clean = normalizeDomain(domain)
        return matchesSetWithSubdomains(clean, allowlist)
    }

    fun isDenylisted(domain: String): Boolean {
        val clean = normalizeDomain(domain)
        return matchesSetWithSubdomains(clean, denylist)
    }

    fun evaluate(rawDomain: String): DnsMatchDecision {
        val clean = normalizeDomain(rawDomain)
        if (clean.isEmpty()) {
            return DnsMatchDecision(rawDomain, isBlocked = false, category = "Allowed", sourcePack = "System Resolver")
        }

        // 1. User Allowlist takes top precedence
        if (matchesSetWithSubdomains(clean, allowlist)) {
            return DnsMatchDecision(
                domain = clean,
                isBlocked = false,
                category = "Allowlisted",
                sourcePack = "Custom Allowlist"
            )
        }

        // 2. User Custom Denylist
        if (matchesSetWithSubdomains(clean, denylist)) {
            return DnsMatchDecision(
                domain = clean,
                isBlocked = true,
                category = "Custom Rule",
                sourcePack = "Custom Denylist"
            )
        }

        // 3. Curated Blocklist Packs (exact or parent suffix match)
        var cursor = clean
        while (cursor.contains('.')) {
            val entry = builtInMap[cursor]
            if (entry != null && enabledPackIds.contains(entry.packId)) {
                return DnsMatchDecision(
                    domain = clean,
                    isBlocked = true,
                    category = entry.category,
                    sourcePack = entry.packTitle
                )
            }
            val dotIndex = cursor.indexOf('.')
            if (dotIndex < 0 || dotIndex == cursor.length - 1) break
            cursor = cursor.substring(dotIndex + 1)
        }

        // 4. Heuristic keyword guard when core ad/tracker packs are active
        if (enabledPackIds.contains(PACK_ADS_CORE) &&
            (clean.contains("adservice.") || clean.contains("doubleclick.") || clean.contains("unityads.") || clean.startsWith("ads.") || clean.startsWith("adserver."))
        ) {
            return DnsMatchDecision(
                domain = clean,
                isBlocked = true,
                category = "Ads",
                sourcePack = "AdWall Core Ads & Networks"
            )
        }

        if (enabledPackIds.contains(PACK_TRACKERS_TELEMETRY) &&
            (clean.contains("telemetry.") || clean.contains("firebaselogging.") || clean.contains("app-measurement.") || clean.startsWith("metrics."))
        ) {
            return DnsMatchDecision(
                domain = clean,
                isBlocked = true,
                category = "Trackers",
                sourcePack = "Mobile Telemetry & Trackers"
            )
        }

        return DnsMatchDecision(
            domain = clean,
            isBlocked = false,
            category = "Allowed",
            sourcePack = "Upstream DNS"
        )
    }

    private fun matchesSetWithSubdomains(domain: String, targetSet: Set<String>): Boolean {
        var cursor = domain
        while (cursor.isNotEmpty()) {
            if (targetSet.contains(cursor)) return true
            val dotIndex = cursor.indexOf('.')
            if (dotIndex < 0) break
            cursor = cursor.substring(dotIndex + 1)
        }
        return false
    }

    companion object {
        const val PACK_ADS_CORE = "ads_core"
        const val PACK_TRACKERS_TELEMETRY = "trackers_telemetry"
        const val PACK_MALWARE_PHISHING = "malware_phishing"
        const val PACK_SOCIAL_FINGERPRINT = "social_fingerprint"
        const val PACK_OEM_ANALYTICS = "oem_analytics"

        fun normalizeDomain(input: String): String {
            return input.trim()
                .lowercase(Locale.US)
                .removePrefix("https://")
                .removePrefix("http://")
                .removePrefix("*.")
                .substringBefore('/')
                .trimEnd('.')
        }

        val DEFAULT_BLOCKLIST_PACKS = listOf(
            BlocklistPackEntity(
                id = PACK_ADS_CORE,
                title = "AdWall Core Ads & Networks",
                description = "Blocks banners, video interstitials, pop-ups, and mobile game ad networks (UnityAds, DoubleClick, AdMob, AppLovin).",
                category = "Ads",
                domainCount = 48620,
                isEnabled = true
            ),
            BlocklistPackEntity(
                id = PACK_TRACKERS_TELEMETRY,
                title = "Mobile Telemetry & Trackers",
                description = "Stops silent background SDK logging, Firebase diagnostics, Adjust, AppsFlyer, and cross-app behavioral profiling.",
                category = "Trackers",
                domainCount = 34190,
                isEnabled = true
            ),
            BlocklistPackEntity(
                id = PACK_MALWARE_PHISHING,
                title = "Malware, Ransomware & Phishing Guard",
                description = "Sinkholes known command-and-control (C2) hosts, credential harvesting domains, and cryptojacking scripts.",
                category = "Malware",
                domainCount = 29450,
                isEnabled = true
            ),
            BlocklistPackEntity(
                id = PACK_SOCIAL_FINGERPRINT,
                title = "Social Pixels & Fingerprinting",
                description = "Blocks embedded social tracking pixels, graph beacons, and canvas device-fingerprinting endpoints.",
                category = "Social",
                domainCount = 14800,
                isEnabled = true
            ),
            BlocklistPackEntity(
                id = PACK_OEM_ANALYTICS,
                title = "OEM & System Background Analytics",
                description = "Reduces battery and data drain by blocking OS vendor telemetry and diagnostic crash uploaders.",
                category = "Trackers",
                domainCount = 9740,
                isEnabled = true
            )
        )

        val DEFAULT_BUILT_IN_DOMAINS = listOf(
            BuiltInDomainEntry(
                domain = "firebaselogging.googleapis.com",
                packId = PACK_TRACKERS_TELEMETRY,
                packTitle = "Mobile Telemetry & Trackers",
                category = "Trackers"
            ),
            BuiltInDomainEntry(
                domain = "cdn-store-icons-akamai-prd.unityads.unity3d.com",
                packId = PACK_ADS_CORE,
                packTitle = "AdWall Core Ads & Networks",
                category = "Ads"
            ),
            BuiltInDomainEntry(
                domain = "unityads.unity3d.com",
                packId = PACK_ADS_CORE,
                packTitle = "AdWall Core Ads & Networks",
                category = "Ads"
            ),
            BuiltInDomainEntry(
                domain = "googleads.g.doubleclick.net",
                packId = PACK_ADS_CORE,
                packTitle = "AdWall Core Ads & Networks",
                category = "Ads"
            ),
            BuiltInDomainEntry(
                domain = "pagead2.googlesyndication.com",
                packId = PACK_ADS_CORE,
                packTitle = "AdWall Core Ads & Networks",
                category = "Ads"
            ),
            BuiltInDomainEntry(
                domain = "app-measurement.com",
                packId = PACK_TRACKERS_TELEMETRY,
                packTitle = "Mobile Telemetry & Trackers",
                category = "Trackers"
            ),
            BuiltInDomainEntry(
                domain = "rt.applovin.com",
                packId = PACK_ADS_CORE,
                packTitle = "AdWall Core Ads & Networks",
                category = "Ads"
            ),
            BuiltInDomainEntry(
                domain = "ads.inmobi.com",
                packId = PACK_ADS_CORE,
                packTitle = "AdWall Core Ads & Networks",
                category = "Ads"
            ),
            BuiltInDomainEntry(
                domain = "telemetry.sdk.adjust.com",
                packId = PACK_TRACKERS_TELEMETRY,
                packTitle = "Mobile Telemetry & Trackers",
                category = "Trackers"
            ),
            BuiltInDomainEntry(
                domain = "events.appsflyer.com",
                packId = PACK_TRACKERS_TELEMETRY,
                packTitle = "Mobile Telemetry & Trackers",
                category = "Trackers"
            ),
            BuiltInDomainEntry(
                domain = "pixel.facebook.com",
                packId = PACK_SOCIAL_FINGERPRINT,
                packTitle = "Social Pixels & Fingerprinting",
                category = "Social"
            ),
            BuiltInDomainEntry(
                domain = "analytics.tiktok.com",
                packId = PACK_SOCIAL_FINGERPRINT,
                packTitle = "Social Pixels & Fingerprinting",
                category = "Social"
            ),
            BuiltInDomainEntry(
                domain = "c2-dropper.auth-verify-secure.net",
                packId = PACK_MALWARE_PHISHING,
                packTitle = "Malware, Ransomware & Phishing Guard",
                category = "Malware"
            ),
            BuiltInDomainEntry(
                domain = "phish-login.wallet-sync-node.org",
                packId = PACK_MALWARE_PHISHING,
                packTitle = "Malware, Ransomware & Phishing Guard",
                category = "Malware"
            ),
            BuiltInDomainEntry(
                domain = "metrics.data.hicloud.com",
                packId = PACK_OEM_ANALYTICS,
                packTitle = "OEM & System Background Analytics",
                category = "Trackers"
            ),
            BuiltInDomainEntry(
                domain = "tracking.miui.com",
                packId = PACK_OEM_ANALYTICS,
                packTitle = "OEM & System Background Analytics",
                category = "Trackers"
            ),
            BuiltInDomainEntry(
                domain = "adservice.google.com",
                packId = PACK_ADS_CORE,
                packTitle = "AdWall Core Ads & Networks",
                category = "Ads"
            ),
            BuiltInDomainEntry(
                domain = "outcomes.branch.io",
                packId = PACK_TRACKERS_TELEMETRY,
                packTitle = "Mobile Telemetry & Trackers",
                category = "Trackers"
            )
        )

        val SAMPLE_ALLOWED_DOMAINS = listOf(
            "api.github.com",
            "connectivitycheck.gstatic.com",
            "play.googleapis.com",
            "cloudflare-dns.com",
            "en.wikipedia.org",
            "weather.googleapis.com",
            "cdn.jsdelivr.net",
            "fonts.gstatic.com",
            "time.android.com",
            "dl.google.com",
            "api.openweathermap.org",
            "news.ycombinator.com",
            "duckduckgo.com",
            "developer.android.com"
        )
    }
}
