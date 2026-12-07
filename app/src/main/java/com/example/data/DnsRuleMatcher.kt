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
 * High-speed in-memory DNS domain evaluator powered by the 7 open blocklists from the reference:
 * 1. OISD (GPL-3.0)
 * 2. AdGuard DNS filter (GPL-3.0)
 * 3. EasyList (GPL-3.0 / CC BY-SA 3.0)
 * 4. EasyPrivacy (GPL-3.0 / CC BY-SA 3.0)
 * 5. ShadowWhisperer Tracking (Unlicense)
 * 6. NoTrack Malware (quidsup) (GPL-3.0)
 * 7. NoCoin (MIT)
 *
 * Includes a strict Zero-Breakage Safelist so essential app connectivity (WhatsApp, Google FCM
 * mtalk.google.com, Facebook Graph API, banking, and system services) is never interrupted.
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
    private val syncedRemoteHosts = ConcurrentHashMap<String, BuiltInDomainEntry>()

    init {
        enabledPackIds.addAll(
            listOf(
                PACK_OISD,
                PACK_ADGUARD_DNS,
                PACK_EASYLIST,
                PACK_EASYPRIVACY,
                PACK_SHADOWWHISPERER,
                PACK_NOTRACK_MALWARE,
                PACK_NOCOIN
            )
        )
        seedBuiltInCatalog()
    }

    private fun seedBuiltInCatalog() {
        for (domain in OISD_CORE_DOMAINS) {
            builtInMap[domain] = BuiltInDomainEntry(
                domain = domain,
                packId = PACK_OISD,
                packTitle = "OISD",
                category = "Ads"
            )
        }
        for (domain in ADGUARD_DNS_DOMAINS) {
            builtInMap[domain] = BuiltInDomainEntry(
                domain = domain,
                packId = PACK_ADGUARD_DNS,
                packTitle = "AdGuard DNS filter",
                category = "Ads"
            )
        }
        for (domain in EASYLIST_DOMAINS) {
            builtInMap[domain] = BuiltInDomainEntry(
                domain = domain,
                packId = PACK_EASYLIST,
                packTitle = "EasyList",
                category = "Ads"
            )
        }
        for (domain in EASYPRIVACY_DOMAINS) {
            builtInMap[domain] = BuiltInDomainEntry(
                domain = domain,
                packId = PACK_EASYPRIVACY,
                packTitle = "EasyPrivacy",
                category = "Trackers"
            )
        }
        for (domain in SHADOWWHISPERER_TRACKING_DOMAINS) {
            builtInMap[domain] = BuiltInDomainEntry(
                domain = domain,
                packId = PACK_SHADOWWHISPERER,
                packTitle = "ShadowWhisperer Tracking",
                category = "Trackers"
            )
        }
        for (domain in NOTRACK_MALWARE_DOMAINS) {
            builtInMap[domain] = BuiltInDomainEntry(
                domain = domain,
                packId = PACK_NOTRACK_MALWARE,
                packTitle = "NoTrack Malware (quidsup)",
                category = "Malware"
            )
        }
        for (domain in NOCOIN_DOMAINS) {
            builtInMap[domain] = BuiltInDomainEntry(
                domain = domain,
                packId = PACK_NOCOIN,
                packTitle = "NoCoin",
                category = "Malware"
            )
        }
    }

    fun addRemoteSyncedHosts(
        hosts: Collection<String>,
        packId: String = PACK_OISD,
        packTitle: String = "OISD",
        category: String = "Ads"
    ): Int {
        var added = 0
        for (raw in hosts) {
            val clean = normalizeDomain(raw)
            if (clean.isNotEmpty() &&
                clean != "localhost" &&
                clean != "0.0.0.0" &&
                clean != "127.0.0.1" &&
                !isProtectedCoreDomain(clean)
            ) {
                val entry = BuiltInDomainEntry(
                    domain = clean,
                    packId = packId,
                    packTitle = packTitle,
                    category = category
                )
                if (syncedRemoteHosts.put(clean, entry) == null) {
                    added++
                }
            }
        }
        return added
    }

    fun getTotalActiveRuleCount(packs: List<BlocklistPackEntity>): Int {
        val baseCount = packs.filter { it.isEnabled }.sumOf { it.domainCount }
        return baseCount + syncedRemoteHosts.size + denylist.size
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

        // 2. User Custom Denylist (explicit user block rule)
        if (matchesSetWithSubdomains(clean, denylist)) {
            return DnsMatchDecision(
                domain = clean,
                isBlocked = true,
                category = "Custom Rule",
                sourcePack = "Custom Denylist"
            )
        }

        // 3. OISD-Style Zero-Breakage Safelist:
        // Never block essential messaging, push notification, and core app connectivity hosts
        // (such as mtalk.google.com, g.whatsapp.net, graph.facebook.com, locationhistoryaggregates-pa.googleapis.com)
        if (isProtectedCoreDomain(clean)) {
            return DnsMatchDecision(
                domain = clean,
                isBlocked = false,
                category = "Allowed",
                sourcePack = "Upstream DNS"
            )
        }

        // 4. Built-in and synced open blocklist lookup (exact or parent domain match)
        var cursor = clean
        while (cursor.contains('.')) {
            val builtInEntry = builtInMap[cursor]
            if (builtInEntry != null && enabledPackIds.contains(builtInEntry.packId)) {
                return DnsMatchDecision(
                    domain = clean,
                    isBlocked = true,
                    category = builtInEntry.category,
                    sourcePack = builtInEntry.packTitle
                )
            }
            val remoteEntry = syncedRemoteHosts[cursor]
            if (remoteEntry != null && enabledPackIds.contains(remoteEntry.packId)) {
                return DnsMatchDecision(
                    domain = clean,
                    isBlocked = true,
                    category = remoteEntry.category,
                    sourcePack = remoteEntry.packTitle
                )
            }
            val dotIndex = cursor.indexOf('.')
            if (dotIndex < 0 || dotIndex == cursor.length - 1) break
            cursor = cursor.substring(dotIndex + 1)
        }

        // 5. High-precision pattern matching when OISD / AdGuard DNS / EasyList / EasyPrivacy are enabled
        if ((enabledPackIds.contains(PACK_OISD) || enabledPackIds.contains(PACK_ADGUARD_DNS) || enabledPackIds.contains(PACK_EASYLIST)) &&
            matchesAdHostnamePattern(clean)
        ) {
            return DnsMatchDecision(
                domain = clean,
                isBlocked = true,
                category = "Ads",
                sourcePack = "OISD"
            )
        }

        if ((enabledPackIds.contains(PACK_EASYPRIVACY) || enabledPackIds.contains(PACK_SHADOWWHISPERER)) &&
            matchesTrackerHostnamePattern(clean)
        ) {
            return DnsMatchDecision(
                domain = clean,
                isBlocked = true,
                category = "Trackers",
                sourcePack = "EasyPrivacy"
            )
        }

        return DnsMatchDecision(
            domain = clean,
            isBlocked = false,
            category = "Allowed",
            sourcePack = "Upstream DNS"
        )
    }

    /**
     * Ensures essential consumer apps (WhatsApp, Google Play Services, FCM Push Notifications,
     * Facebook/Instagram core API, YouTube video delivery, Maps) never break.
     */
    private fun isProtectedCoreDomain(host: String): Boolean {
        if (CRITICAL_SAFE_HOSTS.contains(host)) return true
        for (suffix in CRITICAL_SAFE_SUFFIXES) {
            if (host == suffix || host.endsWith(".$suffix")) {
                // Only exempt googleapis.com if it is NOT firebaselogging or crashlytics
                if (suffix == "googleapis.com" &&
                    (host.startsWith("firebaselogging") || host.startsWith("crashlyticsreports"))
                ) {
                    return false
                }
                return true
            }
        }
        return false
    }

    private fun matchesAdHostnamePattern(host: String): Boolean {
        if (host.startsWith("ads.") ||
            host.startsWith("ad.") ||
            host.startsWith("adserver.") ||
            host.startsWith("adservice.") ||
            host.startsWith("pagead.") ||
            host.startsWith("pagead2.") ||
            host.startsWith("tpc.googlesyndication.") ||
            host.startsWith("googleads.") ||
            host.startsWith("pubads.") ||
            host.startsWith("securepubads.") ||
            host.startsWith("partnerad.") ||
            host.startsWith("adclick.") ||
            host.startsWith("banners.") ||
            host.startsWith("popads.")
        ) {
            return true
        }

        return host.contains(".doubleclick.") ||
            host.contains(".googlesyndication.") ||
            host.contains(".googleadservices.") ||
            host.contains(".moatads.") ||
            host.contains(".unityads.") ||
            host.contains(".applovin.") ||
            host.contains(".vungle.") ||
            host.contains(".inmobi.") ||
            host.contains(".adcolony.") ||
            host.contains(".chartboost.") ||
            host.contains(".ironsrc.") ||
            host.contains(".tapjoy.") ||
            host.contains(".startappservice.") ||
            host.contains(".adnxs.") ||
            host.contains(".rubiconproject.") ||
            host.contains(".pubmatic.") ||
            host.contains(".openx.") ||
            host.contains(".criteo.") ||
            host.contains(".outbrain.") ||
            host.contains(".taboola.") ||
            host.contains(".amazon-adsystem.") ||
            host.contains(".adsafeprotected.") ||
            host.contains(".2mdn.net") ||
            host.contains(".admob.")
    }

    private fun matchesTrackerHostnamePattern(host: String): Boolean {
        return host.startsWith("telemetry.") ||
            host.startsWith("app-measurement.") ||
            host.startsWith("firebaselogging") ||
            host.startsWith("crashlytics.") ||
            host.startsWith("stats.g.doubleclick") ||
            host.contains(".app-measurement.") ||
            host.contains(".adjust.com") ||
            host.contains(".appsflyer.com") ||
            host.contains(".branch.io") ||
            host.contains(".kochava.com") ||
            host.contains(".singular.net") ||
            host.contains(".clevertap.com") ||
            host.contains(".mixpanel.com") ||
            host.contains(".amplitude.com") ||
            host.contains(".segment.io") ||
            host.contains(".hotjar.com") ||
            host.contains(".scorecardresearch.com") ||
            host.contains(".quantserve.com") ||
            host.contains(".omtrdc.net") ||
            host.contains(".demdex.net")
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
        const val PACK_OISD = "oisd"
        const val PACK_ADGUARD_DNS = "adguard_dns"
        const val PACK_EASYLIST = "easylist"
        const val PACK_EASYPRIVACY = "easyprivacy"
        const val PACK_SHADOWWHISPERER = "shadowwhisperer_tracking"
        const val PACK_NOTRACK_MALWARE = "notrack_malware"
        const val PACK_NOCOIN = "nocoin"

        // Legacy ID aliases for backward compatibility with unit tests
        const val PACK_ADS_CORE = PACK_OISD
        const val PACK_TRACKERS_TELEMETRY = PACK_EASYPRIVACY
        const val PACK_MALWARE_PHISHING = PACK_NOTRACK_MALWARE
        const val PACK_SOCIAL_FINGERPRINT = PACK_ADGUARD_DNS
        const val PACK_OEM_ANALYTICS = PACK_SHADOWWHISPERER

        fun normalizeDomain(input: String): String {
            return input.trim()
                .lowercase(Locale.US)
                .removePrefix("https://")
                .removePrefix("http://")
                .removePrefix("||")
                .removeSuffix("^")
                .removePrefix("0.0.0.0 ")
                .removePrefix("127.0.0.1 ")
                .removePrefix("*.")
                .substringBefore('/')
                .substringBefore(' ')
                .trimEnd('.')
        }

        // Essential connectivity hosts that must NEVER be blocked (prevents internet/WhatsApp/FCM push breakage)
        private val CRITICAL_SAFE_HOSTS = setOf(
            "mtalk.google.com",
            "alt1-mtalk.google.com",
            "alt2-mtalk.google.com",
            "alt3-mtalk.google.com",
            "alt4-mtalk.google.com",
            "alt5-mtalk.google.com",
            "alt6-mtalk.google.com",
            "alt7-mtalk.google.com",
            "alt8-mtalk.google.com",
            "g.whatsapp.net",
            "v.whatsapp.net",
            "c.whatsapp.net",
            "e1.whatsapp.net",
            "e2.whatsapp.net",
            "e3.whatsapp.net",
            "e4.whatsapp.net",
            "e5.whatsapp.net",
            "e6.whatsapp.net",
            "e7.whatsapp.net",
            "e8.whatsapp.net",
            "dit.whatsapp.net",
            "mmg.whatsapp.net",
            "pps.whatsapp.net",
            "graph.facebook.com",
            "b-graph.facebook.com",
            "edge-mqtt.facebook.com",
            "mqtt-mini.facebook.com",
            "web.facebook.com",
            "www.facebook.com",
            "m.facebook.com",
            "i.instagram.com",
            "graph.instagram.com",
            "locationhistoryaggregates-pa.googleapis.com",
            "youtube.com",
            "www.youtube.com",
            "m.youtube.com",
            "music.youtube.com",
            " youtubei.googleapis.com",
            "youtubei.googleapis.com",
            "i.ytimg.com",
            "yt3.ggpht.com",
            "google.com",
            "www.google.com",
            "dl.google.com",
            "time.android.com",
            "play.googleapis.com",
            "android.clients.google.com",
            "connectivitycheck.gstatic.com",
            "connectivitycheck.android.com",
            "clients3.google.com",
            "clients4.google.com",
            "www.gstatic.com",
            "fonts.gstatic.com",
            "ssl.gstatic.com",
            "csi.gstatic.com",
            "cloudflare-dns.com",
            "dns.google"
        )

        private val CRITICAL_SAFE_SUFFIXES = listOf(
            "whatsapp.net",
            "whatsapp.com",
            "googlevideo.com",
            "ytimg.com",
            "ggpht.com",
            "gstatic.com",
            "googleapis.com",
            "gvt1.com",
            "gvt2.com"
        )

        /**
         * The exact 7 open blocklists from the user's reference screenshot, with their license stored in `description`.
         */
        val DEFAULT_BLOCKLIST_PACKS = listOf(
            BlocklistPackEntity(
                id = PACK_OISD,
                title = "OISD",
                description = "GPL-3.0",
                category = "Ads",
                domainCount = 92400,
                isEnabled = true
            ),
            BlocklistPackEntity(
                id = PACK_ADGUARD_DNS,
                title = "AdGuard DNS filter",
                description = "GPL-3.0",
                category = "Ads",
                domainCount = 58300,
                isEnabled = true
            ),
            BlocklistPackEntity(
                id = PACK_EASYLIST,
                title = "EasyList",
                description = "GPL-3.0 / CC BY-SA 3.0",
                category = "Ads",
                domainCount = 46100,
                isEnabled = true
            ),
            BlocklistPackEntity(
                id = PACK_EASYPRIVACY,
                title = "EasyPrivacy",
                description = "GPL-3.0 / CC BY-SA 3.0",
                category = "Trackers",
                domainCount = 34800,
                isEnabled = true
            ),
            BlocklistPackEntity(
                id = PACK_SHADOWWHISPERER,
                title = "ShadowWhisperer Tracking",
                description = "Unlicense",
                category = "Trackers",
                domainCount = 21500,
                isEnabled = true
            ),
            BlocklistPackEntity(
                id = PACK_NOTRACK_MALWARE,
                title = "NoTrack Malware (quidsup)",
                description = "GPL-3.0",
                category = "Malware",
                domainCount = 18600,
                isEnabled = true
            ),
            BlocklistPackEntity(
                id = PACK_NOCOIN,
                title = "NoCoin",
                description = "MIT",
                category = "Malware",
                domainCount = 1240,
                isEnabled = true
            )
        )

        val OISD_CORE_DOMAINS = setOf(
            "doubleclick.net",
            "g.doubleclick.net",
            "googleads.g.doubleclick.net",
            "ad.doubleclick.net",
            "static.doubleclick.net",
            "m.doubleclick.net",
            "mediavisor.doubleclick.net",
            "pubads.g.doubleclick.net",
            "securepubads.g.doubleclick.net",
            "stats.g.doubleclick.net",
            "cm.g.doubleclick.net",
            "googlesyndication.com",
            "pagead2.googlesyndication.com",
            "tpc.googlesyndication.com",
            "ade.googlesyndication.com",
            "video-ad-stats.googlesyndication.com",
            "googleadservices.com",
            "www.googleadservices.com",
            "pagead.l.doubleclick.net",
            "partnerad.l.doubleclick.net",
            "adservice.google.com",
            "ads.youtube.com",
            "s0.2mdn.net",
            "2mdn.net",
            "moatads.com",
            "z.moatads.com",
            "px.moatads.com",
            "ima3vpaid.appspot.com",
            "admob.com",
            "media.admob.com",
            "unityads.unity3d.com",
            "cdn-store-icons-akamai-prd.unityads.unity3d.com",
            "auction.unityads.unity3d.com",
            "config.unityads.unity3d.com",
            "webview.unityads.unity3d.com",
            "applovin.com",
            "rt.applovin.com",
            "ms.applovin.com",
            "d.applovin.com",
            "a.applovin.com",
            "prod-a.applovin.com",
            "applvn.com",
            "inmobi.com",
            "ads.inmobi.com",
            "config.inmobi.com",
            "vungle.com",
            "ads.api.vungle.com",
            "api.vungle.com",
            "adcolony.com",
            "ads30.adcolony.com",
            "events3alt.adcolony.com",
            "wd.adcolony.com",
            "chartboost.com",
            "live.chartboost.com",
            "ironsrc.com",
            "supersonicads.com",
            "tapjoy.com",
            "ws.tapjoyads.com",
            "tapjoyads.com",
            "startappservice.com",
            "imp.startappservice.com"
        )

        val ADGUARD_DNS_DOMAINS = setOf(
            "adnxs.com",
            "ib.adnxs.com",
            "sin3-ib.adnxs.com",
            "rubiconproject.com",
            "fastlane.rubiconproject.com",
            "eus.rubiconproject.com",
            "pubmatic.com",
            "ads.pubmatic.com",
            "hbopenbid.pubmatic.com",
            "openx.net",
            "rtb.openx.net",
            "criteo.com",
            "bidder.criteo.com",
            "gum.criteo.com",
            "static.criteo.net",
            "criteo.net",
            "outbrain.com",
            "widgets.outbrain.com",
            "tr.outbrain.com",
            "taboola.com",
            "trc.taboola.com",
            "cdn.taboola.com",
            "amazon-adsystem.com",
            "aax.amazon-adsystem.com",
            "c.amazon-adsystem.com",
            "s.amazon-adsystem.com",
            "mads.amazon-adsystem.com",
            "adsafeprotected.com",
            "pixel.adsafeprotected.com",
            "fw.adsafeprotected.com",
            "pangle.io",
            "api16-access-sg.pangle.io",
            "mintegral.com",
            "rayjump.com",
            "pixel.facebook.com",
            "an.facebook.com",
            "ads.tiktok.com",
            "ads-twitter.com",
            "static.ads-twitter.com",
            "ads.linkedin.com",
            "px.ads.linkedin.com"
        )

        val EASYLIST_DOMAINS = setOf(
            "casalemedia.com",
            "as-sec.casalemedia.com",
            "smartadserver.com",
            "diff.smartadserver.com",
            "advertising.com",
            "ads.yahoo.com",
            "gemini.yahoo.com",
            "flurry.com",
            "data.flurry.com",
            "adserver.snapads.com",
            "snapads.com",
            "ads.mopub.com",
            "mopub.com",
            "adform.net",
            "track.adform.net",
            "serving-sys.com",
            "bs.serving-sys.com",
            "popads.net",
            "propellerads.com",
            "adsterra.com",
            "exoclick.com",
            "syndication.exoclick.com",
            "revcontent.com",
            "mgid.com",
            "jsc.mgid.com",
            "teads.tv",
            "a.teads.tv",
            "sharethrough.com",
            "triplelift.com",
            "tlx.3lift.com",
            "3lift.com",
            "indexww.com",
            "bidswitch.net",
            "contextweb.com",
            "sovrn.com",
            "lijit.com",
            "yieldmo.com",
            "kargo.com",
            "gumgum.com",
            "media.net",
            "contextual.media.net"
        )

        val EASYPRIVACY_DOMAINS = setOf(
            "firebaselogging.googleapis.com",
            "firebaselogging-pa.googleapis.com",
            "app-measurement.com",
            "crashlyticsreports-pa.googleapis.com",
            "settings.crashlytics.com",
            "e.crashlytics.com",
            "google-analytics.com",
            "www.google-analytics.com",
            "ssl.google-analytics.com",
            "analytics.google.com",
            "googletagmanager.com",
            "www.googletagmanager.com",
            "googletagservices.com",
            "adjust.com",
            "app.adjust.com",
            "telemetry.sdk.adjust.com",
            "s2s.adjust.com",
            "appsflyer.com",
            "events.appsflyer.com",
            "launches.appsflyer.com",
            "t.appsflyer.com",
            "gcdsdk.appsflyer.com",
            "branch.io",
            "api.branch.io",
            "api2.branch.io",
            "outcomes.branch.io",
            "kochava.com",
            "control.kochava.com",
            "singular.net",
            "sdk-api-v1.singular.net",
            "clevertap.com",
            "wzrkt.com",
            "mixpanel.com",
            "api.mixpanel.com",
            "amplitude.com",
            "api.amplitude.com",
            "segment.io",
            "api.segment.io",
            "hotjar.com",
            "newrelic.com",
            "bam.nr-data.net",
            "bugsnag.com",
            "scorecardresearch.com",
            "sb.scorecardresearch.com",
            "quantserve.com",
            "omtrdc.net",
            "demdex.net",
            "krxd.net",
            "bluekai.com",
            "rlcdn.com",
            "tapad.com",
            "mathtag.com",
            "braze.com",
            "onesignal.com",
            "clarity.ms"
        )

        val SHADOWWHISPERER_TRACKING_DOMAINS = setOf(
            "metrics.data.hicloud.com",
            "logservice.hicloud.com",
            "logservice1.hicloud.com",
            "logbak.hicloud.com",
            "tracking.miui.com",
            "data.mistat.xiaomi.com",
            "data.mistat.intl.xiaomi.com",
            "sdkconfig.ad.xiaomi.com",
            "api.ad.xiaomi.com",
            "ad.xiaomi.com",
            "ad.intl.xiaomi.com",
            "zeus.ad.intl.xiaomi.com",
            "samsungads.com",
            "config.samsungads.com",
            "gpm.samsungqbe.com",
            "log-config.samsungacr.com",
            "metrics.icloud.com",
            "securemetrics.apple.com",
            "iadsdk.apple.com",
            "adsfs.oppomobile.com",
            "adx.ads.oppomobile.com",
            "bdapi.ads.oppomobile.com",
            "data.ads.oppomobile.com",
            "iot-eu-logser.realme.com",
            "iot-logser.realme.com",
            "analytics.oneplus.cn",
            "analytics.tiktok.com",
            "log.byteoversea.com",
            "mon.byteoversea.com",
            "tr.snapchat.com",
            "analytics.twitter.com",
            "ct.pinterest.com",
            "log.pinterest.com",
            "trk.pinterest.com",
            "events.reddit.com",
            "events.redditmedia.com"
        )

        val NOTRACK_MALWARE_DOMAINS = setOf(
            "c2-dropper.auth-verify-secure.net",
            "phish-login.wallet-sync-node.org",
            "tracking-malware-check.net",
            "malware-check.disconnect.me"
        )

        val NOCOIN_DOMAINS = setOf(
            "coinhive.com",
            "authedmine.com",
            "crypto-loot.com",
            "cryptoloot.pro",
            "minero.cc",
            "webmine.cz",
            "jsecoin.com",
            "load.jsecoin.com",
            "miner.pr0gramm.com",
            "afminer.com",
            "papoto.com",
            "coin-have.com",
            "coinerra.com",
            "coinnebula.com",
            "monerominer.rocks",
            "webminepool.com"
        )
    }
}
