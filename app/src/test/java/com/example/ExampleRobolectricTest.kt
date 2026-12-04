package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.data.CustomDomainRuleEntity
import com.example.data.DnsRuleMatcher
import com.example.data.RuleType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ExampleRobolectricTest {

    @Test
    fun `read app name from context`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val appName = context.getString(R.string.app_name)
        assertEquals("AdWall", appName)
    }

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
}
