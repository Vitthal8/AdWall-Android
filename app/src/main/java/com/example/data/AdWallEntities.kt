package com.example.data

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

enum class RuleType {
    ALLOW,
    DENY
}

@Entity(
    tableName = "dns_query_logs",
    indices = [Index(value = ["timestamp"]), Index(value = ["domain"]), Index(value = ["isBlocked"])]
)
data class DnsQueryLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val domain: String,
    val isBlocked: Boolean,
    val category: String,
    val sourcePack: String,
    val timestamp: Long = System.currentTimeMillis(),
    val latencyMs: Int = 1,
    val isCurrentSession: Boolean = true
)

@Entity(
    tableName = "custom_domain_rules",
    indices = [Index(value = ["domain"], unique = true)]
)
data class CustomDomainRuleEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val domain: String,
    val ruleType: String, // "ALLOW" or "DENY"
    val note: String = "",
    val createdAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "blocklist_packs")
data class BlocklistPackEntity(
    @PrimaryKey val id: String,
    val title: String,
    val description: String,
    val category: String,
    val domainCount: Int,
    val isEnabled: Boolean,
    val lastUpdated: Long = System.currentTimeMillis()
)

@Entity(tableName = "bypass_apps")
data class BypassAppEntity(
    @PrimaryKey val packageName: String,
    val appName: String,
    val isBypassed: Boolean,
    val updatedAt: Long = System.currentTimeMillis()
)

data class DomainBlockCount(
    val domain: String,
    val category: String,
    val blockCount: Int
)

data class CategoryBlockCount(
    val category: String,
    val blockCount: Int
)
