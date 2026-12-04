package com.example.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        DnsQueryLogEntity::class,
        CustomDomainRuleEntity::class,
        BlocklistPackEntity::class,
        BypassAppEntity::class
    ],
    version = 1,
    exportSchema = false
)
abstract class AdWallDatabase : RoomDatabase() {
    abstract fun dnsQueryLogDao(): DnsQueryLogDao
    abstract fun customDomainRuleDao(): CustomDomainRuleDao
    abstract fun blocklistPackDao(): BlocklistPackDao
    abstract fun bypassAppDao(): BypassAppDao

    companion object {
        @Volatile
        private var INSTANCE: AdWallDatabase? = null

        fun getInstance(context: Context): AdWallDatabase {
            return INSTANCE ?: synchronized(this) {
                val instance = Room.databaseBuilder(
                    context.applicationContext,
                    AdWallDatabase::class.java,
                    "adwall_local_dns.db"
                )
                    .fallbackToDestructiveMigration()
                    .build()
                INSTANCE = instance
                instance
            }
        }
    }
}
