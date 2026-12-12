package com.pourdata.app.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        DailyStatEntity::class,
        ConnectionLogEntity::class,
        AppRuleEntity::class,
        DomainRuleEntity::class,
        BypassHostEntity::class,
        FilterListEntity::class
    ],
    version = 1,
    exportSchema = false
)
abstract class PourDataDatabase : RoomDatabase() {
    abstract fun dailyStatDao(): DailyStatDao
    abstract fun connectionLogDao(): ConnectionLogDao
    abstract fun appRuleDao(): AppRuleDao
    abstract fun domainRuleDao(): DomainRuleDao
    abstract fun bypassHostDao(): BypassHostDao
    abstract fun filterListDao(): FilterListDao

    companion object {
        @Volatile
        private var INSTANCE: PourDataDatabase? = null

        fun getInstance(context: Context): PourDataDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    PourDataDatabase::class.java,
                    "pourdata.db"
                ).build().also { INSTANCE = it }
            }
        }
    }
}
