# Keep Room entities, DAOs, and database classes
-keep class com.pourdata.app.data.db.** { *; }
-keep class * extends androidx.room.RoomDatabase
-dontwarn androidx.room.paging.**

# Keep PourData models
-keep class com.pourdata.app.data.model.** { *; }
