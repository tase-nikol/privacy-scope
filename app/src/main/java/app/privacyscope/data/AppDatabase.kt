package app.privacyscope.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [HandshakeEntity::class, BlockRuleEntity::class, CaptureEventEntity::class],
    version = 2,
    exportSchema = true,
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun handshakeDao(): HandshakeDao
    abstract fun blockRuleDao(): BlockRuleDao
    abstract fun captureEventDao(): CaptureEventDao

    companion object {
        fun create(context: Context): AppDatabase =
            Room.databaseBuilder(context, AppDatabase::class.java, "privacyscope.db")
                .addMigrations(MIGRATION_1_2)
                .build()

        /**
         * v1 -> v2: the v1 handshake table was never written to, so it is replaced by one that
         * mirrors the export columns. Block rules are kept. capture_event is new.
         */
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("DROP TABLE IF EXISTS `handshake`")
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `handshake` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                        "`timestampMs` INTEGER NOT NULL, `appPackage` TEXT NOT NULL, `host` TEXT NOT NULL, " +
                        "`hostSource` TEXT NOT NULL, `dstIp` TEXT NOT NULL, `dstPort` INTEGER NOT NULL, " +
                        "`transport` TEXT NOT NULL, `tlsVersion` TEXT NOT NULL, `offeredGroups` TEXT NOT NULL, " +
                        "`selectedGroup` TEXT NOT NULL, `helloRetry` TEXT NOT NULL, " +
                        "`retryRequestedGroup` TEXT NOT NULL, `ech` TEXT NOT NULL, `echKind` TEXT NOT NULL, " +
                        "`handshakeState` TEXT NOT NULL, `pqLabel` TEXT NOT NULL, `legacyDraft` TEXT NOT NULL, " +
                        "`unknownReason` TEXT NOT NULL)",
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_handshake_timestampMs` ON `handshake` (`timestampMs`)")
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `capture_event` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                        "`timestampMs` INTEGER NOT NULL, `type` TEXT NOT NULL, `detail` TEXT NOT NULL)",
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_capture_event_timestampMs` ON `capture_event` (`timestampMs`)",
                )
            }
        }
    }
}
