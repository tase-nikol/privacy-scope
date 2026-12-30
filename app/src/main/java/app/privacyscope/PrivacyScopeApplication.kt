package app.privacyscope

import android.app.Application
import android.util.Log
import app.privacyscope.blocking.RuleStore
import app.privacyscope.capture.CaptureJournal
import app.privacyscope.capture.PrefsJournalStore
import app.privacyscope.data.AppDatabase
import app.privacyscope.data.Retention
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/** Process-wide singletons. Everything stays on the device, in app-private storage. */
class PrivacyScopeApplication : Application() {
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val database by lazy { AppDatabase.create(this) }
    val ruleStore: RuleStore by lazy { RuleStore(database.blockRuleDao(), appScope) }

    /** One thread for every write to stored records and the journal, so they happen in order. */
    val storage: ExecutorService = Executors.newSingleThreadExecutor { Thread(it, "privacyscope-storage") }
    val journal: CaptureJournal by lazy { CaptureJournal(PrefsJournalStore(this, database.captureEventDao())) }

    override fun onCreate() {
        super.onCreate()
        storage.execute { purgeExpired() }
    }

    /** Deletes stored records older than the retention limit. Blocking. */
    fun purgeExpired() {
        val (h, e) = Retention.purge(database.handshakeDao(), database.captureEventDao(), System.currentTimeMillis())
        if (h + e > 0) Log.i("PrivacyScope", "retention: deleted $h handshakes, $e events")
    }
}
