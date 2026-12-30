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
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.sample
import kotlinx.coroutines.flow.stateIn
import app.privacyscope.readiness.ExposureSummary
import app.privacyscope.readiness.PhoneExposure
import app.privacyscope.trackers.SeedDestinationClassifier
import app.privacyscope.trackers.SeedTrackers
import app.privacyscope.trackers.TrackerAwareClassifier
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
    val settings: UserSettings by lazy { UserSettings(this) }

    /** The Home and app screens' summary, from stored records (counts only), worked out off the main thread. */
    @OptIn(FlowPreview::class)
    val exposure: StateFlow<PhoneExposure?> by lazy {
        val classifier = TrackerAwareClassifier(SeedTrackers.load(), SeedDestinationClassifier())
        database.handshakeDao().observeCounts()
            .sample(1_000) // records arrive about once a second while apps are busy
            .map { ExposureSummary.build(it, classifier) }
            .flowOn(Dispatchers.Default)
            .stateIn(appScope, SharingStarted.WhileSubscribed(5_000), null)
    }

    override fun onCreate() {
        super.onCreate()
        storage.execute { purgeExpired() }
    }

    /** Deletes stored records older than the retention period the user chose. Blocking. */
    fun purgeExpired() {
        val (h, e) = Retention.purge(
            database.handshakeDao(), database.captureEventDao(), System.currentTimeMillis(), settings.retentionDays.value,
        )
        if (h + e > 0) Log.i("PrivacyScope", "retention: deleted $h handshakes, $e events")
    }

    /** "Delete all data" in Settings. Blocking: call on [storage]. */
    fun deleteAllRecords() {
        Retention.deleteAll(
            database.handshakeDao(), database.captureEventDao(), journal.isActive, System.currentTimeMillis(),
        )
    }
}
