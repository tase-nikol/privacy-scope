package app.privacyscope.capture

import app.privacyscope.data.CaptureEventEntity
import app.privacyscope.data.FakeCaptureEventDao
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CaptureJournalTest {
    /** Survives "process death": a new journal over the same store is a restarted process. */
    private class MemoryStore : JournalStore {
        val events = FakeCaptureEventDao()
        override var runningSince: Long? = null
        override var lastAliveMs: Long = 0
        override fun insert(event: CaptureEventEntity) = events.insert(event)
    }

    private var now = 1_000L
    private val store = MemoryStore()
    private fun journal() = CaptureJournal(store) { now }
    private fun log() = store.events.all().map { "${it.timestampMs} ${it.type} ${it.detail}".trim() }

    @Test
    fun cleanStartAndStop() {
        val j = journal()
        assertNull(j.started("user"))
        now = 5_000
        j.ended(app.privacyscope.data.CaptureEventType.STOP, "user")
        assertEquals(listOf("1000 START user", "5000 STOP user"), log())
        assertNull(store.runningSince)
    }

    @Test
    fun aRestartAfterProcessDeathRecordsTheGapAtTheLastHeartbeat() {
        journal().apply {
            started("user")
            now = 31_000
            heartbeat()
        }
        now = 45_000 // the process died at some point after 31 s; a new one starts
        val gap = journal().started("restart")
        assertEquals(Interruption(31_000), gap)
        assertEquals(listOf("1000 START user", "31000 UNEXPECTED_END process_died", "45000 START restart"), log())
    }

    @Test
    fun aBlockedRestartRecordsTheGapAndTheRefusal() {
        journal().started("always_on")
        now = 9_000
        val gap = journal().notStarted(app.privacyscope.data.CaptureEventType.RESTART_BLOCKED, "restart")
        assertEquals(Interruption(1_000), gap)
        assertEquals(listOf("1000 START always_on", "1000 UNEXPECTED_END process_died", "9000 RESTART_BLOCKED restart"), log())
        assertNull(store.runningSince)
    }

    @Test
    fun openingTheAppClosesADeadSessionOnceAndLeavesALiveOneAlone() {
        val live = journal()
        live.started("user")
        assertNull(live.reconcile()) // same process, still capturing

        val reopened = journal() // new process: the capture died
        assertEquals(Interruption(1_000), reopened.reconcile())
        assertNull(reopened.reconcile())
        assertEquals(listOf("1000 START user", "1000 UNEXPECTED_END process_died"), log())
    }

    @Test
    fun aForceStopIsTheUsersStopAtTheExitTime() {
        journal().apply {
            started("user")
            now = 31_000
            heartbeat()
        }
        now = 600_000 // the app is opened again later
        val reopened = journal()
        assertEquals(true, reopened.forceStopped(40_000))
        assertNull(reopened.reconcile()) // closed once: no interruption on top
        assertEquals(false, reopened.forceStopped(40_000))
        assertEquals(listOf("1000 START user", "40000 STOP force_stop"), log())
        assertNull(store.runningSince)
    }

    @Test
    fun aForceStopDoesNotTouchALiveCapture() {
        val live = journal()
        live.started("user")
        assertEquals(false, live.forceStopped(500))
        assertEquals(listOf("1000 START user"), log())
    }

    @Test
    fun endWithoutStartIsIgnored() {
        journal().ended(app.privacyscope.data.CaptureEventType.STOP, "user")
        assertEquals(emptyList<String>(), log())
    }
}
