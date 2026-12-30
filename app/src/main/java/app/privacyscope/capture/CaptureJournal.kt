package app.privacyscope.capture

import app.privacyscope.data.CaptureEventEntity
import app.privacyscope.data.CaptureEventType

/** Where the journal keeps its state: a "running" mark with a heartbeat, and the event log. */
interface JournalStore {
    /** Null when no capture is marked running; else the last time it was seen alive. */
    var runningSince: Long?
    var lastAliveMs: Long
    fun insert(event: CaptureEventEntity)
}

/** A capture that ended without a stop. [endedAtMs] is when it was last seen alive. */
data class Interruption(val endedAtMs: Long)

/**
 * Records when capture ran, so gaps in coverage are visible in the export. A capture marks itself
 * running and refreshes a heartbeat; if a new capture (or the app) finds the mark still set, the
 * previous one died without stopping and an UNEXPECTED_END is recorded at its last heartbeat.
 * Holds no user data: timestamps, event types and who started capture.
 */
class CaptureJournal(private val store: JournalStore, private val clock: () -> Long = System::currentTimeMillis) {
    private var active = false

    /** Capture started in this process. Returns the interruption it follows, if any. */
    @Synchronized
    fun started(detail: String): Interruption? {
        val gap = closeDeadSession()
        val now = clock()
        store.insert(CaptureEventEntity(timestampMs = now, type = CaptureEventType.START.name, detail = detail))
        store.runningSince = now
        store.lastAliveMs = now
        active = true
        return gap
    }

    @Synchronized
    fun heartbeat() {
        if (active) store.lastAliveMs = clock()
    }

    /** Capture ended in this process: STOP, REVOKED, or UNEXPECTED_END for a teardown nobody asked for. */
    @Synchronized
    fun ended(type: CaptureEventType, detail: String = "") {
        if (!active) return
        store.insert(CaptureEventEntity(timestampMs = clock(), type = type.name, detail = detail))
        store.runningSince = null
        active = false
    }

    /** An automatic start was not attempted or failed; records any dead session first. */
    @Synchronized
    fun notStarted(type: CaptureEventType, detail: String): Interruption? {
        val gap = closeDeadSession()
        store.insert(CaptureEventEntity(timestampMs = clock(), type = type.name, detail = detail))
        return gap
    }

    /** Call when the app opens: closes a session whose process died. Null if there was none. */
    @Synchronized
    fun reconcile(): Interruption? = closeDeadSession()

    /**
     * The user force-stopped the app (Settings > Apps > Force stop) at [atMs], ending the running
     * capture: recorded as a STOP, not an interruption. False if no capture was marked running.
     */
    @Synchronized
    fun forceStopped(atMs: Long): Boolean {
        if (active || store.runningSince == null) return false
        store.insert(CaptureEventEntity(timestampMs = atMs, type = CaptureEventType.STOP.name, detail = "force_stop"))
        store.runningSince = null
        return true
    }

    @Synchronized
    fun record(type: CaptureEventType, detail: String) {
        store.insert(CaptureEventEntity(timestampMs = clock(), type = type.name, detail = detail))
    }

    @get:Synchronized
    val isActive: Boolean get() = active

    private fun closeDeadSession(): Interruption? {
        if (active || store.runningSince == null) return null
        val end = store.lastAliveMs
        store.insert(CaptureEventEntity(timestampMs = end, type = CaptureEventType.UNEXPECTED_END.name, detail = "process_died"))
        store.runningSince = null
        return Interruption(end)
    }
}
