package app.privacyscope.data

/**
 * Stored records are deleted after export, or once they are older than the retention period the
 * user chose: 1, 7 or 30 days. Never longer than [MAX_AGE_MS] (CLAUDE.md ground rule).
 */
object Retention {
    const val DAY_MS = 24L * 60 * 60 * 1000
    const val MAX_DAYS = 30
    const val MAX_AGE_MS = MAX_DAYS * DAY_MS
    val CHOICES_DAYS = listOf(1, 7, MAX_DAYS)

    /** A stored setting, clamped to the allowed choices (anything unknown means the 30-day maximum). */
    fun days(stored: Int): Int = if (stored in CHOICES_DAYS) stored else MAX_DAYS

    /** Deletes records older than [days] days. Blocking. Returns (handshakes, events) deleted. */
    fun purge(handshakes: HandshakeDao, events: CaptureEventDao, nowMs: Long, days: Int = MAX_DAYS): Pair<Int, Int> {
        val cutoff = nowMs - days(days) * DAY_MS
        return handshakes.deleteOlderThan(cutoff) to events.deleteOlderThan(cutoff)
    }

    /**
     * "Delete all data": every stored handshake and capture event. If capture is still running, a
     * START "after_delete" is recorded so later exports still show when coverage began (as after export).
     * Block rules are settings, not records: kept. Blocking.
     */
    fun deleteAll(handshakes: HandshakeDao, events: CaptureEventDao, captureRunning: Boolean, nowMs: Long): Pair<Int, Int> {
        val deleted = handshakes.deleteAll() to events.deleteAll()
        if (captureRunning) events.insert(CaptureEventEntity(timestampMs = nowMs, type = CaptureEventType.START.name, detail = "after_delete"))
        return deleted
    }
}
