package app.privacyscope.data

/** Stored records are deleted after export, or once they are older than this. */
object Retention {
    const val MAX_AGE_MS = 30L * 24 * 60 * 60 * 1000

    /** Deletes records older than [MAX_AGE_MS]. Blocking. Returns (handshakes, events) deleted. */
    fun purge(handshakes: HandshakeDao, events: CaptureEventDao, nowMs: Long): Pair<Int, Int> {
        val cutoff = nowMs - MAX_AGE_MS
        return handshakes.deleteOlderThan(cutoff) to events.deleteOlderThan(cutoff)
    }
}
