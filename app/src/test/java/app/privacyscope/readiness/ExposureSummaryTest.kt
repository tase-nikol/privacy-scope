package app.privacyscope.readiness

import app.privacyscope.trackers.DestinationCategory
import app.privacyscope.trackers.DestinationClassifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ExposureSummaryTest {
    private val classifier = DestinationClassifier { host ->
        when {
            host.endsWith("bank.example") -> DestinationCategory.FINANCE
            host.endsWith("cdn.example") -> DestinationCategory.CDN
            else -> DestinationCategory.OTHER
        }
    }

    private fun row(app: String, host: String, label: PqLabel?, n: Int, group: String = "") =
        HandshakeCount(app, host, label?.name ?: "", group, n)

    private fun build(vararg rows: HandshakeCount) = ExposureSummary.build(rows.toList(), classifier)

    @Test
    fun scoreIsWeightedLikeTheReadinessScoreAndLeavesUnknownOut() {
        // finance (weight 3) protected x1, CDN (weight 1) classical x3: 3 / (3 + 3) = 0.5
        val s = build(
            row("a", "api.bank.example", PqLabel.PQ_PROTECTED, 1, "0x11ec"),
            row("a", "img.cdn.example", PqLabel.CLASSICAL_ONLY, 3, "0x001d"),
            row("a", "x.example", PqLabel.UNKNOWN, 10),
        )
        val a = s.apps.single()
        assertEquals(0.5, a.score!!, 1e-12)
        assertEquals(4, a.assessed)
        assertEquals(14, a.connections)
        assertEquals(Exposure.PARTLY, a.exposure)
        assertEquals(ExposureReason.MIXED, a.reason)
        assertEquals(false, a.sensitiveExposed) // only the CDN connections were exposed
        assertEquals(0.5, s.score!!, 1e-12)
    }

    @Test
    fun thresholdsGiveTheWords() {
        fun verdict(p: Int, c: Int, cap: Int = 0) = ExposureSummary.verdict(
            mapOf(PqLabel.PQ_PROTECTED to p, PqLabel.CLASSICAL_ONLY to c, PqLabel.PQ_CAPABLE_NOT_USED to cap),
            (p.toDouble() / (p + c + cap)).takeIf { p + c + cap > 0 },
        )
        assertEquals(Exposure.PROTECTED to ExposureReason.ALL_PROTECTED, verdict(9, 1))
        assertEquals(Exposure.PARTLY to ExposureReason.MIXED, verdict(5, 5))
        assertEquals(Exposure.EXPOSED to ExposureReason.APP_NOT_READY, verdict(0, 5))
        assertEquals(Exposure.EXPOSED to ExposureReason.SERVICES_NOT_READY, verdict(1, 1, cap = 5))
        assertEquals(Exposure.NOT_ENOUGH_DATA to ExposureReason.TOO_FEW, verdict(1, 1)) // 2 < MIN_ASSESSED
        assertEquals(
            Exposure.NOT_ENOUGH_DATA to ExposureReason.CANT_TELL,
            ExposureSummary.verdict(mapOf(PqLabel.UNKNOWN to 5), null),
        )
    }

    @Test
    fun mostExposedAppsComeFirst() {
        val s = build(
            row("safe", "a.example", PqLabel.PQ_PROTECTED, 20),
            row("small-risk", "b.example", PqLabel.CLASSICAL_ONLY, 3),
            row("big-risk", "c.example", PqLabel.CLASSICAL_ONLY, 30),
            row("partly", "d.example", PqLabel.PQ_PROTECTED, 6),
            row("partly", "d.example", PqLabel.CLASSICAL_ONLY, 4),
            row("new", "e.example", PqLabel.PQ_PROTECTED, 1),
        )
        assertEquals(listOf("big-risk", "small-risk", "partly", "safe", "new"), s.apps.map { it.appPackage })
    }

    @Test
    fun sensitiveExposureIsFlagged() {
        val a = build(row("bank", "api.bank.example", PqLabel.CLASSICAL_ONLY, 4)).apps.single()
        assertTrue(a.sensitiveExposed)
        assertEquals(ExposureReason.APP_NOT_READY, a.reason)
    }

    @Test
    fun emptyOrInProgressLabelsCountAsUnknown() {
        val s = build(row("a", "x.example", null, 2))
        assertEquals(PqLabel.UNKNOWN, ExposureSummary.labelOf(""))
        assertNull(s.score)
        assertEquals(Exposure.NOT_ENOUGH_DATA, s.exposure)
        assertEquals(ExposureReason.TOO_FEW, s.apps.single().reason)
    }

    @Test
    fun destinationsKeepTheirGroups() {
        val a = build(
            row("a", "h.example", PqLabel.PQ_PROTECTED, 2, "0x11ec"),
            row("a", "h.example", PqLabel.CLASSICAL_ONLY, 1, "0x001d"),
        ).apps.single()
        val d = a.destinations.single()
        assertEquals(3, d.connections)
        assertEquals(setOf("0x11ec", "0x001d"), d.selectedGroups)
    }

    @Test
    fun mostServicesDeclineOnlyWhenMoreThanHalfAreCounted() {
        // 3 services assessed: 2 declined (offered, never protected), 1 classical. 2 of 3: most.
        val most = build(
            row("a", "one.example", PqLabel.PQ_CAPABLE_NOT_USED, 2, "0x001d"),
            row("a", "two.example", PqLabel.PQ_CAPABLE_NOT_USED, 1, "0x001d"),
            row("a", "three.example", PqLabel.CLASSICAL_ONLY, 1, "0x001d"),
            row("a", "four.example", PqLabel.UNKNOWN, 5),
        ).apps.single()
        assertEquals(ExposureReason.SERVICES_NOT_READY, most.reason)
        assertTrue(most.mostServicesDecline)
        // 4 services: 2 declined, 1 protected, 1 classical. Half is not most.
        val some = build(
            row("b", "one.example", PqLabel.PQ_CAPABLE_NOT_USED, 3, "0x001d"),
            row("b", "two.example", PqLabel.PQ_CAPABLE_NOT_USED, 3, "0x001d"),
            row("b", "three.example", PqLabel.PQ_PROTECTED, 1, "0x11ec"),
            row("b", "four.example", PqLabel.CLASSICAL_ONLY, 1, "0x001d"),
        ).apps.single()
        assertEquals(ExposureReason.SERVICES_NOT_READY, some.reason)
        assertEquals(false, some.mostServicesDecline)
    }
}
