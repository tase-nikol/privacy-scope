package app.privacyscope.capture

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class FlowTableTest {
    private val client = ipv4(10, 215, 173, 2)
    private var now = 1_000L
    private val apps = mapOf(
        40000 to AppIdentity(10001, "com.example.a"),
        40001 to AppIdentity(10002, "com.example.b"),
    )

    private fun table(maxCompleted: Int = 2000) =
        FlowTable(clock = { now }, identify = { apps[it.srcPort] ?: AppIdentity.UNKNOWN }, maxCompleted = maxCompleted)

    private fun key(srcPort: Int, dstIp: Int = ipv4(1, 1, 1, 1), dstPort: Int = 443) =
        FlowKey(Protocol.TCP, client, srcPort, dstIp, dstPort)

    @Test
    fun attributesFlowsToApps() {
        val t = table()
        val a = t.getOrCreate(key(40000))
        assertEquals("com.example.a", a.app.packageName)
        assertSame(a, t.getOrCreate(key(40000)))
        assertEquals(10002, t.getOrCreate(key(40001)).app.uid)
    }

    @Test
    fun countsBytesAndPackets() {
        val t = table()
        val f = t.getOrCreate(key(40000))
        now = 2_000
        f.recordUp(100)
        f.recordUp(50)
        f.recordDown(1400)
        val s = f.snapshot()
        assertEquals(150, s.bytesUp)
        assertEquals(1400, s.bytesDown)
        assertEquals(2, s.packetsUp)
        assertEquals(1, s.packetsDown)
        assertEquals(1_000, s.startedAtMs)
        assertEquals(2_000, s.lastSeenMs)
        assertTrue(s.isActive)
    }

    @Test
    fun closedFlowsMoveToHistoryAndPortReuseStartsNewFlow() {
        val t = table()
        val first = t.getOrCreate(key(40000))
        now = 5_000
        t.close(first)
        t.close(first) // idempotent

        val all = t.snapshots()
        assertEquals(1, all.size)
        assertEquals(5_000L, all.single().closedAtMs)

        val second = t.getOrCreate(key(40000))
        assertNotSame(first, second)
        assertEquals(2, t.snapshots().size)
    }

    @Test
    fun historyIsBounded() {
        val t = table(maxCompleted = 3)
        repeat(10) { t.close(t.getOrCreate(key(41000 + it))) }
        assertEquals(3, t.snapshots().size)
    }

    @Test
    fun retriesUnknownOwnerThenGivesUp() {
        var calls = 0
        var known = false
        val t = FlowTable(identify = { calls++; if (known) AppIdentity(10001, "x") else AppIdentity.UNKNOWN })
        val f = t.getOrCreate(key(40000))
        assertEquals(1, calls)
        repeat(10) { t.retryIdentity(f) }
        assertEquals(4, calls) // initial + 3 retries
        known = true
        t.retryIdentity(f) // exhausted: no further lookups
        assertEquals(-1, f.app.uid)

        val g = t.getOrCreate(key(40001))
        assertEquals(10001, g.app.uid)
        t.retryIdentity(g)
        assertEquals(5, calls) // resolved owners are not looked up again
    }

    @Test
    fun summarizesPerApp() {
        val t = table()
        val a1 = t.getOrCreate(key(40000, dstIp = ipv4(1, 1, 1, 1)))
        val a2 = t.getOrCreate(key(40000, dstIp = ipv4(1, 1, 1, 1), dstPort = 80))
        val a3 = t.getOrCreate(key(40000, dstIp = ipv4(8, 8, 8, 8)))
        val b = t.getOrCreate(key(40001))
        a1.recordUp(10); a2.recordDown(20); a3.recordUp(5); b.recordDown(1000)
        t.close(a3)

        val summary = t.summarizeByApp()
        assertEquals(listOf("com.example.b", "com.example.a"), summary.map { it.packageName })
        val a = summary.single { it.packageName == "com.example.a" }
        assertEquals(3, a.flows)
        assertEquals(2, a.activeFlows)
        assertEquals(2, a.destinations)
        assertEquals(15, a.bytesUp)
        assertEquals(20, a.bytesDown)
    }

    @Test
    fun unknownOwnerIsGroupedSeparately() {
        val t = table()
        t.getOrCreate(key(50000))
        val s = t.summarizeByApp().single()
        assertEquals(-1, s.uid)
        assertNull(s.packageName)
    }
}
