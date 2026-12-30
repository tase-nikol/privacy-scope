package app.privacyscope.capture

import org.junit.Assert.assertEquals
import org.junit.Test

class WatchdogDecisionTest {
    private fun decide(wanted: Boolean, running: Boolean, consent: Boolean) =
        WatchdogDecision.decide(wanted = wanted, running = running, consentValid = consent)

    @Test fun restartsWhenWantedStoppedAndConsentValid() =
        assertEquals(WatchdogAction.RESTART, decide(wanted = true, running = false, consent = true))

    @Test fun nothingWhileRunning() {
        assertEquals(WatchdogAction.NOTHING, decide(wanted = true, running = true, consent = true))
        assertEquals(WatchdogAction.NOTHING, decide(wanted = true, running = true, consent = false))
    }

    @Test fun nothingAfterUserStop() {
        assertEquals(WatchdogAction.NOTHING, decide(wanted = false, running = false, consent = true))
        assertEquals(WatchdogAction.NOTHING, decide(wanted = false, running = false, consent = false))
    }

    @Test fun neverTakesConsentBackFromAnotherVpn() =
        assertEquals(WatchdogAction.GIVE_UP, decide(wanted = true, running = false, consent = false))
}
