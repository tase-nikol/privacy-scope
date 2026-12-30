package app.privacyscope.explain

import app.privacyscope.readiness.ExposureReason
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Every user-facing sentence, word for word: a wording change must change a test. */
class LikelyReasonTest {
    private val android16 = DeviceStack(
        android = AndroidVersion(36),
        conscryptModule = 360_526_000L,
        webViewVersion = "133.0.6943.137",
        playServicesVersion = "26.49.34 (190400-1044288524)",
        httpEngineVersion = "133.0.6876.3",
    )
    private val oldPhone = DeviceStack(AndroidVersion(35), 350_820_300L, "124.0.6367.219", "24.23.35 (190400-646585959)", "121.0.6167.71")
    private val beta = DeviceStack(AndroidVersion(37, preview = true), conscryptModule = 380_299_999L)
    /** Conscrypt module between the tested versions; Play services week 1 of 2025 (between the tested ones). */
    private val inBetween = DeviceStack(AndroidVersion(36), conscryptModule = 375_000_000L, playServicesVersion = "25.01.12 (190400-1)")

    private fun d(l: Library, v: String? = null) = Detection(l, v, "test")
    private fun explain(reason: ExposureReason, device: DeviceStack, vararg found: Detection) =
        LikelyReasons.explain(reason, LikelyReasons.assess(found.toList(), device))
    private fun text(reason: ExposureReason, device: DeviceStack, vararg found: Detection) = explain(reason, device, *found)!!.text

    private fun assertNoSemicolons(s: String) = assertFalse(s, ';' in s)

    // Frame 1: a stack in the app matches what was seen.

    @Test
    fun okHttpOnAndroid16ExplainsAnExposedApp() {
        val r = explain(ExposureReason.APP_NOT_READY, android16, d(Library.OKHTTP, "4.12.0"))!!
        assertEquals("Likely reason: it uses OkHttp on Android 16, which isn't quantum-safe by default.", r.text)
        assertTrue(r.matchesObserved)
    }

    @Test
    fun okHttpWithBundledConscryptExplainsEitherOutcome() {
        val found = arrayOf(d(Library.OKHTTP, "5.5.1"), d(Library.CONSCRYPT, "2.10.0"))
        assertEquals(
            "Likely reason: it includes its own encryption library (Conscrypt 2.10.0), which is quantum-safe on every Android version.",
            text(ExposureReason.ALL_PROTECTED, android16, *found),
        )
        assertEquals("Likely reason: it uses OkHttp on Android 16, which isn't quantum-safe by default.", text(ExposureReason.APP_NOT_READY, android16, *found))
    }

    @Test
    fun reactNativeIsNamedAsSuch() {
        assertEquals(
            "Likely reason: it uses React Native on Android 16, whose networking isn't quantum-safe by default.",
            text(ExposureReason.APP_NOT_READY, android16, d(Library.REACT_NATIVE), d(Library.OKHTTP, "4.9.2")),
        )
    }

    @Test
    fun androidEighteenPlatformIsQuantumSafe() {
        assertEquals(
            "Likely reason: it uses OkHttp on Android 18 beta, where it's quantum-safe by default.",
            text(ExposureReason.ALL_PROTECTED, beta, d(Library.OKHTTP)),
        )
    }

    @Test
    fun noLibraryFoundFallsBackToAndroidsOwnCode() {
        assertEquals(
            "No known library found. It probably uses Android's built-in connection code, which isn't quantum-safe by default on Android 16.",
            text(ExposureReason.APP_NOT_READY, android16),
        )
        assertEquals(
            "No known library found. It probably uses Android's built-in connection code, which is quantum-safe by default on Android 18 beta.",
            text(ExposureReason.ALL_PROTECTED, beta),
        )
        // WebView alone is weak evidence: the platform still counts, and a quantum-safe WebView explains protected traffic.
        assertEquals(
            "Likely reason: it shows web pages with Android System WebView 133, which is quantum-safe.",
            text(ExposureReason.ALL_PROTECTED, android16, d(Library.WEBVIEW)),
        )
        // An exposed app that only references WebView: its own traffic (Android's code) is the likelier reason.
        assertEquals(
            "No known library found. It probably uses Android's built-in connection code, which isn't quantum-safe by default on Android 15.",
            text(ExposureReason.APP_NOT_READY, oldPhone, d(Library.WEBVIEW)),
        )
    }

    @Test
    fun outdatedComponentsSayWhatMayFixThem() {
        assertEquals(
            "Likely reason: it uses Chrome's networking from Google Play services. The version on this phone (24.23) is too old " +
                "to be quantum-safe. Updating Google Play services should fix this.",
            text(ExposureReason.APP_NOT_READY, oldPhone, d(Library.CRONET_PLAY_SERVICES)),
        )
        assertEquals(
            "Likely reason: it uses its own copy of Chrome's networking (Cronet 98), a version too old to be quantum-safe. An app update may fix this.",
            text(ExposureReason.APP_NOT_READY, android16, d(Library.CRONET_BUNDLED, "98.0.4758.101")),
        )
        assertEquals(
            "Likely reason: it uses the Chromium 120 browser engine, a version too old to be quantum-safe. An app update may fix this.",
            text(ExposureReason.APP_NOT_READY, android16, d(Library.CHROMIUM, "120.0.6099.230")),
        )
        assertEquals(
            "Likely reason: it uses Android's built-in Chrome networking (version 121), a version too old to be quantum-safe. Updating Android should fix this.",
            text(ExposureReason.APP_NOT_READY, oldPhone, d(Library.HTTP_ENGINE)),
        )
        val webView = LikelyReasons.assess(listOf(d(Library.WEBVIEW)), oldPhone).first { it.library == Library.WEBVIEW }
        assertEquals("Updating Android System WebView should fix this.", webView.fix)
        assertEquals("a version too old to be quantum-safe", webView.detail)
    }

    @Test
    fun quantumSafeStacks() {
        assertEquals(
            "Likely reason: it uses Flutter, whose built-in encryption is quantum-safe on every Android version.",
            text(ExposureReason.ALL_PROTECTED, oldPhone, d(Library.FLUTTER)),
        )
        assertEquals(
            "Likely reason: it uses Chrome's networking from Google Play services, which is quantum-safe in the version on this phone (26.49).",
            text(ExposureReason.ALL_PROTECTED, android16, d(Library.CRONET_PLAY_SERVICES)),
        )
        assertEquals(
            "Likely reason: it uses its own copy of Chrome's networking (Cronet 155), which is quantum-safe.",
            text(ExposureReason.ALL_PROTECTED, android16, d(Library.CRONET_BUNDLED, "155.0.8059.16")),
        )
        assertEquals(
            "Likely reason: it uses Android's built-in Chrome networking (version 133), which is quantum-safe.",
            text(ExposureReason.ALL_PROTECTED, android16, d(Library.HTTP_ENGINE)),
        )
    }

    @Test
    fun playServicesWeeksKeepTheirLeadingZero() {
        val week7 = android16.copy(playServicesVersion = "25.07.31 (190400-1)")
        assertEquals(
            "Likely reason: it uses Chrome's networking from Google Play services, which is quantum-safe in the version on this phone (25.07).",
            text(ExposureReason.ALL_PROTECTED, week7, d(Library.CRONET_PLAY_SERVICES)),
        )
    }

    @Test
    fun ktorCio() {
        assertEquals(
            "Likely reason: it uses Ktor's CIO engine, which only supports older encryption.",
            text(ExposureReason.APP_NOT_READY, android16, d(Library.KTOR_CIO)),
        )
    }

    // Frame 2: both kinds seen, a stack for each.

    @Test
    fun anExposedAppWithSomeProtectedTrafficNamesBothStacks() {
        // Seen on the API 36 emulator: Google Play services bundles Cronet and also uses OkHttp; 24 of 55 protected.
        val found = listOf(d(Library.CRONET_BUNDLED, "159.0.8154.58"), d(Library.OKHTTP), d(Library.WEBVIEW))
        val stacks = LikelyReasons.assess(found, android16)
        assertEquals(
            "Likely reason: it uses both Cronet 159 (quantum-safe) and OkHttp on Android 16 (not quantum-safe by default).",
            LikelyReasons.explain(ExposureReason.APP_NOT_READY, stacks, sawBoth = true)!!.text,
        )
        assertEquals( // nothing protected was seen: only the classical stack explains it
            "Likely reason: it uses OkHttp on Android 16, which isn't quantum-safe by default.",
            LikelyReasons.explain(ExposureReason.APP_NOT_READY, stacks, sawBoth = false)!!.text,
        )
        assertEquals(
            "Likely reason: it uses both Cronet 155 (quantum-safe) and OkHttp on Android 16 (not quantum-safe by default).",
            text(ExposureReason.MIXED, android16, d(Library.OKHTTP), d(Library.CRONET_BUNDLED, "155.0.8059.16")),
        )
    }

    // Frames 3 and 4: offered, not accepted. "Most" only when counted.

    @Test
    fun servicesNotReadySaysMostOnlyWhenCounted() {
        val flutter = LikelyReasons.assess(listOf(d(Library.FLUTTER)), android16)
        assertEquals(
            "Likely reason: it uses Flutter, which can use the newer encryption. Most of the services it connects to don't accept it yet.",
            LikelyReasons.explain(ExposureReason.SERVICES_NOT_READY, flutter, mostServicesDecline = true)!!.text,
        )
        assertEquals(
            "Likely reason: it uses Flutter, which can use the newer encryption. Some of the services it connects to don't accept it yet.",
            LikelyReasons.explain(ExposureReason.SERVICES_NOT_READY, flutter, mostServicesDecline = false)!!.text,
        )
        val okHttp = LikelyReasons.assess(listOf(d(Library.OKHTTP)), android16)
        assertEquals(
            "Likely reason: the app offers the newer encryption. Most of the services it connects to don't accept it yet.",
            LikelyReasons.explain(ExposureReason.SERVICES_NOT_READY, okHttp, mostServicesDecline = true)!!.text,
        )
        assertEquals(
            "Likely reason: the app offers the newer encryption. Some of the services it connects to don't accept it yet.",
            LikelyReasons.explain(ExposureReason.SERVICES_NOT_READY, okHttp)!!.text,
        )
    }

    // Frames 5 and 6: partly quantum-safe, one kind of stack found.

    @Test
    fun partlyQuantumSafeWithOneStack() {
        assertEquals(
            "Likely reason for the quantum-safe part: it uses Flutter, whose built-in encryption is quantum-safe on every Android version.",
            text(ExposureReason.MIXED, android16, d(Library.FLUTTER)),
        )
        assertEquals(
            "Likely reason for the part that isn't quantum-safe: it uses Ktor's CIO engine, which only supports older encryption.",
            text(ExposureReason.MIXED, android16, d(Library.KTOR_CIO)),
        )
        assertEquals(
            "Likely reason for the part that isn't quantum-safe: No known library found. It probably uses Android's built-in " +
                "connection code, which isn't quantum-safe by default on Android 16.",
            text(ExposureReason.MIXED, android16),
        )
    }

    // Frames 7 and 8: not checked yet.

    @Test
    fun notCheckedYetPredictsOnlyFromTestedVersions() {
        assertEquals(
            "It'll likely be quantum-safe: it uses Flutter, whose built-in encryption is quantum-safe on every Android version.",
            text(ExposureReason.TOO_FEW, android16, d(Library.FLUTTER)),
        )
        assertEquals(
            "It likely won't be quantum-safe: it uses OkHttp on Android 16, which isn't quantum-safe by default.",
            text(ExposureReason.TOO_FEW, android16, d(Library.OKHTTP)),
        )
        assertEquals(
            "It likely won't be quantum-safe: it uses Chrome's networking from Google Play services. The version on this phone " +
                "(24.23) is too old to be quantum-safe. Updating Google Play services should fix this.",
            text(ExposureReason.CANT_TELL, oldPhone, d(Library.CRONET_PLAY_SERVICES)),
        )
        assertNull(explain(ExposureReason.TOO_FEW, android16, d(Library.CONSCRYPT, "2.5.2"))) // untested: no guess
    }

    // Frames 9 to 11: the code doesn't explain what was seen.

    @Test
    fun untestedVersionsAreNotGuessed() {
        val r = explain(ExposureReason.APP_NOT_READY, android16, d(Library.CRONET_BUNDLED, "130.0.6723.40"))!!
        assertFalse(r.matchesObserved)
        assertEquals(
            "PrivacyScope can't tell the likely reason. It probably uses its own copy of Chrome's networking (Cronet 130), a version that hasn't been tested.",
            r.text,
        )
        assertEquals(
            "PrivacyScope can't tell the likely reason. It probably includes its own encryption library (Conscrypt 2.5.2), a version that hasn't been tested.",
            text(ExposureReason.APP_NOT_READY, android16, d(Library.CONSCRYPT, "2.5.2")),
        )
        assertEquals(
            "PrivacyScope can't tell the likely reason. It probably uses OkHttp, which relies on Android's own encryption. " +
                "The version of that encryption on this phone hasn't been tested.",
            text(ExposureReason.APP_NOT_READY, inBetween, d(Library.OKHTTP)),
        )
        assertEquals(
            "PrivacyScope can't tell the likely reason. It probably uses Chrome's networking from Google Play services, " +
                "whose version on this phone (25.01) hasn't been tested.",
            text(ExposureReason.APP_NOT_READY, inBetween, d(Library.CRONET_PLAY_SERVICES)),
        )
        assertEquals(
            "PrivacyScope can't tell the likely reason. No known library found. It probably uses Android's built-in " +
                "connection code, whose version on this phone hasn't been tested.",
            text(ExposureReason.APP_NOT_READY, inBetween),
        )
    }

    @Test
    fun unknownVersionsAreCalledUnknown() {
        assertEquals(
            "PrivacyScope can't tell the likely reason. It probably includes its own encryption library (Conscrypt), in an unknown version.",
            text(ExposureReason.APP_NOT_READY, android16, d(Library.CONSCRYPT)),
        )
        assertEquals(
            "PrivacyScope can't tell the likely reason. It probably uses its own copy of Chrome's networking (Cronet), in an unknown version.",
            text(ExposureReason.APP_NOT_READY, android16, d(Library.CRONET_BUNDLED)),
        )
    }

    @Test
    fun whenTheCodeDisagreesWithWhatWasSeenItSaysSo() {
        val r = explain(ExposureReason.APP_NOT_READY, android16, d(Library.FLUTTER))!!
        assertFalse(r.matchesObserved)
        assertEquals(
            "It probably uses Flutter, whose built-in encryption is quantum-safe on every Android version. These connections " +
                "likely come from another part of the app, such as an ads or analytics library.",
            r.text,
        )
        val p = explain(ExposureReason.ALL_PROTECTED, android16, d(Library.OKHTTP))!!
        assertFalse(p.matchesObserved)
        assertEquals(
            "It probably uses OkHttp on Android 16, which isn't quantum-safe by default. Its quantum-safe connections likely " +
                "come from another part of the app.",
            p.text,
        )
        // The fix of a stack that doesn't explain the label is not offered.
        assertEquals(
            "It probably uses its own copy of Chrome's networking (Cronet 98), a version too old to be quantum-safe. Its " +
                "quantum-safe connections likely come from another part of the app.",
            text(ExposureReason.ALL_PROTECTED, android16, d(Library.CRONET_BUNDLED, "98.0.4758.101")),
        )
    }

    /** Rules that hold for every sentence: hedged when inferred, no semicolons, contractions. */
    @Test
    fun everySentenceIsHedgedAndPlain() {
        val devices = listOf(android16, oldPhone, beta, inBetween)
        val sets = listOf(
            emptyList(), listOf(d(Library.WEBVIEW)), listOf(d(Library.FLUTTER)), listOf(d(Library.OKHTTP)),
            listOf(d(Library.REACT_NATIVE), d(Library.OKHTTP)), listOf(d(Library.CONSCRYPT)), listOf(d(Library.CONSCRYPT, "2.5.2")),
            listOf(d(Library.CONSCRYPT, "2.10.0")), listOf(d(Library.CRONET_BUNDLED, "98.0.1.2")), listOf(d(Library.CRONET_BUNDLED, "130.0.1.2")),
            listOf(d(Library.CRONET_BUNDLED, "155.0.1.2")), listOf(d(Library.CHROMIUM, "140.0.1.2")), listOf(d(Library.HTTP_ENGINE)),
            listOf(d(Library.CRONET_PLAY_SERVICES)), listOf(d(Library.KTOR_CIO)), listOf(d(Library.OKHTTP), d(Library.CRONET_BUNDLED, "155.0.1.2")),
        )
        var n = 0
        for (dev in devices) for (found in sets) for (reason in ExposureReason.entries) for (both in listOf(false, true)) {
            val r = LikelyReasons.explain(reason, LikelyReasons.assess(found, dev), sawBoth = both) ?: continue
            n++
            assertNoSemicolons(r.text)
            assertTrue(r.text, Regex("""\b(likely|probably)\b""", RegexOption.IGNORE_CASE).containsMatchIn(r.text))
            for (uncontracted in listOf("is not", "has not", "does not", "do not", "can not", "cannot", "will not", "it is")) {
                assertFalse(r.text, r.text.contains(uncontracted, ignoreCase = true))
            }
        }
        assertTrue(n > 300)
    }
}
