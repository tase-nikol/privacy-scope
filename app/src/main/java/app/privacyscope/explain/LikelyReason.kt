package app.privacyscope.explain

import app.privacyscope.readiness.ExposureReason

/** The phone's own networking components, which decide the outcome for several libraries. */
data class DeviceStack(
    val android: AndroidVersion,
    /** Conscrypt Mainline module version code (Android 10+), if readable. */
    val conscryptModule: Long? = null,
    /** Android System WebView (or the WebView provider in use) versionName. */
    val webViewVersion: String? = null,
    /** Google Play services versionName, e.g. "26.49.34 (190400-...)". */
    val playServicesVersion: String? = null,
    /** HttpEngine's Chromium version (Android 14+). */
    val httpEngineVersion: String? = null,
)

/**
 * What one networking stack in the app means on this phone. A sentence is built as
 * "it [subject], [detail]. [facts] [fix]": [detail] is a short clause (or null), [facts] are full
 * sentences that always follow, [fix] is a full sentence shown only when the stack explains what was
 * seen. [short] is the outcome in a few words, for a two-part sentence.
 * [library] null is the fallback: no known library, so Android's own code is assumed.
 */
data class StackAssessment(
    val library: Library?,
    val name: String,
    val outcome: Outcome,
    val subject: String,
    val detail: String?,
    val short: String,
    val facts: List<String> = emptyList(),
    val fix: String? = null,
)

/** A likely reason for the observed label. Always an inference: the observed label stays the result. */
data class LikelyReason(
    val text: String,
    /** True if a detected stack predicts what was observed; false if the text explains a mismatch. */
    val matchesObserved: Boolean,
    val basis: List<StackAssessment>,
)

/**
 * Explains an app's observed label with the networking stacks found in its APK and the libmatrix
 * findings for this phone's versions. Picks the stack whose expected outcome matches what was
 * observed; when none does, says so instead of forcing a match.
 */
object LikelyReasons {
    /** Order of preference when several stacks could explain the same outcome. */
    private val PRIORITY = listOf(
        Library.CHROMIUM, Library.KTOR_CIO, Library.CRONET_BUNDLED, Library.FLUTTER, Library.CONSCRYPT,
        Library.OKHTTP, Library.CRONET_PLAY_SERVICES, Library.HTTP_ENGINE, null /* platform */, Library.WEBVIEW,
    )

    /** Stacks that carry an app's own traffic (WebView is weak evidence and is not one). */
    private val PRIMARY = setOf(
        Library.FLUTTER, Library.REACT_NATIVE, Library.OKHTTP, Library.CONSCRYPT, Library.CRONET_BUNDLED,
        Library.CRONET_PLAY_SERVICES, Library.HTTP_ENGINE, Library.KTOR_CIO, Library.CHROMIUM,
    )

    private const val NO_LIBRARY = "No known library found."
    private const val APP_UPDATE = "An app update may fix this."

    fun assess(detections: List<Detection>, device: DeviceStack): List<StackAssessment> {
        val libs = detections.associateBy { it.library }
        val android = device.android.label
        val out = ArrayList<StackAssessment>()
        for (d in detections) {
            val a = when (d.library) {
                Library.REACT_NATIVE -> null // assessed as OKHTTP, named React Native
                Library.FLUTTER -> StackAssessment(
                    d.library, "Flutter", LibMatrix.flutter, "uses Flutter",
                    "whose built-in encryption is quantum-safe on every Android version", "quantum-safe",
                )
                Library.OKHTTP -> {
                    val rn = Library.REACT_NATIVE in libs
                    val name = if (rn) "React Native" else "OkHttp"
                    when (LibMatrix.platform(device.conscryptModule, device.android)) {
                        Outcome.CLASSICAL -> StackAssessment(
                            d.library, "$name on $android", Outcome.CLASSICAL, "uses $name on $android",
                            if (rn) "whose networking isn't quantum-safe by default" else "which isn't quantum-safe by default",
                            "not quantum-safe by default",
                        )
                        Outcome.PQ -> StackAssessment(
                            d.library, "$name on $android", Outcome.PQ, "uses $name on $android",
                            "where it's quantum-safe by default", "quantum-safe",
                        )
                        Outcome.UNTESTED -> StackAssessment(
                            d.library, name, Outcome.UNTESTED, "uses $name", "which relies on Android's own encryption", "untested",
                            facts = listOf("The version of that encryption on this phone hasn't been tested."),
                        )
                    }
                }
                Library.CONSCRYPT -> {
                    val v = d.version
                    val name = "Conscrypt" + (v?.let { " $it" } ?: "")
                    val subject = "includes its own encryption library ($name)"
                    when {
                        LibMatrix.bundledConscrypt(v) == Outcome.PQ -> StackAssessment(
                            d.library, name, Outcome.PQ, subject, "which is quantum-safe on every Android version", "quantum-safe",
                        )
                        v == null -> StackAssessment(d.library, name, Outcome.UNTESTED, subject, "in an unknown version", "unknown version")
                        else -> StackAssessment(d.library, name, Outcome.UNTESTED, subject, "a version that hasn't been tested", "untested")
                    }
                }
                Library.CRONET_BUNDLED -> chromiumBased(
                    d.library, LibMatrix.major(d.version), "uses its own copy of Chrome's networking (Cronet %d)",
                    "Cronet %d", fix = APP_UPDATE,
                )
                Library.CHROMIUM -> chromiumBased(
                    d.library, LibMatrix.major(d.version), "uses the Chromium %d browser engine", "Chromium %d",
                    fix = APP_UPDATE,
                )
                Library.HTTP_ENGINE -> chromiumBased(
                    d.library, LibMatrix.major(device.httpEngineVersion), "uses Android's built-in Chrome networking (version %d)",
                    "Android's built-in Chrome networking %d", fix = "Updating Android should fix this.",
                )
                Library.WEBVIEW -> chromiumBased(
                    d.library, LibMatrix.major(device.webViewVersion), "shows web pages with Android System WebView %d",
                    "WebView %d", fix = "Updating Android System WebView should fix this.",
                )
                Library.CRONET_PLAY_SERVICES -> {
                    val yw = LibMatrix.gmsYearWeek(device.playServicesVersion)?.let { (y, w) -> "%d.%02d".format(y, w) }
                    val name = "Cronet from Google Play services"
                    val subject = "uses Chrome's networking from Google Play services"
                    when (LibMatrix.playServicesCronet(device.playServicesVersion)) {
                        Outcome.PQ -> StackAssessment(
                            d.library, name, Outcome.PQ, subject, "which is quantum-safe in the version on this phone ($yw)", "quantum-safe",
                        )
                        Outcome.CLASSICAL -> StackAssessment(
                            d.library, name, Outcome.CLASSICAL, subject, null, "too old to be quantum-safe",
                            facts = listOf("The version on this phone ($yw) is too old to be quantum-safe."),
                            fix = "Updating Google Play services should fix this.",
                        )
                        Outcome.UNTESTED -> StackAssessment(
                            d.library, name, Outcome.UNTESTED, subject,
                            if (yw != null) "whose version on this phone ($yw) hasn't been tested" else "in an unknown version",
                            if (yw != null) "untested" else "unknown version",
                        )
                    }
                }
                Library.KTOR_CIO -> StackAssessment(
                    d.library, "Ktor (CIO)", LibMatrix.ktorCio, "uses Ktor's CIO engine",
                    "which only supports older encryption", "older encryption only",
                )
            }
            if (a != null) out += a
        }
        if (detections.none { it.library in PRIMARY }) {
            val outcome = LibMatrix.platform(device.conscryptModule, device.android)
            out += StackAssessment(
                null, "Android's built-in connection code on $android", outcome,
                "uses Android's built-in connection code",
                when (outcome) {
                    Outcome.PQ -> "which is quantum-safe by default on $android"
                    Outcome.CLASSICAL -> "which isn't quantum-safe by default on $android"
                    Outcome.UNTESTED -> "whose version on this phone hasn't been tested"
                },
                when (outcome) {
                    Outcome.PQ -> "quantum-safe"
                    Outcome.CLASSICAL -> "not quantum-safe by default"
                    Outcome.UNTESTED -> "untested"
                },
            )
        }
        return out.sortedBy { PRIORITY.indexOf(it.library) }
    }

    private fun chromiumBased(lib: Library, major: Int?, subject: String, name: String, fix: String): StackAssessment {
        val outcome = LibMatrix.chromium(major)
        val s = if (major != null) subject.format(major) else subject.replace(" %d", "").replace(" (version)", "")
        val n = if (major != null) name.format(major) else name.replace(" %d", "")
        return when {
            outcome == Outcome.PQ -> StackAssessment(lib, n, outcome, s, "which is quantum-safe", "quantum-safe")
            outcome == Outcome.CLASSICAL ->
                StackAssessment(lib, n, outcome, s, "a version too old to be quantum-safe", "too old to be quantum-safe", fix = fix)
            major == null -> StackAssessment(lib, n, outcome, s, "in an unknown version", "unknown version")
            else -> StackAssessment(lib, n, outcome, s, "a version that hasn't been tested", "untested")
        }
    }

    /** "it uses X, which …. Facts. Fix." Lower-case "it" for use after a colon. */
    private fun sentence(a: StackAssessment, withFix: Boolean): String {
        val first = if (a.library == null) "$NO_LIBRARY It probably ${a.subject}" else "it ${a.subject}"
        val parts = listOf(first + (a.detail?.let { ", $it" } ?: "") + ".") + a.facts + listOfNotNull(a.fix.takeIf { withFix })
        return parts.joinToString(" ")
    }

    /** The same with the inference stated: "It probably uses X, which …. Facts." */
    private fun probably(a: StackAssessment): String {
        val first = (if (a.library == null) "$NO_LIBRARY It probably" else "It probably") + " ${a.subject}"
        return (listOf(first + (a.detail?.let { ", $it" } ?: "") + ".") + a.facts).joinToString(" ")
    }

    /** "‹prefix› it uses X, …." After the colon the fallback starts a sentence of its own: "No known library found." */
    private fun likely(prefix: String, a: StackAssessment): String = "$prefix ${sentence(a, withFix = true)}"

    /**
     * The likely reason for an app's observed verdict, or null when nothing in the app or on the
     * phone says anything useful about it. [sawBoth]: the app had both protected and unprotected
     * connections. [mostServicesDecline]: more than half of the services it reached were offered
     * the newer encryption and didn't accept it ([AppExposure.mostServicesDecline]); "most" is
     * said only then, otherwise "some".
     */
    fun explain(
        reason: ExposureReason,
        stacks: List<StackAssessment>,
        sawBoth: Boolean = false,
        mostServicesDecline: Boolean = false,
    ): LikelyReason? {
        if (stacks.isEmpty()) return null
        val pq = stacks.filter { it.outcome == Outcome.PQ }
        val cl = stacks.filter { it.outcome == Outcome.CLASSICAL }
        val primary = stacks.filter { it.library in PRIMARY }
        fun matched(text: String, a: StackAssessment) = LikelyReason(text, true, listOf(a))
        fun one(a: StackAssessment) = matched(
            if (a.library == null) sentence(a, withFix = true) else "Likely reason: ${sentence(a, withFix = true)}", a,
        )
        fun both(p: StackAssessment, c: StackAssessment) =
            LikelyReason("Likely reason: it uses both ${p.name} (${p.short}) and ${c.name} (${c.short}).", true, listOf(p, c))
        // Some connections protected and some not, and the app has a stack for each: name both.
        if (sawBoth && pq.isNotEmpty() && cl.isNotEmpty() &&
            reason in setOf(ExposureReason.APP_NOT_READY, ExposureReason.ALL_PROTECTED)
        ) {
            return both(pq.first(), cl.first())
        }
        val services = (if (mostServicesDecline) "Most" else "Some") + " of the services it connects to don't accept it yet."
        return when (reason) {
            ExposureReason.ALL_PROTECTED -> pq.firstOrNull()?.let { one(it) }
                ?: mismatch(observedPq = true, primary.firstOrNull() ?: stacks.first())
            ExposureReason.APP_NOT_READY -> cl.firstOrNull()?.let { one(it) }
                ?: mismatch(observedPq = false, primary.firstOrNull() ?: stacks.first())
            ExposureReason.SERVICES_NOT_READY -> pq.firstOrNull()?.let {
                matched("Likely reason: it ${it.subject}, which can use the newer encryption. $services", it)
            } ?: LikelyReason("Likely reason: the app offers the newer encryption. $services", false, emptyList())
            ExposureReason.MIXED -> {
                val p = pq.firstOrNull()
                val c = cl.firstOrNull()
                when {
                    p != null && c != null -> both(p, c)
                    p != null -> matched(likely("Likely reason for the quantum-safe part:", p), p)
                    c != null -> matched(likely("Likely reason for the part that isn't quantum-safe:", c), c)
                    else -> null
                }
            }
            ExposureReason.TOO_FEW, ExposureReason.CANT_TELL -> {
                val a = primary.firstOrNull() ?: stacks.first()
                when (a.outcome) {
                    Outcome.PQ -> matched(likely("It'll likely be quantum-safe:", a), a)
                    Outcome.CLASSICAL -> matched(likely("It likely won't be quantum-safe:", a), a)
                    Outcome.UNTESTED -> null
                }
            }
        }
    }

    /** The main stack predicts the opposite of what was seen, or nothing: say so, and never offer its fix. */
    private fun mismatch(observedPq: Boolean, main: StackAssessment): LikelyReason = when {
        main.outcome == Outcome.UNTESTED -> LikelyReason(
            "PrivacyScope can't tell the likely reason. ${probably(main)}", false, listOf(main),
        )
        observedPq -> LikelyReason(
            "${probably(main)} Its quantum-safe connections likely come from another part of the app.", false, listOf(main),
        )
        else -> LikelyReason(
            "${probably(main)} These connections likely come from another part of the app, such as an ads or analytics library.",
            false, listOf(main),
        )
    }
}
