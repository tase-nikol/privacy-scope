package app.privacyscope.explain

/** What a networking stack negotiates against a server that supports X25519MLKEM768. */
enum class Outcome { PQ, CLASSICAL, UNTESTED }

/**
 * The libmatrix findings (research/libmatrix/README.md, run 30/12/2026 on emulators, Android 14 to
 * the Android 18 beta) as rules. Only measured versions decide PQ or CLASSICAL; anything between the
 * last classical and the first PQ version measured is UNTESTED. LibMatrixCsvTest replays
 * results/matrix.csv through these rules, so they cannot drift from the measurement.
 */
object LibMatrix {
    /**
     * Chromium's network stack, wherever it comes from: WebView, Cronet (bundled or from Play
     * services), HttpEngine, Chromium-based browsers. Measured classical: 113, 114, 121, 124, 126.
     * Measured PQ: 133, 145, 147, 155, 157, 159.
     */
    const val CHROMIUM_LAST_CLASSICAL = 126
    const val CHROMIUM_FIRST_PQ = 133

    fun chromium(major: Int?): Outcome = when {
        major == null -> Outcome.UNTESTED
        major <= CHROMIUM_LAST_CLASSICAL -> Outcome.CLASSICAL
        major >= CHROMIUM_FIRST_PQ -> Outcome.PQ
        else -> Outcome.UNTESTED
    }

    /**
     * Android's own TLS (HttpsURLConnection, and OkHttp or React Native without a bundled
     * Conscrypt), i.e. the Conscrypt Mainline module. Measured classical: module 340818082,
     * 350820300, 360526000, 370546200 (Android 14-17 emulators) and 370549380 (Android 17 phone,
     * results/phone-android17). Measured PQ: 380299999 (Android 18 beta 2). Modules in between
     * were not measured: UNTESTED.
     * Without a module version (Android 9 and older, or not readable) the Android version decides:
     * 14-17 measured classical; older releases predate ML-KEM (standardised in 2024).
     */
    const val CONSCRYPT_MODULE_LAST_CLASSICAL = 370_549_380L
    const val CONSCRYPT_MODULE_FIRST_PQ = 380_299_999L

    fun platform(conscryptModule: Long?, android: AndroidVersion): Outcome = when {
        conscryptModule != null && conscryptModule >= CONSCRYPT_MODULE_FIRST_PQ -> Outcome.PQ
        conscryptModule != null && conscryptModule <= CONSCRYPT_MODULE_LAST_CLASSICAL -> Outcome.CLASSICAL
        conscryptModule != null -> Outcome.UNTESTED
        android.release >= 18 -> Outcome.PQ
        else -> Outcome.CLASSICAL
    }

    /**
     * Cronet from Google Play services: the provider ships with Play services. Measured: 24.23.35
     * (provider 126) classical; 25.07.34 (provider 133) and 26.49.34 (provider 159) PQ.
     */
    fun playServicesCronet(gmsVersionName: String?): Outcome {
        val (year, week) = gmsYearWeek(gmsVersionName) ?: return Outcome.UNTESTED
        return when {
            year < 24 || (year == 24 && week <= 23) -> Outcome.CLASSICAL
            year > 25 || (year == 25 && week >= 7) -> Outcome.PQ
            else -> Outcome.UNTESTED
        }
    }

    /** "26.49.34 (190400-...)" -> (26, 49). */
    fun gmsYearWeek(versionName: String?): Pair<Int, Int>? {
        val m = Regex("""^(\d+)\.(\d+)""").find(versionName ?: return null) ?: return null
        return m.groupValues[1].toInt() to m.groupValues[2].toInt()
    }

    /** Conscrypt bundled in the app. Measured PQ: 2.10.0. Older versions were not measured. */
    fun bundledConscrypt(version: String?): Outcome {
        val v = parseVersion(version) ?: return Outcome.UNTESTED
        return if (compareVersions(v, listOf(2, 10, 0)) >= 0) Outcome.PQ else Outcome.UNTESTED
    }

    /**
     * Flutter's dart:io HttpClient uses Dart's own BoringSSL. Measured PQ (Flutter 3.50.1, Dart
     * 3.14.0) on every Android version. The Flutter version cannot be read from an APK reliably,
     * so the finding is applied to any Flutter app: hence always "likely".
     */
    val flutter: Outcome = Outcome.PQ

    /** Ktor's CIO engine speaks only TLS 1.2 with P-256/P-384 and has no setting for groups. */
    val ktorCio: Outcome = Outcome.CLASSICAL

    /** "133.0.6943.137" -> 133. */
    fun major(version: String?): Int? = version?.trim()?.substringBefore('.')?.toIntOrNull()

    fun parseVersion(v: String?): List<Int>? =
        v?.trim()?.split('.', '-')?.map { it.toIntOrNull() ?: return null }?.takeIf { it.isNotEmpty() }

    fun compareVersions(a: List<Int>, b: List<Int>): Int {
        for (i in 0 until maxOf(a.size, b.size)) {
            val c = (a.getOrElse(i) { 0 }).compareTo(b.getOrElse(i) { 0 })
            if (c != 0) return c
        }
        return 0
    }
}

/**
 * The Android release as people know it ("Android 16"). [sdkInt] is Build.VERSION.SDK_INT; a
 * preview build reports the previous SDK level, so the Android 18 beta reports 37 with
 * [preview] true.
 */
data class AndroidVersion(val sdkInt: Int, val preview: Boolean = false) {
    val release: Int
        get() = (if (preview) sdkInt + 1 else sdkInt).let { sdk ->
            when {
                sdk >= 33 -> sdk - 20 // 33 -> 13, 36 -> 16, 37 -> 17, 38 -> 18
                sdk >= 29 -> sdk - 19 // 29 -> 10 ... 32 -> 12L, reported as 12
                sdk == 28 -> 9
                else -> 8
            }.let { if (sdk == 32) 12 else it }
        }

    val label: String get() = "Android $release" + if (preview) " beta" else ""
}
