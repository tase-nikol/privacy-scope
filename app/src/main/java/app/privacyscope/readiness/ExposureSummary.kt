package app.privacyscope.readiness

import app.privacyscope.trackers.DestinationCategory
import app.privacyscope.trackers.DestinationClassifier

/** Stored handshakes counted by app, host, label and selected group (one row of a GROUP BY). */
data class HandshakeCount(
    val appPackage: String,
    val host: String,
    val pqLabel: String,
    val selectedGroup: String,
    val n: Int,
)

/** The plain-language verdict for an app. */
enum class Exposure { EXPOSED, PARTLY, PROTECTED, NOT_ENOUGH_DATA }

/** Why an app got its verdict; each has one sentence and advice in the UI. */
enum class ExposureReason {
    /** (Almost) every assessed connection used a post-quantum key exchange. */
    ALL_PROTECTED,
    /** Some connections protected, some not. */
    MIXED,
    /** Mostly CLASSICAL_ONLY: the app itself does not offer post-quantum key exchange. */
    APP_NOT_READY,
    /** Mostly PQ_CAPABLE_NOT_USED: the app offers it, the servers do not choose it. */
    SERVICES_NOT_READY,
    /** Fewer than [ExposureSummary.MIN_ASSESSED] connections could be assessed. */
    TOO_FEW,
    /** Connections were seen, but none could be assessed (all UNKNOWN). */
    CANT_TELL,
}

data class DestinationCount(
    val host: String,
    val category: DestinationCategory,
    val labels: Map<PqLabel, Int>,
    /** Selected groups as stored (hex, e.g. "0x11ec"), without empties. */
    val selectedGroups: Set<String>,
) {
    val connections: Int get() = labels.values.sum()
}

data class AppExposure(
    /** As stored: a package name, "uid:N" or "unknown". */
    val appPackage: String,
    val exposure: Exposure,
    val reason: ExposureReason,
    /** Weighted share (0..1) of assessed connections that were PQ_PROTECTED; null if none assessed. */
    val score: Double?,
    val labels: Map<PqLabel, Int>,
    /** Weighted number of assessed connections that were not protected: the sort key. */
    val exposedWeight: Double,
    /** True if an exposed connection went to a health, finance or messaging service. */
    val sensitiveExposed: Boolean,
    val destinations: List<DestinationCount>,
) {
    val assessed: Int get() = labels.filterKeys { it != PqLabel.UNKNOWN }.values.sum()
    val connections: Int get() = labels.values.sum()

    /**
     * True if more than half of the services (hosts) with an assessed connection were offered the
     * newer encryption and never accepted it (PQ_CAPABLE_NOT_USED, no PQ_PROTECTED). The UI says
     * "most of the services" only then, otherwise "some".
     */
    val mostServicesDecline: Boolean get() {
        val assessedHosts = destinations.filter { d -> d.labels.any { (l, n) -> l != PqLabel.UNKNOWN && n > 0 } }
        val declining = assessedHosts.count { d ->
            (d.labels[PqLabel.PQ_CAPABLE_NOT_USED] ?: 0) > 0 && (d.labels[PqLabel.PQ_PROTECTED] ?: 0) == 0
        }
        return declining * 2 > assessedHosts.size
    }
}

data class PhoneExposure(
    /** Weighted share (0..1) of all assessed connections that were protected; null if none. */
    val score: Double?,
    val exposure: Exposure,
    /** Most exposed first. */
    val apps: List<AppExposure>,
    val assessed: Int,
)

/**
 * Turns stored handshake counts into the plain-language summary on the Home and app screens.
 * Same score as [AppReadiness.score]: the weighted share of assessed connections (everything but
 * UNKNOWN) that were PQ_PROTECTED, with weights by destination sensitivity.
 *
 * The thresholds below are PROVISIONAL UI choices, like [SensitivityWeights]; they decide only the
 * words shown, never the exported data.
 */
object ExposureSummary {
    /** Assessed connections needed before an app gets a verdict. */
    const val MIN_ASSESSED = 3
    /** At or above: "Protected". */
    const val PROTECTED_AT = 0.9
    /** Below: "Exposed". In between: "Partly protected". */
    const val EXPOSED_BELOW = 0.5

    private val SENSITIVE = setOf(DestinationCategory.HEALTH, DestinationCategory.FINANCE, DestinationCategory.MESSAGING)

    fun build(
        rows: List<HandshakeCount>,
        classifier: DestinationClassifier,
        weights: SensitivityWeights = SensitivityWeights(),
    ): PhoneExposure {
        val categories = HashMap<String, DestinationCategory>()
        fun category(host: String) = categories.getOrPut(host) { classifier.categorize(host) }

        var phoneProtected = 0.0
        var phoneAssessed = 0.0
        var phoneAssessedCount = 0
        val apps = rows.groupBy { it.appPackage }.map { (pkg, appRows) ->
            var protectedW = 0.0
            var assessedW = 0.0
            var sensitiveExposed = false
            for (r in appRows) {
                val label = labelOf(r.pqLabel)
                if (label == PqLabel.UNKNOWN) continue
                val cat = category(r.host)
                val w = weights.of(cat) * r.n
                assessedW += w
                if (label == PqLabel.PQ_PROTECTED) protectedW += w
                else if (cat in SENSITIVE) sensitiveExposed = true
            }
            phoneProtected += protectedW
            phoneAssessed += assessedW
            val labels = count(appRows)
            phoneAssessedCount += labels.filterKeys { it != PqLabel.UNKNOWN }.values.sum()
            val score = if (assessedW > 0) protectedW / assessedW else null
            val (exposure, reason) = verdict(labels, score)
            AppExposure(
                appPackage = pkg,
                exposure = exposure,
                reason = reason,
                score = score,
                labels = labels,
                exposedWeight = assessedW - protectedW,
                sensitiveExposed = sensitiveExposed,
                destinations = appRows.groupBy { it.host }.map { (host, hostRows) ->
                    DestinationCount(
                        host = host,
                        category = category(host),
                        labels = count(hostRows),
                        selectedGroups = hostRows.map { it.selectedGroup }.filter { it.isNotEmpty() }.toSet(),
                    )
                }.sortedByDescending { it.connections },
            )
        }.sortedWith(
            compareBy<AppExposure> { it.exposure.ordinal } // EXPOSED, PARTLY, PROTECTED, NOT_ENOUGH_DATA
                .thenByDescending { it.exposedWeight }
                .thenByDescending { it.connections }
                .thenBy { it.appPackage },
        )
        val phoneScore = if (phoneAssessed > 0) phoneProtected / phoneAssessed else null
        val phoneExposure = when {
            phoneScore == null || phoneAssessedCount < MIN_ASSESSED -> Exposure.NOT_ENOUGH_DATA
            else -> band(phoneScore)
        }
        return PhoneExposure(phoneScore, phoneExposure, apps, phoneAssessedCount)
    }

    fun verdict(labels: Map<PqLabel, Int>, score: Double?): Pair<Exposure, ExposureReason> {
        val assessed = labels.filterKeys { it != PqLabel.UNKNOWN }.values.sum()
        if (assessed == 0) {
            return Exposure.NOT_ENOUGH_DATA to
                if ((labels[PqLabel.UNKNOWN] ?: 0) >= MIN_ASSESSED) ExposureReason.CANT_TELL else ExposureReason.TOO_FEW
        }
        if (assessed < MIN_ASSESSED || score == null) return Exposure.NOT_ENOUGH_DATA to ExposureReason.TOO_FEW
        val exposure = band(score)
        val reason = when (exposure) {
            Exposure.PROTECTED -> ExposureReason.ALL_PROTECTED
            Exposure.PARTLY -> ExposureReason.MIXED
            else -> if ((labels[PqLabel.PQ_CAPABLE_NOT_USED] ?: 0) > (labels[PqLabel.CLASSICAL_ONLY] ?: 0)) {
                ExposureReason.SERVICES_NOT_READY
            } else {
                ExposureReason.APP_NOT_READY
            }
        }
        return exposure to reason
    }

    private fun band(score: Double) = when {
        score >= PROTECTED_AT -> Exposure.PROTECTED
        score < EXPOSED_BELOW -> Exposure.EXPOSED
        else -> Exposure.PARTLY
    }

    private fun count(rows: List<HandshakeCount>): Map<PqLabel, Int> =
        rows.groupBy { labelOf(it.pqLabel) }.mapValues { (_, r) -> r.sumOf { it.n } }

    /** Stored label name; empty (still in progress when capture stopped) or unrecognised counts as UNKNOWN. */
    fun labelOf(stored: String): PqLabel = PqLabel.entries.firstOrNull { it.name == stored } ?: PqLabel.UNKNOWN
}
