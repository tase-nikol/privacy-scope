package app.privacyscope.capture

import app.privacyscope.readiness.AppReadiness
import app.privacyscope.trackers.AppDomains
import kotlinx.coroutines.flow.MutableStateFlow

/** Process-wide view of the running capture, for the UI. */
object CaptureState {
    val running = MutableStateFlow(false)
    val apps = MutableStateFlow<List<AppFlowSummary>>(emptyList())
    val readiness = MutableStateFlow<List<AppReadiness>>(emptyList())
    val domains = MutableStateFlow<List<AppDomains>>(emptyList())
    /** Every flow of the last capture, for export. Metadata only. */
    val flows = MutableStateFlow<List<FlowSnapshot>>(emptyList())
    val unsupportedPackets = MutableStateFlow(0L)
    /** When the last capture died without a stop, if the app found out on opening. Null otherwise. */
    val interruptedAtMs = MutableStateFlow<Long?>(null)
}
