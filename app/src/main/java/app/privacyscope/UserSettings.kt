package app.privacyscope

import android.content.Context
import app.privacyscope.data.Retention
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** The user's choices, in app-private SharedPreferences. Small reads: fine on the main thread. */
class UserSettings(context: Context) {
    private val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    private val _onboardingDone = MutableStateFlow(prefs.getBoolean(KEY_ONBOARDED, false))
    val onboardingDone: StateFlow<Boolean> = _onboardingDone.asStateFlow()

    fun finishOnboarding() {
        prefs.edit().putBoolean(KEY_ONBOARDED, true).apply()
        _onboardingDone.value = true
    }

    private val _retentionDays = MutableStateFlow(Retention.days(prefs.getInt(KEY_RETENTION, Retention.MAX_DAYS)))
    /** How long stored records are kept: 1, 7 or 30 days. */
    val retentionDays: StateFlow<Int> = _retentionDays.asStateFlow()

    fun setRetentionDays(days: Int) {
        val d = Retention.days(days)
        prefs.edit().putInt(KEY_RETENTION, d).apply()
        _retentionDays.value = d
    }

    private companion object {
        const val KEY_ONBOARDED = "onboarding_done"
        const val KEY_RETENTION = "retention_days"
    }
}
