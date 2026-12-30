package app.privacyscope.ui

import app.privacyscope.readiness.Exposure
import app.privacyscope.readiness.ExposureReason

/**
 * Every plain-language sentence on the main screens, in one place for review. No jargon here:
 * technical terms belong only in the collapsible "Technical details".
 *
 * "Quantum" means only exposure to future quantum decryption: PrivacyScope does not use quantum
 * computing and must never say it does.
 */
object PlainText {
    fun label(e: Exposure) = when (e) {
        Exposure.PROTECTED -> "Quantum-safe"
        Exposure.PARTLY -> "Partly quantum-safe"
        Exposure.EXPOSED -> "Not quantum-safe"
        Exposure.NOT_ENOUGH_DATA -> "Not checked yet"
    }

    /** One sentence: why the app got its label. */
    fun reason(r: ExposureReason, sensitive: Boolean, mostServicesDecline: Boolean = false): String = when (r) {
        ExposureReason.ALL_PROTECTED ->
            "This app's connections use the newer kind of encryption, built to resist future quantum computers."
        ExposureReason.MIXED ->
            if (sensitive) "Some of this app's connections are protected, but some to banking, health or messaging services still use older encryption."
            else "Some of this app's connections are protected, but others still use older encryption."
        ExposureReason.APP_NOT_READY ->
            if (sensitive) "This app uses older encryption, including for banking, health or messaging services, which future quantum computers may be able to break."
            else "This app still uses older encryption, which future quantum computers may be able to break."
        ExposureReason.SERVICES_NOT_READY ->
            "This app asks for the newer encryption, but ${if (mostServicesDecline) "most" else "some"} of the services it connects to don't use it yet."
        ExposureReason.TOO_FEW ->
            "PrivacyScope has only seen a few of this app's connections so far."
        ExposureReason.CANT_TELL ->
            "PrivacyScope can't read how this app's connections are protected."
    }

    /** "What you can do": short, practical, nothing alarmist. */
    fun advice(r: ExposureReason): List<String> = when (r) {
        ExposureReason.ALL_PROTECTED -> listOf(
            "Nothing to do. Keep the app updated so it stays this way.",
        )
        ExposureReason.MIXED -> listOf(
            "Keep the app updated: protection usually improves with new versions.",
            "For things that must stay private for many years, such as health records, prefer a service that is fully protected.",
        )
        ExposureReason.APP_NOT_READY -> listOf(
            "Update the app: newer versions may add the stronger encryption.",
            "For things that must stay private for many years, such as health records or private messages, consider an app that is already protected.",
            "If it matters to you, ask the app's maker when they plan to add it.",
        )
        ExposureReason.SERVICES_NOT_READY -> listOf(
            "Nothing is wrong on your phone: the app is ready, and the services need to switch it on.",
            "Keep the app updated. Protection will improve as the services catch up.",
        )
        ExposureReason.TOO_FEW -> listOf(
            "Keep PrivacyScope checking and use the app as usual. A result appears after a few connections.",
        )
        ExposureReason.CANT_TELL -> listOf(
            "Nothing you need to do. Some apps connect in ways PrivacyScope can't read yet.",
        )
    }

    /** Under the phone-wide score. */
    fun phoneSummary(e: Exposure): String = when (e) {
        Exposure.PROTECTED -> "Your apps' connections are well protected."
        Exposure.PARTLY -> "Part of your apps' traffic is protected. The apps below are the most exposed."
        Exposure.EXPOSED -> "Most of your apps' traffic uses older encryption. The apps below are the most exposed."
        Exposure.NOT_ENOUGH_DATA -> "Use your phone as usual. Your score appears after a few connections."
    }

    const val WHY_IT_MATTERS =
        "Encrypted data sent today can be recorded and kept. Future quantum computers may be able to " +
            "unlock it years from now. Newer encryption is built to prevent that. PrivacyScope checks which " +
            "kind each app uses. It doesn't use quantum computers itself and never reads what your apps send."

    const val QUANTUM_SAFE_TITLE = "What does quantum-safe mean?"

    /** Two sentences, linked from Home. */
    const val QUANTUM_SAFE_MEANS =
        "A quantum-safe connection uses newer encryption that's built to resist future quantum computers. " +
            "Data sent with older encryption could be recorded today and unlocked by such computers years from now."

    const val EXPORT_CONFIRM_TITLE = "Export and delete?"

    /** Shown before every research export: the records are deleted once they're saved. */
    const val EXPORT_CONFIRM_TEXT =
        "PrivacyScope saves its records as two files in a folder you choose, then deletes them from the app. " +
            "Your score and app labels start again from zero. If saving fails, nothing is deleted."

    const val SCORE_CAPTION = "of your apps' traffic is protected against future quantum computers"
}
