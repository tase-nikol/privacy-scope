package app.privacyscope.permissions

enum class PermissionGroup(val label: String) {
    LOCATION("Location"),
    CAMERA("Camera"),
    MICROPHONE("Microphone"),
    CONTACTS("Contacts"),
    CALENDAR("Calendar"),
    PHONE("Phone"),
    CALL_LOG("Call log"),
    SMS("SMS"),
    STORAGE("Files and media"),
    SENSORS("Body sensors"),
    ACTIVITY_RECOGNITION("Physical activity"),
    NEARBY_DEVICES("Nearby devices"),
    NOTIFICATIONS("Notifications"),
    OTHER("Other"),
}

class GrantedPermission(val name: String, val group: PermissionGroup) {
    /** Short name without the "android.permission." prefix. */
    val shortName: String get() = name.substringAfterLast('.')
}

class AppPermissions(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
    val granted: List<GrantedPermission>,
) {
    val groups: List<PermissionGroup> = granted.map { it.group }.distinct().sortedBy { it.ordinal }
    val hasBackgroundLocation: Boolean = granted.any { it.name == "android.permission.ACCESS_BACKGROUND_LOCATION" }
}

object PermissionAudit {
    private val BY_NAME: Map<String, PermissionGroup> = buildMap {
        fun add(group: PermissionGroup, vararg names: String) = names.forEach { put("android.permission.$it", group) }
        add(PermissionGroup.LOCATION, "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION")
        add(PermissionGroup.CAMERA, "CAMERA")
        add(PermissionGroup.MICROPHONE, "RECORD_AUDIO")
        add(PermissionGroup.CONTACTS, "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS")
        add(PermissionGroup.CALENDAR, "READ_CALENDAR", "WRITE_CALENDAR")
        add(
            PermissionGroup.PHONE, "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE", "ANSWER_PHONE_CALLS",
            "ADD_VOICEMAIL", "USE_SIP", "ACCEPT_HANDOVER", "PROCESS_OUTGOING_CALLS",
        )
        add(PermissionGroup.CALL_LOG, "READ_CALL_LOG", "WRITE_CALL_LOG")
        add(PermissionGroup.SMS, "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "RECEIVE_WAP_PUSH", "RECEIVE_MMS")
        add(
            PermissionGroup.STORAGE, "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES",
            "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "READ_MEDIA_VISUAL_USER_SELECTED", "ACCESS_MEDIA_LOCATION",
        )
        add(PermissionGroup.SENSORS, "BODY_SENSORS", "BODY_SENSORS_BACKGROUND")
        add(PermissionGroup.ACTIVITY_RECOGNITION, "ACTIVITY_RECOGNITION")
        add(PermissionGroup.NEARBY_DEVICES, "BLUETOOTH_CONNECT", "BLUETOOTH_SCAN", "BLUETOOTH_ADVERTISE", "NEARBY_WIFI_DEVICES", "UWB_RANGING")
        add(PermissionGroup.NOTIFICATIONS, "POST_NOTIFICATIONS")
    }

    private val BY_PLATFORM_GROUP: Map<String, PermissionGroup> = mapOf(
        "android.permission-group.LOCATION" to PermissionGroup.LOCATION,
        "android.permission-group.CAMERA" to PermissionGroup.CAMERA,
        "android.permission-group.MICROPHONE" to PermissionGroup.MICROPHONE,
        "android.permission-group.CONTACTS" to PermissionGroup.CONTACTS,
        "android.permission-group.CALENDAR" to PermissionGroup.CALENDAR,
        "android.permission-group.PHONE" to PermissionGroup.PHONE,
        "android.permission-group.CALL_LOG" to PermissionGroup.CALL_LOG,
        "android.permission-group.SMS" to PermissionGroup.SMS,
        "android.permission-group.STORAGE" to PermissionGroup.STORAGE,
        "android.permission-group.READ_MEDIA_AURAL" to PermissionGroup.STORAGE,
        "android.permission-group.READ_MEDIA_VISUAL" to PermissionGroup.STORAGE,
        "android.permission-group.SENSORS" to PermissionGroup.SENSORS,
        "android.permission-group.ACTIVITY_RECOGNITION" to PermissionGroup.ACTIVITY_RECOGNITION,
        "android.permission-group.NEARBY_DEVICES" to PermissionGroup.NEARBY_DEVICES,
        "android.permission-group.NOTIFICATIONS" to PermissionGroup.NOTIFICATIONS,
    )

    /** Our own table first; the platform's group is the fallback for permissions added after this list was written. */
    fun groupOf(permission: String, platformGroup: String?): PermissionGroup =
        BY_NAME[permission] ?: platformGroup?.let { BY_PLATFORM_GROUP[it] } ?: PermissionGroup.OTHER

    /**
     * The dangerous permissions an app has actually been granted.
     * [grantedFlags] are PackageInfo.requestedPermissionsFlags; [bit] is REQUESTED_PERMISSION_GRANTED.
     */
    fun granted(
        requested: Array<String>?,
        grantedFlags: IntArray?,
        bit: Int,
        dangerousGroupOf: (String) -> String?,
        isDangerous: (String) -> Boolean,
    ): List<GrantedPermission> {
        if (requested == null || grantedFlags == null) return emptyList()
        val out = ArrayList<GrantedPermission>()
        for (i in requested.indices) {
            val name = requested[i]
            if (i >= grantedFlags.size || (grantedFlags[i] and bit) == 0) continue
            if (!isDangerous(name)) continue
            out += GrantedPermission(name, groupOf(name, dangerousGroupOf(name)))
        }
        return out.distinctBy { it.name }.sortedWith(compareBy({ it.group.ordinal }, { it.name }))
    }
}
