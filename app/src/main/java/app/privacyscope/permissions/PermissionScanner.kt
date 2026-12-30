package app.privacyscope.permissions

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Build

/** Reads the dangerous permissions each installed app has been granted, via PackageManager. */
class PermissionScanner(private val context: Context) {
    private val pm = context.packageManager
    private val infoCache = HashMap<String, PermissionInfo?>()

    fun scan(): List<AppPermissions> {
        val packages: List<PackageInfo> = if (Build.VERSION.SDK_INT >= 33) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }
        return packages.mapNotNull { pi ->
            val ai = pi.applicationInfo ?: return@mapNotNull null
            val granted = PermissionAudit.granted(
                requested = pi.requestedPermissions,
                grantedFlags = pi.requestedPermissionsFlags,
                bit = PackageInfo.REQUESTED_PERMISSION_GRANTED,
                dangerousGroupOf = { info(it)?.group },
                isDangerous = ::isDangerous,
            )
            AppPermissions(
                packageName = pi.packageName,
                label = pm.getApplicationLabel(ai).toString(),
                isSystemApp = (ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0,
                granted = granted,
            )
        }.sortedWith(compareByDescending<AppPermissions> { it.groups.size }.thenBy { it.label.lowercase() })
    }

    private fun info(name: String): PermissionInfo? = infoCache.getOrPut(name) {
        try {
            pm.getPermissionInfo(name, 0)
        } catch (e: PackageManager.NameNotFoundException) {
            null // declared by an app that is not installed
        }
    }

    @Suppress("DEPRECATION") // protectionLevel is the only way to read this before API 28
    private fun isDangerous(name: String): Boolean {
        val i = info(name) ?: return false
        return (i.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE) == PermissionInfo.PROTECTION_DANGEROUS
    }
}
