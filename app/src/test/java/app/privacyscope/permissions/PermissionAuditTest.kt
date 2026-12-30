package app.privacyscope.permissions

import org.junit.Test
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

class PermissionAuditTest {
    private val granted = 2

    private fun audit(requested: Array<String>?, flags: IntArray?, dangerous: Set<String>, platform: Map<String, String> = emptyMap()) =
        PermissionAudit.granted(requested, flags, granted, { platform[it] }, { it in dangerous })

    @Test fun onlyGrantedDangerousPermissionsAreListed() {
        val r = arrayOf("android.permission.CAMERA", "android.permission.RECORD_AUDIO", "android.permission.INTERNET")
        val out = audit(r, intArrayOf(granted or 1, 1, granted or 1), setOf(r[0], r[1]))
        assertEquals(listOf("android.permission.CAMERA"), out.map { it.name })
    }

    @Test fun nullInputGivesEmpty() {
        assertTrue(audit(null, null, emptySet()).isEmpty())
        assertTrue(audit(arrayOf("a"), null, emptySet()).isEmpty())
    }

    @Test fun shortFlagArrayDoesNotCrash() {
        val r = arrayOf("android.permission.CAMERA", "android.permission.RECORD_AUDIO")
        assertEquals(1, audit(r, intArrayOf(granted), r.toSet()).size)
    }

    @Test fun groupsMapAndFallBackToPlatformGroup() {
        assertEquals(PermissionGroup.LOCATION, PermissionAudit.groupOf("android.permission.ACCESS_FINE_LOCATION", null))
        assertEquals(PermissionGroup.MICROPHONE, PermissionAudit.groupOf("android.permission.RECORD_AUDIO", "ignored"))
        assertEquals(PermissionGroup.NEARBY_DEVICES, PermissionAudit.groupOf("android.permission.FUTURE_THING", "android.permission-group.NEARBY_DEVICES"))
        assertEquals(PermissionGroup.OTHER, PermissionAudit.groupOf("com.vendor.PERM", null))
    }

    @Test fun duplicatesAreRemovedAndOrderIsStable() {
        val r = arrayOf("android.permission.RECORD_AUDIO", "android.permission.CAMERA", "android.permission.CAMERA")
        val out = audit(r, intArrayOf(granted, granted, granted), r.toSet())
        assertEquals(listOf(PermissionGroup.CAMERA, PermissionGroup.MICROPHONE), out.map { it.group })
    }

    @Test fun appPermissionsSummary() {
        val r = arrayOf("android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION")
        val p = AppPermissions("p", "P", false, audit(r, intArrayOf(granted, granted), r.toSet()))
        assertEquals(listOf(PermissionGroup.LOCATION), p.groups)
        assertTrue(p.hasBackgroundLocation)
        assertFalse(AppPermissions("p", "P", false, emptyList()).hasBackgroundLocation)
    }
}
