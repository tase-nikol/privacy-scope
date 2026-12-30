package app.privacyscope.capture

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/** Parses /proc/net/{tcp,udp}[6] lines, used on Android 9 and below. */
object ProcNetParser {
    private val whitespace = Regex("\\s+")

    /** Returns the uid of the socket bound to [localPort], or -1. */
    fun findUid(lines: List<String>, localPort: Int): Int {
        for (line in lines) {
            val f = line.trim().split(whitespace)
            if (f.size < 8 || !f[0].endsWith(":")) continue
            val port = f[1].substringAfterLast(':').toIntOrNull(16) ?: continue
            if (port == localPort) return f[7].toIntOrNull() ?: continue
        }
        return -1
    }
}

/** Maps a flow to the app that owns its socket. */
class UidResolver(context: Context) {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val packageManager = context.packageManager
    private val packageNames = ConcurrentHashMap<Int, String>()

    fun identify(key: FlowKey): AppIdentity {
        val uid = resolveUid(key)
        return if (uid < 0) AppIdentity.UNKNOWN else AppIdentity(uid, packageName(uid))
    }

    private fun resolveUid(key: FlowKey): Int {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            return try {
                connectivity.getConnectionOwnerUid(
                    key.protocol,
                    InetSocketAddress(ipToAddress(key.srcIp), key.srcPort),
                    InetSocketAddress(ipToAddress(key.dstIp), key.dstPort),
                )
            } catch (e: SecurityException) {
                -1
            } catch (e: IllegalArgumentException) {
                -1
            }
        }
        val files = if (key.protocol == Protocol.TCP) listOf("/proc/net/tcp6", "/proc/net/tcp")
        else listOf("/proc/net/udp6", "/proc/net/udp")
        for (path in files) {
            try {
                val uid = ProcNetParser.findUid(File(path).readLines(), key.srcPort)
                if (uid >= 0) return uid
            } catch (e: IOException) {
                // unreadable; try next
            } catch (e: SecurityException) {
                // unreadable; try next
            }
        }
        return -1
    }

    /** First package for the uid. Shared uids have several; we report the first. */
    private fun packageName(uid: Int): String? {
        packageNames[uid]?.let { return it }
        val name = try {
            packageManager.getPackagesForUid(uid)?.firstOrNull()
        } catch (e: PackageManager.NameNotFoundException) {
            null
        }
        if (name != null) packageNames[uid] = name
        return name
    }
}
