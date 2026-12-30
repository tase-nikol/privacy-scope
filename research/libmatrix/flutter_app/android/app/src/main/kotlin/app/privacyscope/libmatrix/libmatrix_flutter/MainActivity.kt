package app.privacyscope.libmatrix.libmatrix_flutter

import android.os.Build
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/** Hands the run parameters from the launch intent (am start --es ...) and device facts to Dart. */
class MainActivity : FlutterActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "libmatrix").setMethodCallHandler { call, result ->
            when (call.method) {
                "params" -> result.success(
                    listOf("lib", "variant", "run", "url").associateWith { intent.getStringExtra(it) },
                )
                "device" -> result.success(
                    mapOf(
                        "sdk_int" to Build.VERSION.SDK_INT,
                        "release" to Build.VERSION.RELEASE,
                        "build_id" to Build.ID,
                        "security_patch" to Build.VERSION.SECURITY_PATCH,
                        "model" to Build.MODEL,
                    ),
                )
                else -> result.notImplemented()
            }
        }
    }
}
