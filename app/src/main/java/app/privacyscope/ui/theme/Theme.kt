package app.privacyscope.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

/** A status colour pair: [container] behind [content]. Each pair meets WCAG AA (4.5:1) for text. */
@Immutable
data class StatusColor(val container: Color, val content: Color)

/** Colours for the four verdicts. Never the only signal: every status also has a word and an icon. */
@Immutable
data class StatusColors(
    val protected: StatusColor,
    val partly: StatusColor,
    val exposed: StatusColor,
    val unknown: StatusColor,
)

private val LightStatus = StatusColors(
    protected = StatusColor(Color(0xFFD7F3DD), Color(0xFF0B5A24)),
    partly = StatusColor(Color(0xFFFFE9C2), Color(0xFF6B4100)),
    exposed = StatusColor(Color(0xFFFFDAD6), Color(0xFF8C1D18)),
    unknown = StatusColor(Color(0xFFE6E3EA), Color(0xFF45444C)),
)

private val DarkStatus = StatusColors(
    protected = StatusColor(Color(0xFF14421F), Color(0xFFA6F0B6)),
    partly = StatusColor(Color(0xFF4A3000), Color(0xFFFFD592)),
    exposed = StatusColor(Color(0xFF5F1412), Color(0xFFFFB4AB)),
    unknown = StatusColor(Color(0xFF34333A), Color(0xFFD0CED6)),
)

val LocalStatusColors = staticCompositionLocalOf { LightStatus }

@Composable
fun PrivacyScopeTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val scheme = when {
        Build.VERSION.SDK_INT >= 31 -> if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        darkTheme -> darkColorScheme()
        else -> lightColorScheme()
    }
    CompositionLocalProvider(LocalStatusColors provides if (darkTheme) DarkStatus else LightStatus) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}
