package app.privacyscope.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.material3.LocalTextStyle
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import app.privacyscope.readiness.Exposure
import app.privacyscope.ui.theme.LocalStatusColors
import app.privacyscope.ui.theme.StatusColor

/** Content never wider than this: readable lines on tablets and in landscape. */
val MaxContentWidth = 640.dp

/** Centres [content] and caps its width. */
@Composable
fun Centered(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Box(modifier.fillMaxWidth(), contentAlignment = Alignment.TopCenter) {
        Box(Modifier.widthIn(max = MaxContentWidth).fillMaxWidth()) { content() }
    }
}

@Composable
fun statusColor(e: Exposure): StatusColor {
    val c = LocalStatusColors.current
    return when (e) {
        Exposure.PROTECTED -> c.protected
        Exposure.PARTLY -> c.partly
        Exposure.EXPOSED -> c.exposed
        Exposure.NOT_ENOUGH_DATA -> c.unknown
    }
}

fun statusIcon(e: Exposure): ImageVector = when (e) {
    Exposure.PROTECTED -> Icons.Filled.CheckCircle
    Exposure.PARTLY, Exposure.EXPOSED -> Icons.Filled.Warning
    Exposure.NOT_ENOUGH_DATA -> Icons.Filled.Info
}

/** The verdict as a word, an icon and a colour: never colour alone. */
@Composable
fun StatusChip(e: Exposure, large: Boolean = false) {
    val color = statusColor(e)
    Row(
        Modifier
            .clip(RoundedCornerShape(50))
            .background(color.container)
            .padding(horizontal = if (large) 14.dp else 10.dp, vertical = if (large) 8.dp else 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Icon(statusIcon(e), contentDescription = null, tint = color.content, modifier = Modifier.size(if (large) 20.dp else 16.dp))
        Text(
            PlainText.label(e),
            color = color.content,
            style = if (large) MaterialTheme.typography.titleMedium else MaterialTheme.typography.labelLarge,
        )
    }
}

/** A heading that opens and closes the content below it. Closed by default. */
@Composable
fun Collapsible(title: String, modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    var open by rememberSaveable(title) { mutableStateOf(false) }
    Column(modifier.fillMaxWidth()) {
        TextButton(
            onClick = { open = !open },
            modifier = Modifier.heightIn(min = 48.dp).semantics { stateDescription = if (open) "Expanded" else "Collapsed" },
        ) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Icon(if (open) Icons.Filled.KeyboardArrowUp else Icons.Filled.KeyboardArrowDown, contentDescription = null)
        }
        AnimatedVisibility(open) { Column(Modifier.padding(horizontal = 12.dp)) { content() } }
    }
}

/**
 * One line that gets smaller rather than cut off: for tab labels on narrow screens with large text.
 * Starts at the theme size and steps down until it fits (never below 60%).
 */
@Composable
fun ShrinkToFitText(text: String) {
    val base = LocalTextStyle.current
    var scale by remember(text) { mutableFloatStateOf(1f) }
    var ready by remember(text) { mutableStateOf(false) }
    Text(
        text,
        maxLines = 1,
        softWrap = false,
        style = base.copy(fontSize = base.fontSize * scale),
        modifier = Modifier.drawWithContent { if (ready) drawContent() },
        onTextLayout = {
            if (it.hasVisualOverflow && scale > 0.6f) scale -= 0.05f else ready = true
        },
    )
}

/** A bullet list item that wraps under its own text, not under the bullet. */
@Composable
fun Bullet(text: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("•", style = MaterialTheme.typography.bodyLarge)
        Text(text, style = MaterialTheme.typography.bodyLarge)
    }
}
