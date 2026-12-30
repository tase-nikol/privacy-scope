package app.privacyscope.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Phone
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

private class Page(val icon: ImageVector, val title: String, val intro: String, val points: List<String>, val note: String? = null)

private val pages = listOf(
    Page(
        Icons.Filled.Search,
        "See which apps keep your data safe for the future",
        "Your apps lock what they send with encryption. But some data sent today could be recorded and " +
            "unlocked years from now by quantum computers.",
        listOf(
            "PrivacyScope checks how each app's connections are locked.",
            "It shows which apps already use the newer, stronger encryption.",
            "And what you can do about the rest.",
        ),
        note = "PrivacyScope doesn't use quantum computers. It checks whether your apps are ready for them.",
    ),
    Page(
        Icons.Filled.Phone,
        "Why PrivacyScope asks to be a VPN",
        "To see how each app connects, without root, Android requires PrivacyScope to act as a VPN. " +
            "PrivacyScope's VPN works only inside your phone:",
        listOf(
            "Your internet traffic is not sent to us. It goes straight to where it was going.",
            "It doesn't hide your location or change your connection.",
            "It can't read your messages, passwords or pages. They stay encrypted.",
            "Android shows a key icon while it's on. You can stop it at any time.",
            "Only one VPN can be on at a time. If you turn on another VPN, PrivacyScope stops checking until you start it again.",
        ),
    ),
    Page(
        Icons.Filled.Lock,
        "Our privacy promise",
        "PrivacyScope is built to know as little as possible.",
        listOf(
            "Everything stays on your phone. Nothing is sent anywhere unless you export it yourself.",
            "We look only at the outside of each connection: which app, which service, and what kind of lock. Never what's inside.",
            "Records are deleted automatically after 30 days, or sooner if you choose.",
            "No account and no ads.",
        ),
    ),
)

/**
 * Three screens, then Start. [onStart] asks for the permissions and starts checking; [onSkip]
 * goes to Home without starting (Home then offers to start).
 */
@Composable
fun OnboardingScreen(onStart: () -> Unit, onSkip: () -> Unit) {
    val pager = rememberPagerState { pages.size }
    val scope = rememberCoroutineScope()
    val last = pager.currentPage == pages.lastIndex

    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
            HorizontalPager(pager, Modifier.weight(1f).fillMaxWidth(), verticalAlignment = Alignment.Top) { i -> PageContent(pages[i]) }

            Centered {
                Column(Modifier.padding(horizontal = 24.dp, vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Dots(pager.currentPage, pages.size)
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        if (last) {
                            TextButton(onClick = onSkip, modifier = Modifier.heightIn(min = 48.dp)) { Text("Not now") }
                        } else {
                            TextButton(onClick = onSkip, modifier = Modifier.heightIn(min = 48.dp)) { Text("Skip") }
                        }
                        Spacer(Modifier.weight(1f))
                        Button(
                            onClick = { if (last) onStart() else scope.launch { pager.animateScrollToPage(pager.currentPage + 1) } },
                            modifier = Modifier.heightIn(min = 48.dp),
                        ) { Text(if (last) "Start checking" else "Next") }
                    }
                }
            }
        }
    }
}

@Composable
private fun PageContent(page: Page) {
    Centered {
        Column(
            Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 24.dp, vertical = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Box(
                Modifier.size(72.dp).clip(CircleShape).background(MaterialTheme.colorScheme.primaryContainer),
                contentAlignment = Alignment.Center,
            ) {
                Icon(page.icon, contentDescription = null, tint = MaterialTheme.colorScheme.onPrimaryContainer, modifier = Modifier.size(36.dp))
            }
            Text(page.title, style = MaterialTheme.typography.headlineMedium, modifier = Modifier.semantics { heading() })
            Text(page.intro, style = MaterialTheme.typography.bodyLarge)
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) { page.points.forEach { Bullet(it) } }
            page.note?.let {
                Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun Dots(current: Int, count: Int) {
    Row(
        Modifier.fillMaxWidth().semantics { contentDescription = "Page ${current + 1} of $count" },
        horizontalArrangement = Arrangement.Center,
    ) {
        repeat(count) { i ->
            Box(
                Modifier.padding(4.dp).size(8.dp).clip(CircleShape).background(
                    if (i == current) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant,
                ),
            )
        }
    }
}
