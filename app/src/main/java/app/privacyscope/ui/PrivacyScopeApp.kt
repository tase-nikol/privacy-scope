package app.privacyscope.ui

import android.net.Uri
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Place
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavType
import androidx.navigation.navArgument
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import app.privacyscope.PrivacyScopeApplication

private const val APP_ROUTE = "app/{pkg}"
private const val CAPTURE_ROUTE = "advanced/capture"
private const val READINESS_ROUTE = "advanced/readiness"
private const val READINESS_APP_ROUTE = "advanced/readiness/{uid}"
private const val DOMAINS_ROUTE = "domains/{uid}"

private enum class Destination(val route: String, val label: String, val icon: ImageVector, val children: Set<String> = emptySet()) {
    Home("home", "Home", Icons.Filled.Home, setOf(APP_ROUTE)),
    Permissions("permissions", "Permissions", Icons.Filled.Lock),
    Destinations("destinations", "Destinations", Icons.Filled.Place, setOf(DOMAINS_ROUTE)),
    Settings("settings", "Settings", Icons.Filled.Settings, setOf(CAPTURE_ROUTE, READINESS_ROUTE, READINESS_APP_ROUTE)),
}

@Composable
fun PrivacyScopeApp() {
    val app = LocalContext.current.applicationContext as PrivacyScopeApplication
    val onboarded by app.settings.onboardingDone.collectAsStateWithLifecycle()
    if (!onboarded) {
        val start = rememberCaptureStarter { app.settings.finishOnboarding() } // to Home, started or not
        OnboardingScreen(onStart = start, onSkip = { app.settings.finishOnboarding() })
        return
    }

    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route

    val wide = LocalConfiguration.current.screenWidthDp >= 600
    fun go(dest: Destination) = navController.navigate(dest.route) {
        popUpTo(navController.graph.findStartDestination().id) { saveState = true }
        launchSingleTop = true
        restoreState = true
    }
    fun selected(dest: Destination) = currentRoute == dest.route || currentRoute in dest.children

    val content: @Composable (Modifier) -> Unit = { modifier ->
        NavHost(
            navController = navController,
            startDestination = Destination.Home.route,
            modifier = modifier,
        ) {
            composable(Destination.Home.route) {
                HomeScreen(onOpenApp = { pkg -> navController.navigate("app/${Uri.encode(pkg)}") })
            }
            composable(APP_ROUTE, arguments = listOf(navArgument("pkg") { type = NavType.StringType })) { entry ->
                AppExposureScreen(
                    appPackage = entry.arguments?.getString("pkg").orEmpty(),
                    onBack = { navController.popBackStack() },
                )
            }
            composable(Destination.Permissions.route) { PermissionsScreen() }
            composable(Destination.Destinations.route) {
                DestinationsScreen(onOpenApp = { uid -> navController.navigate("domains/$uid") })
            }
            composable(DOMAINS_ROUTE, arguments = listOf(navArgument("uid") { type = NavType.IntType })) { entry ->
                DomainsScreen(
                    uid = entry.arguments?.getInt("uid") ?: -1,
                    onBack = { navController.popBackStack() },
                )
            }
            composable(Destination.Settings.route) {
                SettingsScreen(
                    onOpenCapture = { navController.navigate(CAPTURE_ROUTE) },
                    onOpenReadiness = { navController.navigate(READINESS_ROUTE) },
                )
            }
            composable(CAPTURE_ROUTE) { CaptureScreen() }
            composable(READINESS_ROUTE) {
                ReadinessScreen(onOpenApp = { uid -> navController.navigate("advanced/readiness/$uid") })
            }
            composable(READINESS_APP_ROUTE, arguments = listOf(navArgument("uid") { type = NavType.IntType })) { entry ->
                AppDetailScreen(
                    uid = entry.arguments?.getInt("uid") ?: -1,
                    onBack = { navController.popBackStack() },
                )
            }
        }
    }

    if (wide) {
        // Tablets, foldables and landscape: a side rail instead of a stretched bottom bar.
        Scaffold { padding ->
            Row(Modifier.padding(padding).fillMaxSize()) {
                NavigationRail {
                    Spacer(Modifier.weight(1f))
                    Destination.entries.forEach { dest ->
                        NavigationRailItem(
                            selected = selected(dest),
                            onClick = { go(dest) },
                            icon = { Icon(dest.icon, contentDescription = null) },
                            label = { ShrinkToFitText(dest.label) },
                        )
                    }
                    Spacer(Modifier.weight(1f))
                }
                content(Modifier.weight(1f))
            }
        }
    } else {
        Scaffold(
            bottomBar = {
                NavigationBar {
                    Destination.entries.forEach { dest ->
                        NavigationBarItem(
                            selected = selected(dest),
                            onClick = { go(dest) },
                            icon = { Icon(dest.icon, contentDescription = null) },
                            label = { ShrinkToFitText(dest.label) },
                        )
                    }
                }
            },
        ) { padding -> content(Modifier.padding(padding)) }
    }
}
