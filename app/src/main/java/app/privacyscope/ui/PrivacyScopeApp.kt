package app.privacyscope.ui

import androidx.compose.foundation.layout.padding
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavType
import androidx.navigation.navArgument
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController

private const val APP_DETAIL_ROUTE = "app/{uid}"
private const val DOMAINS_ROUTE = "domains/{uid}"

private enum class Destination(val route: String, val label: String) {
    Capture("capture", "Capture"),
    Readiness("readiness", "Readiness"),
    Permissions("permissions", "Permissions"),
    Destinations("destinations", "Destinations"),
}

@Composable
fun PrivacyScopeApp() {
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route

    Scaffold(
        bottomBar = {
            NavigationBar {
                Destination.entries.forEach { dest ->
                    NavigationBarItem(
                        selected = currentRoute == dest.route ||
                            (dest == Destination.Readiness && currentRoute == APP_DETAIL_ROUTE) ||
                            (dest == Destination.Destinations && currentRoute == DOMAINS_ROUTE),
                        onClick = {
                            navController.navigate(dest.route) {
                                popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                                launchSingleTop = true
                                restoreState = true
                            }
                        },
                        icon = {},
                        label = { Text(dest.label) },
                    )
                }
            }
        },
    ) { padding ->
        NavHost(
            navController = navController,
            startDestination = Destination.Capture.route,
            modifier = Modifier.padding(padding),
        ) {
            composable(Destination.Capture.route) { CaptureScreen() }
            composable(Destination.Readiness.route) {
                ReadinessScreen(onOpenApp = { uid -> navController.navigate("app/$uid") })
            }
            composable(APP_DETAIL_ROUTE, arguments = listOf(navArgument("uid") { type = NavType.IntType })) { entry ->
                AppDetailScreen(
                    uid = entry.arguments?.getInt("uid") ?: -1,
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
        }
    }
}
