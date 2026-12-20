package com.osint.scanner.ui

import android.net.Uri
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ReceiptLong
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.navigation.NavController
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.osint.scanner.data.models.ScanType
import com.osint.scanner.ui.screens.HistoryScreen
import com.osint.scanner.ui.screens.HomeScreen
import com.osint.scanner.ui.screens.ImageScanScreen
import com.osint.scanner.ui.screens.LogsScreen
import com.osint.scanner.ui.screens.ScanDetailsScreen
import com.osint.scanner.ui.screens.ScanScreen
import com.osint.scanner.ui.screens.SettingsScreen
import com.osint.scanner.ui.screens.WatchlistScreen

private fun NavController.replay(typeId: String, target: String) {
    val encoded = Uri.encode(target)
    if (typeId == ScanType.IMAGE.id) navigate("image?target=$encoded")
    else navigate("scan/$typeId?target=$encoded&auto=true")
}

private sealed class Tab(val route: String, val label: String,
                         val icon: androidx.compose.ui.graphics.vector.ImageVector) {
    data object Scan      : Tab("home",      "Scan",      Icons.Filled.Search)
    data object History   : Tab("history",   "History",   Icons.Filled.History)
    data object Watchlist : Tab("watchlist", "Watchlist", Icons.Filled.Star)
    data object Logs      : Tab("logs",      "Logs",      Icons.AutoMirrored.Filled.ReceiptLong)
}

private val TABS = listOf(Tab.Scan, Tab.History, Tab.Watchlist, Tab.Logs)
private val TAB_ROUTES = TABS.map { it.route }.toSet()

@Composable
fun AppRoot() {
    val nav = rememberNavController()
    val backStack by nav.currentBackStackEntryAsState()
    val currentRoute = backStack?.destination?.route
    val showBottomBar = currentRoute in TAB_ROUTES

    Scaffold(
        bottomBar = {
            if (showBottomBar) {
                NavigationBar {
                    TABS.forEach { tab ->
                        val selected = backStack?.destination?.hierarchy
                            ?.any { it.route == tab.route } == true
                        NavigationBarItem(
                            selected = selected,
                            onClick = {
                                nav.navigate(tab.route) {
                                    popUpTo(nav.graph.findStartDestination().id) { saveState = true }
                                    launchSingleTop = true
                                    restoreState = true
                                }
                            },
                            icon = { Icon(tab.icon, null) },
                            label = { Text(tab.label) },
                        )
                    }
                }
            }
        }
    ) { inner ->
        NavHost(
            navController = nav,
            startDestination = Tab.Scan.route,
            modifier = Modifier.padding(inner),
        ) {
            composable(Tab.Scan.route) {
                HomeScreen(
                    onScanTypeSelected = { type ->
                        if (type == ScanType.IMAGE) nav.navigate("image")
                        else nav.navigate("scan/${type.id}")
                    },
                    onOpenSettings = { nav.navigate("settings") },
                )
            }
            composable("image") {
                ImageScanScreen(onBack = { nav.popBackStack() })
            }
            composable(
                route = "image?target={target}",
                arguments = listOf(
                    navArgument("target") {
                        type = NavType.StringType; nullable = true; defaultValue = null
                    },
                ),
            ) { backStack ->
                val target = backStack.arguments?.getString("target")?.takeIf { it.isNotBlank() }
                ImageScanScreen(onBack = { nav.popBackStack() }, prefilledTarget = target)
            }
            composable("settings") {
                SettingsScreen(onBack = { nav.popBackStack() })
            }
            composable(Tab.History.route) {
                HistoryScreen(
                    onOpenDetails = { id -> nav.navigate("details/$id") },
                    onReplay = { typeId, target -> nav.replay(typeId, target) },
                )
            }
            composable(
                route = "details/{id}",
                arguments = listOf(navArgument("id") { type = NavType.StringType }),
            ) {
                ScanDetailsScreen(
                    onBack = { nav.popBackStack() },
                    onReplay = { typeId, target -> nav.replay(typeId, target) },
                )
            }
            composable(Tab.Watchlist.route) {
                WatchlistScreen(onOpen = { typeId, target -> nav.replay(typeId, target) })
            }
            composable(Tab.Logs.route) { LogsScreen() }

            composable(
                route = "scan/{type}?target={target}&auto={auto}",
                arguments = listOf(
                    navArgument("type") { type = NavType.StringType },
                    navArgument("target") {
                        type = NavType.StringType; nullable = true; defaultValue = null
                    },
                    navArgument("auto") {
                        type = NavType.BoolType; defaultValue = false
                    },
                ),
            ) { backStack ->
                val typeId = backStack.arguments?.getString("type") ?: "email"
                val target = backStack.arguments?.getString("target")?.takeIf { it.isNotBlank() }
                val auto = backStack.arguments?.getBoolean("auto") == true
                ScanScreen(
                    typeId = typeId,
                    prefilledTarget = target,
                    autoRun = auto,
                    onBack = { nav.popBackStack() },
                )
            }

            // Preserve the old /scan/{type} shape for the home-grid tiles.
            composable("scan/{type}") { backStack ->
                val typeId = backStack.arguments?.getString("type") ?: "email"
                ScanScreen(typeId = typeId, onBack = { nav.popBackStack() })
            }
        }
    }
}
