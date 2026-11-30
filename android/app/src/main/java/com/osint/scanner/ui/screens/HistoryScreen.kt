package com.osint.scanner.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.History
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import com.osint.scanner.data.export.suggestedFilename
import com.osint.scanner.data.models.HistoryEntry
import com.osint.scanner.data.models.ScanType
import com.osint.scanner.ui.components.SeverityChip
import com.osint.scanner.ui.components.relativeTime

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HistoryScreen(
    onOpenDetails: (historyId: String) -> Unit,
    onReplay: (typeId: String, target: String) -> Unit,
    vm: HistoryViewModel = hiltViewModel(),
) {
    val entries by vm.entries.collectAsState()
    var confirmClear by remember { mutableStateOf(false) }
    var pendingExportName by remember { mutableStateOf<String?>(null) }
    val snackbarHost = remember { SnackbarHostState() }

    // SAF: user picks where to save; system creates the file and hands us a Uri.
    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/csv")
    ) { uri ->
        val name = pendingExportName
        pendingExportName = null
        if (uri != null && name != null) {
            vm.exportToCsv(uri, name)
        }
    }

    // Collect one-shot export events and surface them as snackbars.
    LaunchedEffect(Unit) {
        vm.events.collect { event ->
            when (event) {
                is ExportEvent.Success ->
                    snackbarHost.showSnackbar(
                        "Exported ${event.count} rows to ${event.filename}"
                    )
                is ExportEvent.Failure ->
                    snackbarHost.showSnackbar("Export failed: ${event.reason}")
            }
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHost) },
        topBar = {
            TopAppBar(
                title = { Text("History") },
                actions = {
                    if (entries.isNotEmpty()) {
                        IconButton(onClick = {
                            val name = suggestedFilename("history")
                            pendingExportName = name
                            exportLauncher.launch(name)
                        }) {
                            Icon(Icons.Filled.FileDownload, contentDescription = "Export CSV")
                        }
                        IconButton(onClick = { confirmClear = true }) {
                            Icon(Icons.Filled.DeleteSweep, contentDescription = "Clear all")
                        }
                    }
                }
            )
        }
    ) { padding ->
        if (entries.isEmpty()) {
            EmptyState(
                icon = { Icon(Icons.Outlined.History, null,
                              modifier = Modifier.size(64.dp),
                              tint = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.3f)) },
                title = "No scans yet",
                body = "Scans you run will appear here. Tap a row to re-run it.",
                padding = padding,
            )
        } else {
            LazyColumn(
                contentPadding = PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.padding(padding).fillMaxSize(),
            ) {
                items(entries, key = { it.id }) { e ->
                    HistoryRow(
                        entry = e,
                        onClick = { onOpenDetails(e.id) },
                        onReplay = { onReplay(e.scanType, e.target) },
                        onDelete = { vm.delete(e.id) },
                    )
                }
            }
        }
    }

    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text("Clear all history?") },
            text = { Text("This removes all ${entries.size} entries. Watchlist is untouched.") },
            confirmButton = {
                TextButton(onClick = { vm.clearAll(); confirmClear = false }) { Text("Clear") }
            },
            dismissButton = {
                TextButton(onClick = { confirmClear = false }) { Text("Cancel") }
            },
        )
    }
}

@Composable
private fun HistoryRow(
    entry: HistoryEntry,
    onClick: () -> Unit,
    onReplay: () -> Unit,
    onDelete: () -> Unit,
) {
    val typeLabel = ScanType.entries.firstOrNull { it.id == entry.scanType }?.label ?: entry.scanType
    ElevatedCard(onClick = onClick, modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.padding(14.dp).fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(entry.target,
                         style = MaterialTheme.typography.titleSmall,
                         fontWeight = FontWeight.SemiBold,
                         modifier = Modifier.weight(1f))
                    if (entry.hitCount > 0) SeverityChip(entry.highestSeverity)
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    "$typeLabel • ${entry.hitCount} hit${if (entry.hitCount == 1) "" else "s"}" +
                            (if (entry.errorCount > 0) " • ${entry.errorCount} err" else "") +
                            " • ${relativeTime(entry.performedAtEpochMs)}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
                )
                if (entry.topSources.isNotEmpty()) {
                    Spacer(Modifier.height(2.dp))
                    Text(
                        entry.topSources.joinToString(" · "),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.5f),
                    )
                }
            }
            IconButton(onClick = onReplay) {
                Icon(Icons.Filled.Refresh, contentDescription = "Re-run scan")
            }
            IconButton(onClick = onDelete) {
                Icon(Icons.Outlined.Close, contentDescription = "Delete entry")
            }
        }
    }
}

@Composable
internal fun EmptyState(
    icon: @Composable () -> Unit,
    title: String,
    body: String,
    padding: PaddingValues,
) {
    Column(
        modifier = Modifier.padding(padding).fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        icon()
        Spacer(Modifier.height(12.dp))
        Text(title, style = MaterialTheme.typography.titleMedium,
             fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(6.dp))
        Text(body,
             style = MaterialTheme.typography.bodyMedium,
             color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f))
    }
}
