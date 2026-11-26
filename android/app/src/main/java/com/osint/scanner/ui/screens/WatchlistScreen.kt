package com.osint.scanner.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.StarBorder
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import com.osint.scanner.data.export.suggestedFilename
import com.osint.scanner.data.models.ScanType
import com.osint.scanner.data.models.WatchlistEntry
import com.osint.scanner.ui.components.SeverityChip
import com.osint.scanner.ui.components.relativeTime

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WatchlistScreen(
    onOpen: (typeId: String, target: String) -> Unit,
    vm: WatchlistViewModel = hiltViewModel(),
) {
    val entries by vm.entries.collectAsState()
    val scanning by vm.scanning.collectAsState()
    var pendingExportName by remember { mutableStateOf<String?>(null) }
    val snackbarHost = remember { SnackbarHostState() }

    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/csv")
    ) { uri ->
        val name = pendingExportName
        pendingExportName = null
        if (uri != null && name != null) vm.exportToCsv(uri, name)
    }

    LaunchedEffect(Unit) {
        vm.events.collect { event ->
            when (event) {
                is ExportEvent.Success ->
                    snackbarHost.showSnackbar("Exported ${event.count} rows to ${event.filename}")
                is ExportEvent.Failure ->
                    snackbarHost.showSnackbar("Export failed: ${event.reason}")
            }
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHost) },
        topBar = {
            TopAppBar(
                title = { Text("Watchlist") },
                actions = {
                    if (entries.isNotEmpty()) {
                        IconButton(onClick = {
                            val name = suggestedFilename("watchlist")
                            pendingExportName = name
                            exportLauncher.launch(name)
                        }) {
                            Icon(Icons.Filled.FileDownload, contentDescription = "Export CSV")
                        }
                        IconButton(onClick = { vm.rescanAll() }) {
                            Icon(Icons.Filled.Refresh, contentDescription = "Re-scan all")
                        }
                    }
                }
            )
        },
    ) { padding ->
        if (entries.isEmpty()) {
            EmptyState(
                icon = { Icon(Icons.Outlined.StarBorder, null,
                              modifier = Modifier.size(64.dp),
                              tint = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.3f)) },
                title = "Nothing watched yet",
                body = "Open any scan screen and tap the star to keep tabs on a target. " +
                        "Re-scan them here anytime.",
                padding = padding,
            )
        } else {
            LazyColumn(
                contentPadding = PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.padding(padding).fillMaxSize(),
            ) {
                items(entries, key = { it.id }) { e ->
                    WatchRow(
                        entry = e,
                        isScanning = e.id in scanning,
                        onClick = { onOpen(e.scanType, e.target) },
                        onRescan = { vm.rescan(e) },
                        onRemove = { vm.remove(e.id) },
                    )
                }
            }
        }
    }
}

@Composable
private fun WatchRow(
    entry: WatchlistEntry,
    isScanning: Boolean,
    onClick: () -> Unit,
    onRescan: () -> Unit,
    onRemove: () -> Unit,
) {
    val typeLabel = ScanType.entries.firstOrNull { it.id == entry.scanType }?.label ?: entry.scanType
    ElevatedCard(onClick = onClick, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(entry.label ?: entry.target,
                         style = MaterialTheme.typography.titleSmall,
                         fontWeight = FontWeight.SemiBold)
                    if (entry.label != null) {
                        Text(entry.target,
                             style = MaterialTheme.typography.bodySmall,
                             color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f))
                    }
                }
                entry.lastHighestSeverity
                    ?.takeIf { (entry.lastHitCount ?: 0) > 0 }
                    ?.let { SeverityChip(it) }
            }

            Spacer(Modifier.height(6.dp))
            val lastLine = when {
                entry.lastScannedAtEpochMs == null ->
                    "$typeLabel • added ${relativeTime(entry.addedAtEpochMs)} • never scanned"
                else -> "$typeLabel • ${entry.lastHitCount ?: 0} hit" +
                        (if (entry.lastHitCount == 1) "" else "s") +
                        " • last scan ${relativeTime(entry.lastScannedAtEpochMs)}"
            }
            Text(lastLine,
                 style = MaterialTheme.typography.labelSmall,
                 color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f))

            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(
                    onClick = onRescan,
                    enabled = !isScanning,
                    modifier = Modifier.weight(1f),
                ) {
                    if (isScanning) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Scanning…")
                    } else {
                        Icon(Icons.Filled.Refresh, null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Re-scan")
                    }
                }
                OutlinedButton(onClick = onRemove) {
                    Icon(Icons.Outlined.Close, null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Remove")
                }
            }
        }
    }
}
