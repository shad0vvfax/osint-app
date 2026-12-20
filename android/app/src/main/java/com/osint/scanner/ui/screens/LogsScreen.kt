package com.osint.scanner.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import com.osint.scanner.data.models.LogEntry
import com.osint.scanner.data.models.LogLevel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LogsScreen(
    vm: LogsViewModel = hiltViewModel(),
) {
    val state by vm.state.collectAsState()
    val level by vm.level.collectAsState()

    LaunchedEffect(Unit) {
        if (state is LogsUiState.Idle) vm.refresh()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Backend logs") },
                actions = {
                    IconButton(onClick = { vm.refresh() }) {
                        Icon(Icons.Filled.Refresh, contentDescription = "Refresh logs")
                    }
                },
            )
        }
    ) { padding ->
        Column(modifier = Modifier.padding(padding).padding(horizontal = 12.dp, vertical = 8.dp)) {
            LevelFilterRow(current = level, onPick = vm::setLevel)
            Spacer(Modifier.height(8.dp))

            when (val s = state) {
                is LogsUiState.Idle -> Unit
                is LogsUiState.Loading -> LinearProgressIndicator(Modifier.fillMaxWidth())
                is LogsUiState.Error -> Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        "Couldn't fetch logs: ${s.message}",
                        modifier = Modifier.padding(12.dp),
                    )
                }
                is LogsUiState.Loaded -> if (s.entries.isEmpty()) {
                    Text(
                        "No records at this level yet. The buffer holds the most recent " +
                            "${s.capacity} records; scans produce entries as they run.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                    )
                } else {
                    Text(
                        "Showing ${s.entries.size} of ${s.stored} buffered " +
                            "(capacity ${s.capacity}); newest last.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                    )
                    Spacer(Modifier.height(4.dp))
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        items(s.entries) { entry -> LogRow(entry) }
                    }
                }
            }
        }
    }
}

@Composable
private fun LevelFilterRow(current: LogLevel, onPick: (LogLevel) -> Unit) {
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        LogLevel.entries.forEach { lvl ->
            FilterChip(
                selected = lvl == current,
                onClick = { onPick(lvl) },
                label = { Text(lvl.id) },
            )
        }
    }
}

@Composable
private fun LogRow(entry: LogEntry) {
    ElevatedCard {
        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                LevelBadge(entry.level)
                Spacer(Modifier.width(6.dp))
                Text(
                    entry.logger,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                )
                Spacer(Modifier.weight(1f))
                Text(
                    entry.ts.substringAfter('T').substringBefore('.').substringBefore('+'),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                    fontFamily = FontFamily.Monospace,
                )
            }
            Spacer(Modifier.height(4.dp))
            Text(
                entry.message,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
        }
    }
}

@Composable
private fun LevelBadge(level: String) {
    val (bg, fg) = when (level) {
        "CRITICAL", "ERROR" -> MaterialTheme.colorScheme.errorContainer to
            MaterialTheme.colorScheme.onErrorContainer
        "WARNING" -> Color(0xFFFFE0B2) to Color(0xFF6D4C00)
        "INFO" -> MaterialTheme.colorScheme.secondaryContainer to
            MaterialTheme.colorScheme.onSecondaryContainer
        else -> MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
    }
    Surface(color = bg, shape = MaterialTheme.shapes.extraSmall) {
        Text(
            level,
            color = fg,
            fontWeight = FontWeight.SemiBold,
            style = MaterialTheme.typography.labelSmall,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
        )
    }
}
