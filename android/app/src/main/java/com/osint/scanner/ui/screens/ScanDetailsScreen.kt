package com.osint.scanner.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import com.osint.scanner.data.models.ScanType
import com.osint.scanner.ui.components.ResultList

/**
 * Read-only view of a past scan loaded from the stored results store.
 * The results-store cap means very large deep scans may show fewer hits
 * than ran at the time — the top-bar re-run button goes back to the live
 * scanner for a fresh pass.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanDetailsScreen(
    onBack: () -> Unit,
    onReplay: (typeId: String, target: String) -> Unit,
    vm: ScanDetailsViewModel = hiltViewModel(),
) {
    val state by vm.state.collectAsState()

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Scan details") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, null)
                    }
                },
                actions = {
                    (state as? DetailsState.Ready)?.result?.let { r ->
                        IconButton(onClick = { onReplay(r.scan_type, r.target) }) {
                            Icon(Icons.Filled.Refresh, contentDescription = "Re-run scan")
                        }
                    }
                },
            )
        }
    ) { padding ->
        when (val s = state) {
            is DetailsState.Loading -> Column(
                modifier = Modifier.padding(padding).fillMaxSize().padding(32.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) { CircularProgressIndicator() }

            is DetailsState.Missing -> Column(
                modifier = Modifier.padding(padding).fillMaxSize().padding(32.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                Text(
                    "No stored results",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    "This history entry pre-dates detail storage, or its results " +
                        "were trimmed. Tap re-run on a fresh scan to repopulate.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                )
            }

            is DetailsState.Ready -> Column(
                modifier = Modifier.padding(padding).fillMaxSize().padding(16.dp),
            ) {
                Header(s)
                Spacer(Modifier.height(12.dp))
                ResultList(s.result.hits, s.result.errors)
            }
        }
    }
}

@Composable
private fun Header(ready: DetailsState.Ready) {
    val r = ready.result
    val typeLabel = ScanType.entries.firstOrNull { it.id == r.scan_type }?.label ?: r.scan_type
    Column(Modifier.fillMaxWidth()) {
        Text(
            r.target,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            "$typeLabel • ${r.hits.size} hit${if (r.hits.size == 1) "" else "s"}" +
                (if (r.errors.isNotEmpty()) " • ${r.errors.size} err" else "") +
                " • ${r.duration_ms} ms",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
        )
    }
}
