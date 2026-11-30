package com.osint.scanner.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.osint.scanner.data.models.Hit
import com.osint.scanner.data.models.Severity

/**
 * Severity-sorted list of scan hits plus the scanner-note tail.
 * Shared between the live Scan screen and the History-detail screen.
 */
@Composable
fun ResultList(hits: List<Hit>, errors: List<String>) {
    val sortedHits = remember(hits) {
        hits.sortedByDescending { severityWeight(it.severity) }
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Text(
                "${sortedHits.size} result${if (sortedHits.size == 1) "" else "s"}",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
        }
        items(sortedHits) { hit -> HitCard(hit) }
        if (errors.isNotEmpty()) {
            item {
                Text(
                    "Scanner notes:",
                    style = MaterialTheme.typography.labelLarge,
                    modifier = Modifier.padding(top = 12.dp),
                )
            }
            items(errors) { e ->
                Text(
                    "• $e",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                )
            }
        }
    }
}

@Composable
private fun HitCard(hit: Hit) {
    val uri = LocalUriHandler.current
    ElevatedCard(
        modifier = Modifier.fillMaxWidth(),
        onClick = { hit.url?.let { runCatching { uri.openUri(it) } } },
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    hit.title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                )
                SeverityChip(hit.severity)
            }
            Spacer(Modifier.height(4.dp))
            Text(
                "${hit.source} • ${hit.category}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
            )
            hit.summary?.let {
                Spacer(Modifier.height(6.dp))
                Text(it, style = MaterialTheme.typography.bodyMedium)
            }
            hit.url?.let {
                Spacer(Modifier.height(4.dp))
                Text(
                    it,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
        }
    }
}

fun severityWeight(s: Severity): Int = when (s) {
    Severity.critical -> 5
    Severity.high -> 4
    Severity.medium -> 3
    Severity.low -> 2
    Severity.info -> 1
}
