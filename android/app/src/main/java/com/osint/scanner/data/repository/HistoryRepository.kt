package com.osint.scanner.data.repository

import androidx.datastore.core.DataStore
import com.osint.scanner.data.models.HistoryEntry
import com.osint.scanner.data.models.HistoryList
import com.osint.scanner.data.models.ScanResult
import com.osint.scanner.data.models.Severity
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class HistoryRepository @Inject constructor(
    private val store: DataStore<HistoryList>,
) {
    companion object { const val MAX_ENTRIES = 500 }

    /** Newest first. */
    val entries: Flow<List<HistoryEntry>> =
        store.data.map { it.entries.sortedByDescending { e -> e.performedAtEpochMs } }

    suspend fun record(result: ScanResult) {
        val sources = result.hits.groupBy { it.source }
            .toList().sortedByDescending { (_, v) -> v.size }
            .take(5).map { it.first }
        val highest = result.hits
            .maxByOrNull { severityWeight(it.severity) }?.severity ?: Severity.info
        val entry = HistoryEntry(
            scanType = result.scan_type,
            target = result.target,
            performedAtEpochMs = System.currentTimeMillis(),
            durationMs = result.duration_ms,
            hitCount = result.hits.count { it.status.name == "found" },
            highestSeverity = highest,
            errorCount = result.errors.size,
            topSources = sources,
        )
        store.updateData { current ->
            val next = (listOf(entry) + current.entries).take(MAX_ENTRIES)
            current.copy(entries = next)
        }
    }

    suspend fun remove(id: String) {
        store.updateData { it.copy(entries = it.entries.filterNot { e -> e.id == id }) }
    }

    suspend fun clear() {
        store.updateData { HistoryList() }
    }
}

internal fun severityWeight(s: Severity): Int = when (s) {
    Severity.critical -> 5
    Severity.high -> 4
    Severity.medium -> 3
    Severity.low -> 2
    Severity.info -> 1
}
