package com.osint.scanner.data.repository

import androidx.datastore.core.DataStore
import com.osint.scanner.data.models.ScanResult
import com.osint.scanner.data.models.Severity
import com.osint.scanner.data.models.WatchlistEntry
import com.osint.scanner.data.models.WatchlistList
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class WatchlistRepository @Inject constructor(
    private val store: DataStore<WatchlistList>,
) {
    /** Newest first. */
    val entries: Flow<List<WatchlistEntry>> =
        store.data.map { it.entries.sortedByDescending { e -> e.addedAtEpochMs } }

    /** Emits the entry matching (type, target) if present. */
    fun entryFor(scanType: String, target: String): Flow<WatchlistEntry?> =
        store.data.map { list ->
            list.entries.firstOrNull { it.scanType == scanType && it.target.equals(target, true) }
        }

    suspend fun add(scanType: String, target: String, label: String? = null) {
        store.updateData { current ->
            if (current.entries.any { it.scanType == scanType && it.target.equals(target, true) })
                return@updateData current
            current.copy(entries = current.entries + WatchlistEntry(
                scanType = scanType,
                target = target,
                label = label?.takeIf { it.isNotBlank() },
                addedAtEpochMs = System.currentTimeMillis(),
            ))
        }
    }

    suspend fun remove(id: String) {
        store.updateData { it.copy(entries = it.entries.filterNot { e -> e.id == id }) }
    }

    suspend fun removeByTarget(scanType: String, target: String) {
        store.updateData {
            it.copy(entries = it.entries.filterNot { e ->
                e.scanType == scanType && e.target.equals(target, true)
            })
        }
    }

    /** Record the outcome of a re-scan of a watched target. */
    suspend fun recordScan(scanType: String, target: String, result: ScanResult) {
        val highest = result.hits
            .maxByOrNull { severityWeight(it.severity) }?.severity ?: Severity.info
        val hits = result.hits.count { it.status.name == "found" }
        store.updateData { current ->
            current.copy(entries = current.entries.map { e ->
                if (e.scanType == scanType && e.target.equals(target, true))
                    e.copy(
                        lastScannedAtEpochMs = System.currentTimeMillis(),
                        lastHitCount = hits,
                        lastHighestSeverity = highest,
                    )
                else e
            })
        }
    }
}
