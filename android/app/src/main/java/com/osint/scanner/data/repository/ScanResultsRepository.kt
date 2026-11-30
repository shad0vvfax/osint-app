package com.osint.scanner.data.repository

import androidx.datastore.core.DataStore
import com.osint.scanner.data.models.ScanResult
import com.osint.scanner.data.models.StoredScanResults
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Full `ScanResult` payloads keyed by `HistoryEntry.id`. Hits are capped
 * per entry on save so a deep scan with thousands of hits doesn't bloat
 * the store beyond what the user would ever scroll.
 *
 * Lifecycle is driven from `HistoryRepository`: a record()/remove()/
 * clear()/trim event there also updates this store.
 */
@Singleton
class ScanResultsRepository @Inject constructor(
    private val store: DataStore<StoredScanResults>,
    private val settings: SettingsRepository,
) {
    fun get(id: String): Flow<ScanResult?> =
        store.data.map { it.entries[id] }

    /** One-shot snapshot — used by CSV export to repeat per-hit rows. */
    suspend fun snapshot(): Map<String, ScanResult> = store.data.first().entries

    suspend fun save(id: String, result: ScanResult) {
        val cap = settings.current().resultsMaxHits.coerceAtLeast(1)
        val trimmed = if (result.hits.size > cap) {
            // Keep the most-interesting hits first (same ordering the
            // results view uses) so the cap doesn't silently drop the
            // critical rows users actually care about.
            val top = result.hits
                .sortedByDescending { severityWeight(it.severity) }
                .take(cap)
            result.copy(hits = top)
        } else {
            result
        }
        store.updateData { it.copy(entries = it.entries + (id to trimmed)) }
    }

    suspend fun delete(id: String) {
        store.updateData { it.copy(entries = it.entries - id) }
    }

    suspend fun clear() {
        store.updateData { StoredScanResults() }
    }

    /** Drop any stored result whose id isn't in `ids`. Used after history trims. */
    suspend fun retainOnly(ids: Set<String>) {
        store.updateData { current ->
            val kept = current.entries.filterKeys { it in ids }
            if (kept.size == current.entries.size) current
            else current.copy(entries = kept)
        }
    }
}
