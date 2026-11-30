package com.osint.scanner.data.models

import kotlinx.serialization.Serializable

/**
 * Full scan results, keyed by `HistoryEntry.id`. Stored in its own
 * DataStore (`results.json`) so the summary-first History list stays
 * snappy even when a deep scan produced hundreds of hits. Capped at
 * `ScanResultsRepository.MAX_HITS` per entry on write.
 */
@Serializable
data class StoredScanResults(
    val entries: Map<String, ScanResult> = emptyMap(),
)
