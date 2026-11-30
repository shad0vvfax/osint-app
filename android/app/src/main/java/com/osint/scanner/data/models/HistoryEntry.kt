package com.osint.scanner.data.models

import kotlinx.serialization.Serializable
import java.util.UUID

/**
 * Summary of one past scan, kept small. The full `ScanResult` (capped at
 * `ScanResultsRepository.MAX_HITS` hits) lives in a separate store keyed
 * by this entry's `id` — see `ScanResultsRepository`.
 */
@Serializable
data class HistoryEntry(
    val id: String = UUID.randomUUID().toString(),
    val scanType: String,          // "email" | "username" | ...
    val target: String,
    val performedAtEpochMs: Long,
    val durationMs: Int,
    val hitCount: Int,
    val highestSeverity: Severity = Severity.info,
    val errorCount: Int = 0,
    /** Top sources that returned hits, trimmed — gives a glanceable preview. */
    val topSources: List<String> = emptyList(),
)

@Serializable
data class HistoryList(val entries: List<HistoryEntry> = emptyList())

/** A target the user explicitly keeps an eye on. */
@Serializable
data class WatchlistEntry(
    val id: String = UUID.randomUUID().toString(),
    val scanType: String,
    val target: String,
    val label: String? = null,
    val addedAtEpochMs: Long,
    val lastScannedAtEpochMs: Long? = null,
    val lastHitCount: Int? = null,
    val lastHighestSeverity: Severity? = null,
)

@Serializable
data class WatchlistList(val entries: List<WatchlistEntry> = emptyList())
