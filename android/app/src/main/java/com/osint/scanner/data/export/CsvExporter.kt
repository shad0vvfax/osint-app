package com.osint.scanner.data.export

import com.osint.scanner.data.models.HistoryEntry
import com.osint.scanner.data.models.ScanResult
import com.osint.scanner.data.models.WatchlistEntry
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * CSV helpers. We write RFC-4180-ish:
 *   - fields separated by commas;
 *   - CRLF between rows;
 *   - any field containing a quote, comma, CR or LF is wrapped in double
 *     quotes and internal quotes are doubled.
 *
 * ISO-8601 UTC timestamps so spreadsheet tools sort them correctly regardless
 * of locale. Kept as plain top-level functions so they're trivially testable.
 */
private val ISO = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT).apply {
    timeZone = TimeZone.getTimeZone("UTC")
}

private fun esc(value: Any?): String {
    val s = value?.toString() ?: ""
    return if (s.any { it == ',' || it == '"' || it == '\n' || it == '\r' }) {
        "\"" + s.replace("\"", "\"\"") + "\""
    } else s
}

private fun row(vararg values: Any?): String =
    values.joinToString(",") { esc(it) } + "\r\n"

private fun ts(epochMs: Long?): String =
    if (epochMs == null) "" else ISO.format(Date(epochMs))

/**
 * Row-per-hit CSV export of history.
 *
 * Every history entry contributes at least one row:
 *  - If the stored `ScanResult` has hits, one row per hit (scan metadata
 *    repeated on each) plus one row per scanner error.
 *  - If the entry has no stored results (either pre-dated the results
 *    store, or was trimmed), a single row with blank hit_* columns so
 *    the scan still appears in the export.
 *
 * Downstream tools can filter `hit_source != ""` to get just the hits,
 * or group by `scan_id` to roll back up to one row per scan.
 */
fun historyToCsv(
    entries: List<HistoryEntry>,
    resultsById: Map<String, ScanResult> = emptyMap(),
): String {
    val sb = StringBuilder()
    sb.append(row(
        "performed_at_utc", "scan_type", "target",
        "hit_count", "highest_severity", "error_count",
        "duration_ms", "top_sources", "scan_id",
        "hit_source", "hit_category", "hit_title", "hit_url",
        "hit_status", "hit_severity", "hit_summary",
    ))
    for (e in entries) {
        val stored = resultsById[e.id]
        val hits = stored?.hits.orEmpty()
        val errors = stored?.errors.orEmpty()

        if (hits.isEmpty() && errors.isEmpty()) {
            sb.append(summaryRow(e))
            continue
        }
        for (h in hits) {
            sb.append(row(
                ts(e.performedAtEpochMs), e.scanType, e.target,
                e.hitCount, e.highestSeverity.name, e.errorCount,
                e.durationMs, e.topSources.joinToString("|"), e.id,
                h.source, h.category, h.title, h.url ?: "",
                h.status.name, h.severity.name, h.summary ?: "",
            ))
        }
        for (err in errors) {
            // Scanner notes are the "something went wrong per scanner" tail;
            // export them so a spreadsheet filter can still see them.
            sb.append(row(
                ts(e.performedAtEpochMs), e.scanType, e.target,
                e.hitCount, e.highestSeverity.name, e.errorCount,
                e.durationMs, e.topSources.joinToString("|"), e.id,
                "(scanner_note)", "error", err, "",
                "error", "info", err,
            ))
        }
    }
    return sb.toString()
}

private fun summaryRow(e: HistoryEntry): String = row(
    ts(e.performedAtEpochMs), e.scanType, e.target,
    e.hitCount, e.highestSeverity.name, e.errorCount,
    e.durationMs, e.topSources.joinToString("|"), e.id,
    "", "", "", "", "", "", "",
)

fun watchlistToCsv(entries: List<WatchlistEntry>): String {
    val sb = StringBuilder()
    sb.append(row(
        "added_at_utc", "scan_type", "target", "label",
        "last_scanned_at_utc", "last_hit_count", "last_highest_severity", "id",
    ))
    for (e in entries) {
        sb.append(row(
            ts(e.addedAtEpochMs),
            e.scanType,
            e.target,
            e.label ?: "",
            ts(e.lastScannedAtEpochMs),
            e.lastHitCount ?: "",
            e.lastHighestSeverity?.name ?: "",
            e.id,
        ))
    }
    return sb.toString()
}

/** Generates a filename like `osint-history-20261126-154832.csv`. */
fun suggestedFilename(kind: String, now: Long = System.currentTimeMillis()): String {
    val fmt = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).apply {
        timeZone = TimeZone.getDefault()
    }
    return "osint-$kind-${fmt.format(Date(now))}.csv"
}
