package com.osint.scanner.data.export

import com.osint.scanner.data.models.HistoryEntry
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

fun historyToCsv(entries: List<HistoryEntry>): String {
    val sb = StringBuilder()
    sb.append(row(
        "performed_at_utc", "scan_type", "target", "hit_count",
        "highest_severity", "error_count", "duration_ms", "top_sources", "id",
    ))
    for (e in entries) {
        sb.append(row(
            ts(e.performedAtEpochMs),
            e.scanType,
            e.target,
            e.hitCount,
            e.highestSeverity.name,
            e.errorCount,
            e.durationMs,
            e.topSources.joinToString("|"),
            e.id,
        ))
    }
    return sb.toString()
}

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
