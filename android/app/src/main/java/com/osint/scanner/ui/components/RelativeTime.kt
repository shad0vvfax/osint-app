package com.osint.scanner.ui.components

/** "just now" / "12m ago" / "3h ago" / "2d ago" / "May 14". */
fun relativeTime(epochMs: Long, now: Long = System.currentTimeMillis()): String {
    val diff = (now - epochMs).coerceAtLeast(0)
    val sec = diff / 1000
    val min = sec / 60
    val hr  = min / 60
    val day = hr / 24
    return when {
        sec < 45     -> "just now"
        min < 60     -> "${min}m ago"
        hr  < 24     -> "${hr}h ago"
        day < 7      -> "${day}d ago"
        else -> {
            val fmt = java.text.SimpleDateFormat("MMM d", java.util.Locale.getDefault())
            fmt.format(java.util.Date(epochMs))
        }
    }
}
