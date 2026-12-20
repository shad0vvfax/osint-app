package com.osint.scanner.data.models

import kotlinx.serialization.Serializable

@Serializable
data class LogEntry(
    val ts: String,
    val level: String,
    val logger: String,
    val message: String,
)

@Serializable
data class LogResponse(
    val logs: List<LogEntry>,
    val capacity: Int,
    val stored: Int,
)

enum class LogLevel(val id: String) {
    DEBUG("DEBUG"),
    INFO("INFO"),
    WARNING("WARNING"),
    ERROR("ERROR"),
}
