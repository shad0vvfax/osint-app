package com.osint.scanner.data.repository

import com.osint.scanner.data.api.OsintApi
import com.osint.scanner.data.models.LogResponse
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class LogsRepository @Inject constructor(private val api: OsintApi) {
    suspend fun fetch(level: String = "INFO", limit: Int = 200): Result<LogResponse> =
        runCatching { api.logs(level = level, limit = limit) }
}
