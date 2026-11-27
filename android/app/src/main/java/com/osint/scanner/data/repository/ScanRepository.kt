package com.osint.scanner.data.repository

import com.osint.scanner.data.api.OsintApi
import com.osint.scanner.data.models.ScanRequest
import com.osint.scanner.data.models.ScanResult
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class ScanRepository @Inject constructor(private val api: OsintApi) {
    suspend fun scan(
        type: String,
        target: String,
        deep: Boolean = false,
    ): Result<ScanResult> = runCatching {
        api.scan(type, ScanRequest(target, deep))
    }

    suspend fun listScanners() = runCatching { api.types() }
}
