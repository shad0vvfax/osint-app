package com.osint.scanner.data.repository

import com.osint.scanner.data.api.OsintApi
import com.osint.scanner.data.models.ScanRequest
import com.osint.scanner.data.models.ScanResult
import com.osint.scanner.data.network.LocalNetworkScanner
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.MultipartBody
import okhttp3.RequestBody.Companion.toRequestBody
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class ScanRepository @Inject constructor(
    private val api: OsintApi,
    private val localNetwork: LocalNetworkScanner,
    private val settings: SettingsRepository,
) {
    suspend fun scan(
        type: String,
        target: String,
        deep: Boolean = false,
    ): Result<ScanResult> = runCatching {
        if (type == "network") {
            // Network scan is on-device only — backend has no /scan/network.
            // mDNS discovery and LAN probes need the phone's own network.
            val cfg = settings.current()
            localNetwork.scan(target, allowPublic = cfg.allowPublicNetworkScan)
        } else {
            api.scan(type, ScanRequest(target, deep))
        }
    }

    suspend fun scanImage(
        bytes: ByteArray,
        filename: String,
        mime: String,
    ): Result<ScanResult> = runCatching {
        val body = bytes.toRequestBody(mime.toMediaTypeOrNull(), 0, bytes.size)
        val part = MultipartBody.Part.createFormData("file", filename, body)
        api.scanImage(part)
    }

    suspend fun listScanners() = runCatching { api.types() }
}
