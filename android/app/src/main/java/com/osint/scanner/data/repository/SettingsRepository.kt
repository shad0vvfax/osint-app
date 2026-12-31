package com.osint.scanner.data.repository

import android.content.Context
import android.net.ConnectivityManager
import androidx.datastore.core.DataStore
import com.osint.scanner.BuildConfig
import com.osint.scanner.data.models.AppSettings
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.net.Inet4Address
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Backend connection settings. A blank stored value falls back to a
 * best-guess default, so a fresh install (e.g. after uninstall/reinstall
 * for testing) still works without opening the settings screen.
 *
 * Default URL order, highest priority first:
 *  1. BuildConfig.API_BASE_URL — baked in via local.properties
 *     (OSINT_API_BASE_URL). The emulator-friendly 10.0.2.2 is the gradle
 *     fallback only; if the user has overridden it we respect their value.
 *  2. The device's own LAN / cellular IPv4 + :8000/api/v1/. Useful when
 *     the backend runs on the same device (Termux) or when the server
 *     reuses the same `/24` subnet layout across WiFi networks.
 *  3. Otherwise the gradle fallback 10.0.2.2:8000.
 */
@Singleton
class SettingsRepository @Inject constructor(
    private val store: DataStore<AppSettings>,
    @ApplicationContext private val context: Context,
) {
    companion object {
        const val DEFAULT_RESULTS_MAX_HITS = 200
        const val MIN_RESULTS_MAX_HITS = 10
        const val MAX_RESULTS_MAX_HITS = 2000

        private const val DEFAULT_PORT = 8000
        private const val DEFAULT_PATH = "/api/v1/"
        // The gradle fallback (10.0.2.2:8000) is only useful on the
        // emulator-to-host loopback; detect it so a real-device fresh
        // install prefers the LAN-IP guess instead.
        private const val GRADLE_FALLBACK = "http://10.0.2.2:8000/api/v1/"
    }

    val effective: Flow<AppSettings> = store.data.map { stored ->
        AppSettings(
            apiBaseUrl = stored.apiBaseUrl.ifBlank { defaultApiBaseUrl() },
            apiToken = stored.apiToken.ifBlank { BuildConfig.API_TOKEN },
            resultsMaxHits = if (stored.resultsMaxHits <= 0) DEFAULT_RESULTS_MAX_HITS
                             else stored.resultsMaxHits.coerceIn(
                                 MIN_RESULTS_MAX_HITS, MAX_RESULTS_MAX_HITS,
                             ),
            networkScanOnDevice = stored.networkScanOnDevice,
            allowPublicNetworkScan = stored.allowPublicNetworkScan,
        )
    }

    /** Raw stored values — what the UI edits. Blanks / 0 mean "use default". */
    val stored: Flow<AppSettings> = store.data

    suspend fun current(): AppSettings = effective.first()

    suspend fun update(apiBaseUrl: String, apiToken: String, resultsMaxHits: Int) {
        store.updateData {
            it.copy(
                apiBaseUrl = apiBaseUrl.trim(),
                apiToken = apiToken.trim(),
                resultsMaxHits = if (resultsMaxHits <= 0) 0
                                 else resultsMaxHits.coerceIn(
                                     MIN_RESULTS_MAX_HITS, MAX_RESULTS_MAX_HITS,
                                 ),
            )
        }
    }

    suspend fun setNetworkScanOnDevice(enabled: Boolean) {
        store.updateData { it.copy(networkScanOnDevice = enabled) }
    }

    suspend fun setAllowPublicNetworkScan(enabled: Boolean) {
        store.updateData { it.copy(allowPublicNetworkScan = enabled) }
    }

    private fun defaultApiBaseUrl(): String {
        val baked = BuildConfig.API_BASE_URL
        if (baked.isNotBlank() && baked != GRADLE_FALLBACK) return baked
        return detectLocalIp()?.let { "http://$it:$DEFAULT_PORT$DEFAULT_PATH" } ?: baked
    }

    private fun detectLocalIp(): String? = runCatching {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val active = cm.activeNetwork ?: return null
        val props = cm.getLinkProperties(active) ?: return null
        props.linkAddresses.asSequence()
            .map { it.address }
            .filterIsInstance<Inet4Address>()
            .firstOrNull { !it.isLoopbackAddress && !it.isLinkLocalAddress && !it.isAnyLocalAddress }
            ?.hostAddress
    }.getOrNull()
}
