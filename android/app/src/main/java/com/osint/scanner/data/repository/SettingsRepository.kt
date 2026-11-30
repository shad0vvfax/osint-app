package com.osint.scanner.data.repository

import androidx.datastore.core.DataStore
import com.osint.scanner.BuildConfig
import com.osint.scanner.data.models.AppSettings
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Backend connection settings. A blank stored value falls back to the
 * compile-time BuildConfig default, so a fresh install on the emulator
 * (10.0.2.2:8000) still works without opening the settings screen.
 */
@Singleton
class SettingsRepository @Inject constructor(
    private val store: DataStore<AppSettings>,
) {
    companion object {
        const val DEFAULT_RESULTS_MAX_HITS = 200
        const val MIN_RESULTS_MAX_HITS = 10
        const val MAX_RESULTS_MAX_HITS = 2000
    }

    val effective: Flow<AppSettings> = store.data.map { stored ->
        AppSettings(
            apiBaseUrl = stored.apiBaseUrl.ifBlank { BuildConfig.API_BASE_URL },
            apiToken = stored.apiToken.ifBlank { BuildConfig.API_TOKEN },
            resultsMaxHits = if (stored.resultsMaxHits <= 0) DEFAULT_RESULTS_MAX_HITS
                             else stored.resultsMaxHits.coerceIn(
                                 MIN_RESULTS_MAX_HITS, MAX_RESULTS_MAX_HITS,
                             ),
        )
    }

    /** Raw stored values — what the UI edits. Blanks / 0 mean "use default". */
    val stored: Flow<AppSettings> = store.data

    suspend fun current(): AppSettings = effective.first()

    suspend fun update(apiBaseUrl: String, apiToken: String, resultsMaxHits: Int) {
        store.updateData {
            AppSettings(
                apiBaseUrl = apiBaseUrl.trim(),
                apiToken = apiToken.trim(),
                resultsMaxHits = if (resultsMaxHits <= 0) 0
                                 else resultsMaxHits.coerceIn(
                                     MIN_RESULTS_MAX_HITS, MAX_RESULTS_MAX_HITS,
                                 ),
            )
        }
    }
}
