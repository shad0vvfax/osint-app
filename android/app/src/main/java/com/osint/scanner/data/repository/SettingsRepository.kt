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
    val effective: Flow<AppSettings> = store.data.map { stored ->
        AppSettings(
            apiBaseUrl = stored.apiBaseUrl.ifBlank { BuildConfig.API_BASE_URL },
            apiToken = stored.apiToken.ifBlank { BuildConfig.API_TOKEN },
        )
    }

    /** Raw stored values — what the UI edits. Blanks mean "use default". */
    val stored: Flow<AppSettings> = store.data

    suspend fun current(): AppSettings = effective.first()

    suspend fun update(apiBaseUrl: String, apiToken: String) {
        store.updateData {
            AppSettings(
                apiBaseUrl = apiBaseUrl.trim(),
                apiToken = apiToken.trim(),
            )
        }
    }
}
