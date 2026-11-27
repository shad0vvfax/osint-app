package com.osint.scanner.data.models

import kotlinx.serialization.Serializable

/**
 * User-editable connection settings. Persisted to DataStore; a blank field
 * means "fall back to the BuildConfig default".
 */
@Serializable
data class AppSettings(
    val apiBaseUrl: String = "",
    val apiToken: String = "",
)
