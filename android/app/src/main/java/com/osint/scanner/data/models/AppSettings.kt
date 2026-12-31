package com.osint.scanner.data.models

import kotlinx.serialization.Serializable

/**
 * User-editable connection + storage settings. Persisted to DataStore;
 * a blank string field means "fall back to the BuildConfig default".
 */
@Serializable
data class AppSettings(
    val apiBaseUrl: String = "",
    val apiToken: String = "",
    /** Per-entry cap on hits stored for history details. 0 = use built-in default. */
    val resultsMaxHits: Int = 0,
    /** When true, Network scans run on the phone instead of calling the backend. */
    val networkScanOnDevice: Boolean = false,
    /**
     * When true, the on-device Network scan accepts public (non-RFC1918)
     * targets. Default false — unauthorized port-scanning the public
     * internet is unlawful in most places. Only turn on for ranges you
     * have explicit written permission to scan (your own network while
     * you're away from it, a server you own, a bug-bounty scope, etc).
     */
    val allowPublicNetworkScan: Boolean = false,
)
