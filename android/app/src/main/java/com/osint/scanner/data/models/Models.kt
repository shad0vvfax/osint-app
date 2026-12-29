package com.osint.scanner.data.models

import kotlinx.serialization.Serializable

@Serializable
enum class ScanStatus { found, not_found, error, unknown }

@Serializable
enum class Severity { info, low, medium, high, critical }

@Serializable
data class Hit(
    val source: String,
    val category: String,
    val title: String,
    val url: String? = null,
    val status: ScanStatus = ScanStatus.found,
    val severity: Severity = Severity.info,
    val summary: String? = null,
    val data: Map<String, kotlinx.serialization.json.JsonElement> = emptyMap(),
    val discovered_at: String? = null,
)

@Serializable
data class ScanResult(
    val target: String,
    val scan_type: String,
    val started_at: String,
    val finished_at: String,
    val duration_ms: Int,
    val hits: List<Hit>,
    val errors: List<String> = emptyList(),
)

@Serializable
data class ScanRequest(val target: String, val deep: Boolean = false)

/** Target types the app supports. */
enum class ScanType(val id: String, val label: String, val hint: String) {
    EMAIL("email", "Email", "user@example.com"),
    USERNAME("username", "Username", "e.g. octocat"),
    PHONE("phone", "Phone", "+14155552671"),
    PASSWORD("password", "Password check", "cleartext (hashed locally)"),
    DOMAIN("domain", "Domain", "example.com"),
    IP("ip", "IP address", "8.8.8.8"),
    NAME("name", "Name", "e.g. Ada Lovelace"),
    IMAGE("image", "Image", "pick a photo to reverse-search"),
    NETWORK("network", "Network", "IP or CIDR, e.g. 192.168.1.0/24"),
}
