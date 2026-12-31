package com.osint.scanner.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.outlined.StarOutline
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import com.osint.scanner.data.models.ScanType
import com.osint.scanner.ui.components.ResultList

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanScreen(
    typeId: String,
    onBack: () -> Unit,
    /** Optional preloaded target, e.g. from tapping a history or watchlist row. */
    prefilledTarget: String? = null,
    /** When true and prefilledTarget is set, kick off the scan immediately. */
    autoRun: Boolean = false,
    vm: ScanViewModel = hiltViewModel(),
) {
    val type = remember(typeId) {
        ScanType.entries.firstOrNull { it.id == typeId } ?: ScanType.EMAIL
    }
    var target by rememberSaveable { mutableStateOf(prefilledTarget.orEmpty()) }
    var deep by rememberSaveable { mutableStateOf(false) }
    val state by vm.state.collectAsState()
    val isWatched by vm.isWatched.collectAsState()

    LaunchedEffect(type.id, target) { vm.setTarget(type.id, target) }
    LaunchedEffect(Unit) {
        if (autoRun && !prefilledTarget.isNullOrBlank()) {
            vm.run(type.id, prefilledTarget, deep)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(type.label) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, null)
                    }
                },
                actions = {
                    IconButton(
                        onClick = { vm.toggleWatch(type.id, target) },
                        enabled = target.isNotBlank(),
                    ) {
                        Icon(
                            if (isWatched) Icons.Filled.Star else Icons.Outlined.StarOutline,
                            contentDescription = if (isWatched) "Remove from watchlist"
                                                 else "Add to watchlist",
                            tint = if (isWatched) MaterialTheme.colorScheme.primary
                                   else LocalContentColor.current,
                        )
                    }
                },
            )
        }
    ) { padding ->
        Column(modifier = Modifier.padding(padding).padding(16.dp)) {
            OutlinedTextField(
                value = target,
                onValueChange = { target = it },
                label = { Text("Target") },
                placeholder = { Text(type.hint) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = when (type) {
                        ScanType.EMAIL -> KeyboardType.Email
                        ScanType.PHONE -> KeyboardType.Phone
                        ScanType.PASSWORD -> KeyboardType.Password
                        else -> KeyboardType.Text
                    }
                ),
                visualTransformation = if (type == ScanType.PASSWORD)
                    PasswordVisualTransformation()
                else androidx.compose.ui.text.input.VisualTransformation.None,
            )

            if (type == ScanType.PASSWORD) {
                Spacer(Modifier.height(4.dp))
                Text(
                    "Hashed locally; only the first 5 chars of the SHA-1 leave your phone.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                )
            }

            if (type.supportsDeep) {
                Spacer(Modifier.height(8.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Checkbox(checked = deep, onCheckedChange = { deep = it })
                    Column(Modifier.weight(1f)) {
                        Text("Deep scan", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            deepHint(type),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                        )
                    }
                }
            }

            if (type == ScanType.NETWORK) {
                val onDevice by vm.networkScanOnDevice.collectAsState()
                val allowPublic by vm.allowPublicNetworkScan.collectAsState()
                Spacer(Modifier.height(8.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Checkbox(
                        checked = onDevice,
                        onCheckedChange = { vm.setNetworkScanOnDevice(it) },
                    )
                    Column(Modifier.weight(1f)) {
                        Text("Scan from this phone", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            if (onDevice)
                                "Scans the WiFi this phone is on. Works even if the backend " +
                                "is unreachable or on a different network."
                            else
                                "Scans whatever LAN the backend is on (default). Uses the " +
                                "backend's API keys and OUTBOUND_PROXY setting.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                        )
                    }
                }
                if (onDevice) {
                    Spacer(Modifier.height(4.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Checkbox(
                            checked = allowPublic,
                            onCheckedChange = { vm.setAllowPublicNetworkScan(it) },
                            colors = CheckboxDefaults.colors(
                                checkedColor = MaterialTheme.colorScheme.error,
                            ),
                        )
                        Column(Modifier.weight(1f)) {
                            Text(
                                "Allow public ranges",
                                style = MaterialTheme.typography.bodyMedium,
                                color = if (allowPublic) MaterialTheme.colorScheme.error
                                        else LocalContentColor.current,
                            )
                            Text(
                                if (allowPublic)
                                    "ON — public targets accepted. Scan only ranges you have " +
                                    "written permission to scan; unauthorized port-scanning is " +
                                    "unlawful in most places."
                                else
                                    "Off — only RFC1918 / loopback / link-local accepted. Flip on " +
                                    "to scan your home network while you're away (needs its " +
                                    "public WAN IP or a hostname).",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                            )
                        }
                    }
                }
            }

            Spacer(Modifier.height(16.dp))
            Button(
                onClick = { vm.run(type.id, target, deep) },
                enabled = target.isNotBlank() && state !is ScanUiState.Loading,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Default.Search, null)
                Spacer(Modifier.width(8.dp))
                Text(when {
                    state is ScanUiState.Loading && deep -> "Deep scanning…"
                    state is ScanUiState.Loading -> "Scanning…"
                    deep -> "Deep scan"
                    else -> "Scan"
                })
            }

            Spacer(Modifier.height(16.dp))
            when (val s = state) {
                is ScanUiState.Idle -> HintText(type)
                is ScanUiState.Loading -> LinearProgressIndicator(Modifier.fillMaxWidth())
                is ScanUiState.Error -> ErrorBanner(s.message)
                is ScanUiState.Success -> ResultList(s.result.hits, s.result.errors)
            }
        }
    }
}

@Composable
private fun HintText(type: ScanType) {
    Text(
        when (type) {
            ScanType.EMAIL -> "Registration on ~120 sites, breaches (HIBP + XposedOrNot + IntelX), Gravatar, mail-domain DNS, disposable-provider check."
            ScanType.USERNAME -> "~40 social/dev platforms + Steam Web API (if key set). Deep scan adds ~500 more via maigret."
            ScanType.PHONE -> "Parses number, resolves region/carrier, lists messenger invite links, IntelX leaks (if key set)."
            ScanType.PASSWORD -> "HIBP breach check (k-anonymity) and local zxcvbn strength scoring."
            ScanType.DOMAIN -> "WHOIS, DNS, DNSSEC, CAA, crt.sh + HackerTarget subdomains, tech fingerprint, IntelX leaks."
            ScanType.IP -> "Geolocation, ASN, reverse DNS, DNSBL, Tor-exit, ISC/DShield reputation, Shodan + IntelX (if keys set)."
            ScanType.NAME -> "Candidate profiles for the name on GitHub, ORCID, and Keybase. Noisy by nature."
            ScanType.IMAGE -> ""  // routed to ImageScanScreen; never shown here.
            ScanType.NETWORK -> "LAN sweep: open TCP ports + IP-camera fingerprint (Hikvision, Dahua, Axis, Reolink, etc.). Default-limited to private ranges; max /24."
        },
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
    )
}

@Composable
private fun ErrorBanner(message: String) {
    Card(colors = CardDefaults.cardColors(
        containerColor = MaterialTheme.colorScheme.errorContainer)) {
        Text("Scan failed: $message", modifier = Modifier.padding(12.dp))
    }
}

/** Which scan types currently have at least one deep-only scanner on the backend. */
private val ScanType.supportsDeep: Boolean
    get() = this == ScanType.USERNAME

private fun deepHint(t: ScanType): String = when (t) {
    ScanType.USERNAME ->
        "Also searches ~500 more sites via maigret. Slower (up to 3 min)."
    else -> "Runs slower, broader scanners."
}
