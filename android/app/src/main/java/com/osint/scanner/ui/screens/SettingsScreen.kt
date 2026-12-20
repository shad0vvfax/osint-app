package com.osint.scanner.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.collectAsState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import com.osint.scanner.BuildConfig
import com.osint.scanner.data.repository.ConnectionStatus
import com.osint.scanner.data.repository.SettingsRepository

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    onBack: () -> Unit,
    vm: SettingsViewModel = hiltViewModel(),
) {
    val stored by vm.stored.collectAsState()
    val effective by vm.effective.collectAsState()
    val status by vm.status.collectAsState()

    // Seed the drafts from the EFFECTIVE values — so on a fresh install
    // the fields already show the auto-detected URL + the BuildConfig
    // token fallback, and Save turns those defaults into persisted stored
    // values in one tap instead of needing the user to type them first.
    var urlDraft by remember(stored.apiBaseUrl, effective.apiBaseUrl) {
        mutableStateOf(stored.apiBaseUrl.ifBlank { effective.apiBaseUrl })
    }
    var tokenDraft by remember(stored.apiToken, effective.apiToken) {
        mutableStateOf(stored.apiToken.ifBlank { effective.apiToken })
    }
    var hitsDraft by remember(stored.resultsMaxHits) {
        mutableStateOf(if (stored.resultsMaxHits > 0) stored.resultsMaxHits.toString() else "")
    }
    var tokenVisible by remember { mutableStateOf(false) }

    val hitsDraftInt = hitsDraft.toIntOrNull() ?: 0
    val dirty = urlDraft != stored.apiBaseUrl ||
        tokenDraft != stored.apiToken ||
        hitsDraftInt != stored.resultsMaxHits

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Settings") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .padding(horizontal = 16.dp, vertical = 12.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(
                "Backend connection",
                style = MaterialTheme.typography.titleMedium,
            )

            OutlinedTextField(
                value = urlDraft,
                onValueChange = { urlDraft = it },
                label = { Text("API base URL") },
                placeholder = { Text("http://192.168.1.42:8000/api/v1/") },
                supportingText = {
                    Text("Must end in /. Use LAN IP, not 127.0.0.1 or localhost.")
                },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                value = tokenDraft,
                onValueChange = { tokenDraft = it },
                label = { Text("API token") },
                supportingText = { Text("Must match API_TOKEN in backend/.env.") },
                singleLine = true,
                visualTransformation = if (tokenVisible)
                    VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { tokenVisible = !tokenVisible }) {
                        Icon(
                            if (tokenVisible) Icons.Filled.VisibilityOff
                            else Icons.Filled.Visibility,
                            contentDescription = if (tokenVisible) "Hide token" else "Show token",
                        )
                    }
                },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth(),
            )

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Button(
                    onClick = { vm.save(urlDraft, tokenDraft, hitsDraftInt) },
                    enabled = dirty,
                    modifier = Modifier.weight(1f),
                ) { Text("Save") }

                OutlinedButton(
                    onClick = { vm.testConnection() },
                    enabled = status !is ConnectionStatus.Testing,
                    modifier = Modifier.weight(1f),
                ) { Text("Test connection") }
            }

            ConnectionStatusCard(status)

            Spacer(Modifier.height(4.dp))
            HorizontalDivider()

            Text("Storage", style = MaterialTheme.typography.titleMedium)

            OutlinedTextField(
                value = hitsDraft,
                onValueChange = { new ->
                    // Allow blank (= use default) or digits only.
                    if (new.isEmpty() || new.all { it.isDigit() }) hitsDraft = new
                },
                label = { Text("History details: max hits per scan") },
                placeholder = { Text(SettingsRepository.DEFAULT_RESULTS_MAX_HITS.toString()) },
                supportingText = {
                    Text(
                        "Blank = default (${SettingsRepository.DEFAULT_RESULTS_MAX_HITS}). " +
                            "Range ${SettingsRepository.MIN_RESULTS_MAX_HITS}–" +
                            "${SettingsRepository.MAX_RESULTS_MAX_HITS}. " +
                            "Lower if storage is tight; raise for big deep scans."
                    )
                },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
            )

            Spacer(Modifier.height(4.dp))
            HorizontalDivider()

            Text("Currently in effect", style = MaterialTheme.typography.titleSmall)
            Text(
                "URL: ${effective.apiBaseUrl.ifBlank { "(none)" }}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
            val tokenDisplay = when {
                effective.apiToken.isBlank() -> "(none)"
                tokenVisible -> effective.apiToken
                else -> "•".repeat(effective.apiToken.length.coerceAtMost(32))
            }
            Text(
                "Token: $tokenDisplay",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
            Text(
                "Max hits stored per scan: ${effective.resultsMaxHits}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
            Text(
                "Build-time defaults are used when a field is blank. The eye " +
                    "icon on the token field above reveals the real value here too.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
            )
            Text(
                "Default URL: ${BuildConfig.API_BASE_URL}",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
            )
        }
    }
}

@Composable
private fun ConnectionStatusCard(status: ConnectionStatus) {
    val (bg, text) = when (status) {
        ConnectionStatus.Idle ->
            MaterialTheme.colorScheme.surfaceVariant to
                "Not tested yet — tap Test connection."
        ConnectionStatus.Testing ->
            MaterialTheme.colorScheme.surfaceVariant to "Testing…"
        is ConnectionStatus.Ok ->
            Color(0xFF1B5E20) to "Connected · ${status.typeCount} scan types available."
        is ConnectionStatus.Failed ->
            MaterialTheme.colorScheme.errorContainer to "Failed · ${status.reason}"
    }
    Surface(color = bg, shape = MaterialTheme.shapes.medium) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (status is ConnectionStatus.Testing) {
                CircularProgressIndicator(strokeWidth = 2.dp, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(10.dp))
            }
            Text(
                text,
                color = when (status) {
                    is ConnectionStatus.Ok -> Color.White
                    is ConnectionStatus.Failed -> MaterialTheme.colorScheme.onErrorContainer
                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
        }
    }
}
