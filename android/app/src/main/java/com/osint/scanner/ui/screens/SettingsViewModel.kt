package com.osint.scanner.ui.screens

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.osint.scanner.data.models.AppSettings
import com.osint.scanner.data.repository.ConnectionStatus
import com.osint.scanner.data.repository.ConnectionStatusRepository
import com.osint.scanner.data.repository.SettingsRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class SettingsViewModel @Inject constructor(
    private val repo: SettingsRepository,
    private val connection: ConnectionStatusRepository,
) : ViewModel() {

    val stored: StateFlow<AppSettings> = repo.stored.stateIn(
        viewModelScope, SharingStarted.WhileSubscribed(5_000), AppSettings(),
    )

    val effective: StateFlow<AppSettings> = repo.effective.stateIn(
        viewModelScope, SharingStarted.WhileSubscribed(5_000), AppSettings(),
    )

    val status: StateFlow<ConnectionStatus> = connection.state

    fun save(apiBaseUrl: String, apiToken: String, resultsMaxHits: Int) {
        viewModelScope.launch {
            repo.update(apiBaseUrl, apiToken, resultsMaxHits)
            // Fresh config, so any previous OK/Failed is stale. Re-probe.
            connection.markStale()
            connection.check()
        }
    }

    fun testConnection() {
        connection.check()
    }
}
