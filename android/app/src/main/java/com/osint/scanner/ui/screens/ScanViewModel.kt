package com.osint.scanner.ui.screens

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.osint.scanner.data.models.ScanResult
import com.osint.scanner.data.repository.HistoryRepository
import com.osint.scanner.data.repository.ScanRepository
import com.osint.scanner.data.repository.SettingsRepository
import com.osint.scanner.data.repository.WatchlistRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

sealed interface ScanUiState {
    data object Idle : ScanUiState
    data object Loading : ScanUiState
    data class Success(val result: ScanResult) : ScanUiState
    data class Error(val message: String) : ScanUiState
}

@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
@HiltViewModel
class ScanViewModel @Inject constructor(
    private val scanRepo: ScanRepository,
    private val historyRepo: HistoryRepository,
    private val watchlistRepo: WatchlistRepository,
    private val settingsRepo: SettingsRepository,
) : ViewModel() {

    private val _state = MutableStateFlow<ScanUiState>(ScanUiState.Idle)
    val state: StateFlow<ScanUiState> = _state.asStateFlow()

    /** Reactive view of the network-scan-on-device toggle for the Network screen. */
    val networkScanOnDevice: StateFlow<Boolean> = settingsRepo.effective
        .map { it.networkScanOnDevice }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), false)

    /** Secondary toggle: allow public (non-RFC1918) targets on the on-device scan. */
    val allowPublicNetworkScan: StateFlow<Boolean> = settingsRepo.effective
        .map { it.allowPublicNetworkScan }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), false)

    fun setNetworkScanOnDevice(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.setNetworkScanOnDevice(enabled) }
    }

    fun setAllowPublicNetworkScan(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.setAllowPublicNetworkScan(enabled) }
    }

    /** (scanType, target) — null until the user starts typing. */
    private val _watchKey = MutableStateFlow<Pair<String, String>?>(null)

    /** True iff the current (type, target) is in the watchlist. Reactive. */
    val isWatched: StateFlow<Boolean> = _watchKey
        .flatMapLatest { key ->
            if (key == null || key.second.isBlank()) flowOf(false)
            else watchlistRepo.entryFor(key.first, key.second.trim()).map { it != null }
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), false)

    fun setTarget(scanType: String, target: String) {
        _watchKey.value = scanType to target
    }

    fun run(type: String, target: String, deep: Boolean = false) {
        if (target.isBlank()) return
        val t = target.trim()
        _state.value = ScanUiState.Loading
        viewModelScope.launch {
            scanRepo.scan(type, t, deep)
                .onSuccess { result ->
                    _state.value = ScanUiState.Success(result)
                    runCatching { historyRepo.record(result) }
                    runCatching { watchlistRepo.recordScan(type, t, result) }
                }
                .onFailure { _state.value = ScanUiState.Error(it.message ?: "Unknown error") }
        }
    }

    fun toggleWatch(scanType: String, target: String) {
        val t = target.trim()
        if (t.isBlank()) return
        viewModelScope.launch {
            if (isWatched.value) watchlistRepo.removeByTarget(scanType, t)
            else                 watchlistRepo.add(scanType, t)
        }
    }

    fun reset() { _state.value = ScanUiState.Idle }
}
