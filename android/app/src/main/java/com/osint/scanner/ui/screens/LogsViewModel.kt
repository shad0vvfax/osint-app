package com.osint.scanner.ui.screens

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.osint.scanner.data.models.LogEntry
import com.osint.scanner.data.models.LogLevel
import com.osint.scanner.data.repository.LogsRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import javax.inject.Inject

sealed interface LogsUiState {
    data object Idle : LogsUiState
    data object Loading : LogsUiState
    data class Loaded(
        val entries: List<LogEntry>,
        val capacity: Int,
        val stored: Int,
    ) : LogsUiState
    data class Error(val message: String) : LogsUiState
}

@HiltViewModel
class LogsViewModel @Inject constructor(
    private val repo: LogsRepository,
) : ViewModel() {

    private val _state = MutableStateFlow<LogsUiState>(LogsUiState.Idle)
    val state: StateFlow<LogsUiState> = _state.asStateFlow()

    private val _level = MutableStateFlow(LogLevel.INFO)
    val level: StateFlow<LogLevel> = _level.asStateFlow()

    fun setLevel(l: LogLevel) {
        if (_level.value == l) return
        _level.value = l
        refresh()
    }

    fun refresh() {
        _state.value = LogsUiState.Loading
        viewModelScope.launch {
            repo.fetch(level = _level.value.id)
                .onSuccess { r ->
                    _state.value = LogsUiState.Loaded(
                        entries = r.logs,
                        capacity = r.capacity,
                        stored = r.stored,
                    )
                }
                .onFailure { _state.value = LogsUiState.Error(it.message ?: "Unknown error") }
        }
    }
}
