package com.osint.scanner.ui.screens

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.osint.scanner.data.api.OsintApi
import com.osint.scanner.data.models.AppSettings
import com.osint.scanner.data.repository.SettingsRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import retrofit2.HttpException
import javax.inject.Inject

sealed interface ConnectionStatus {
    data object Idle : ConnectionStatus
    data object Testing : ConnectionStatus
    data class Ok(val typeCount: Int) : ConnectionStatus
    data class Failed(val reason: String) : ConnectionStatus
}

@HiltViewModel
class SettingsViewModel @Inject constructor(
    private val repo: SettingsRepository,
    private val api: OsintApi,
) : ViewModel() {

    val stored: StateFlow<AppSettings> = repo.stored.stateIn(
        viewModelScope, SharingStarted.WhileSubscribed(5_000), AppSettings(),
    )

    val effective: StateFlow<AppSettings> = repo.effective.stateIn(
        viewModelScope, SharingStarted.WhileSubscribed(5_000), AppSettings(),
    )

    private val _status = MutableStateFlow<ConnectionStatus>(ConnectionStatus.Idle)
    val status: StateFlow<ConnectionStatus> = _status

    fun save(apiBaseUrl: String, apiToken: String) {
        viewModelScope.launch {
            repo.update(apiBaseUrl, apiToken)
            _status.value = ConnectionStatus.Idle
        }
    }

    fun testConnection() {
        viewModelScope.launch {
            _status.value = ConnectionStatus.Testing
            _status.value = try {
                val types = api.types()
                ConnectionStatus.Ok(types.size)
            } catch (e: HttpException) {
                val reason = when (e.code()) {
                    401 -> "401 Unauthorized — token doesn't match the backend"
                    403 -> "403 Forbidden"
                    404 -> "404 Not Found — URL path is wrong (need /api/v1/)"
                    in 500..599 -> "${e.code()} server error"
                    else -> "HTTP ${e.code()}"
                }
                ConnectionStatus.Failed(reason)
            } catch (e: Exception) {
                ConnectionStatus.Failed(e.message ?: e::class.simpleName.orEmpty())
            }
        }
    }
}
