package com.osint.scanner.data.repository

import com.osint.scanner.data.api.OsintApi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import retrofit2.HttpException
import javax.inject.Inject
import javax.inject.Singleton

sealed interface ConnectionStatus {
    data object Idle : ConnectionStatus
    data object Testing : ConnectionStatus
    data class Ok(val typeCount: Int) : ConnectionStatus
    data class Failed(val reason: String) : ConnectionStatus
}

/**
 * Last-known backend reachability. Shared between the Home status dot
 * and the Settings test button so both reflect the same state.
 */
@Singleton
class ConnectionStatusRepository @Inject constructor(
    private val api: OsintApi,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _state = MutableStateFlow<ConnectionStatus>(ConnectionStatus.Idle)
    val state: StateFlow<ConnectionStatus> = _state

    private var inFlight: Job? = null

    fun check() {
        if (inFlight?.isActive == true) return
        inFlight = scope.launch {
            _state.value = ConnectionStatus.Testing
            _state.value = try {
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

    /** Called when settings change so stale OK/Failed badges don't linger. */
    fun markStale() {
        _state.value = ConnectionStatus.Idle
    }
}
