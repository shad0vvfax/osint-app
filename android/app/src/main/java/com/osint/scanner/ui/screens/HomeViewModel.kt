package com.osint.scanner.ui.screens

import androidx.lifecycle.ViewModel
import com.osint.scanner.data.repository.ConnectionStatus
import com.osint.scanner.data.repository.ConnectionStatusRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.StateFlow
import javax.inject.Inject

@HiltViewModel
class HomeViewModel @Inject constructor(
    private val connection: ConnectionStatusRepository,
) : ViewModel() {

    val status: StateFlow<ConnectionStatus> = connection.state

    /** Kick off a probe only if we don't already have a result. */
    fun probeIfIdle() {
        if (status.value is ConnectionStatus.Idle) connection.check()
    }

    fun recheck() = connection.check()
}
