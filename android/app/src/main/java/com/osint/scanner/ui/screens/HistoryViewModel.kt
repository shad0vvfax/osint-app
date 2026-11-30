package com.osint.scanner.ui.screens

import android.content.Context
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.osint.scanner.data.export.historyToCsv
import com.osint.scanner.data.models.HistoryEntry
import com.osint.scanner.data.repository.HistoryRepository
import com.osint.scanner.data.repository.ScanResultsRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.inject.Inject

sealed interface ExportEvent {
    data class Success(val filename: String, val count: Int) : ExportEvent
    data class Failure(val reason: String) : ExportEvent
}

@HiltViewModel
class HistoryViewModel @Inject constructor(
    private val repo: HistoryRepository,
    private val resultsRepo: ScanResultsRepository,
    @ApplicationContext private val appContext: Context,
) : ViewModel() {

    val entries: StateFlow<List<HistoryEntry>> =
        repo.entries.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    private val _events = Channel<ExportEvent>(Channel.BUFFERED)
    val events = _events.receiveAsFlow()

    fun delete(id: String) = viewModelScope.launch { repo.remove(id) }
    fun clearAll() = viewModelScope.launch { repo.clear() }

    /**
     * Writes the current history list to [uri] as a row-per-hit CSV,
     * including the full stored results for each scan.
     */
    fun exportToCsv(uri: Uri, filename: String) {
        val snapshot = entries.value
        viewModelScope.launch {
            val result = runCatching {
                // Load stored results on the main-safe IO path too, so a big
                // results.json doesn't jank the UI thread.
                val stored = withContext(Dispatchers.IO) { resultsRepo.snapshot() }
                withContext(Dispatchers.IO) {
                    val csv = historyToCsv(snapshot, stored)
                    appContext.contentResolver.openOutputStream(uri, "wt")?.use { out ->
                        out.write(csv.encodeToByteArray())
                        out.flush()
                    } ?: error("Could not open output stream")
                    snapshot.size
                }
            }
            result.onSuccess { count ->
                _events.send(ExportEvent.Success(filename, count))
            }.onFailure { e ->
                _events.send(ExportEvent.Failure(e.message ?: "Unknown error"))
            }
        }
    }
}
