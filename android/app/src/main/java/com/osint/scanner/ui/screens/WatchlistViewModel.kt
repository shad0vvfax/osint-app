package com.osint.scanner.ui.screens

import android.content.Context
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.osint.scanner.data.export.watchlistToCsv
import com.osint.scanner.data.models.WatchlistEntry
import com.osint.scanner.data.repository.HistoryRepository
import com.osint.scanner.data.repository.ScanRepository
import com.osint.scanner.data.repository.WatchlistRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.inject.Inject

@HiltViewModel
class WatchlistViewModel @Inject constructor(
    private val watchRepo: WatchlistRepository,
    private val scanRepo: ScanRepository,
    private val historyRepo: HistoryRepository,
    @ApplicationContext private val appContext: Context,
) : ViewModel() {

    val entries: StateFlow<List<WatchlistEntry>> =
        watchRepo.entries.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    /** IDs currently being re-scanned; the UI uses this to show per-row spinners. */
    private val _scanning = MutableStateFlow<Set<String>>(emptySet())
    val scanning: StateFlow<Set<String>> = _scanning.asStateFlow()

    private val _events = Channel<ExportEvent>(Channel.BUFFERED)
    val events = _events.receiveAsFlow()

    fun exportToCsv(uri: Uri, filename: String) {
        val snapshot = entries.value
        viewModelScope.launch {
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    val csv = watchlistToCsv(snapshot)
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

    fun remove(id: String) = viewModelScope.launch { watchRepo.remove(id) }

    fun rescan(entry: WatchlistEntry) {
        if (_scanning.value.contains(entry.id)) return
        _scanning.value = _scanning.value + entry.id
        viewModelScope.launch {
            try {
                scanRepo.scan(entry.scanType, entry.target)
                    .onSuccess { result ->
                        historyRepo.record(result)
                        watchRepo.recordScan(entry.scanType, entry.target, result)
                    }
            } finally {
                _scanning.value = _scanning.value - entry.id
            }
        }
    }

    fun rescanAll() {
        entries.value.forEach { rescan(it) }
    }
}
