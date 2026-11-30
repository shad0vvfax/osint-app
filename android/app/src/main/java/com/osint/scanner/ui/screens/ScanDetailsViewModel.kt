package com.osint.scanner.ui.screens

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.osint.scanner.data.models.ScanResult
import com.osint.scanner.data.repository.ScanResultsRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import javax.inject.Inject

sealed interface DetailsState {
    data object Loading : DetailsState
    data object Missing : DetailsState
    data class Ready(val result: ScanResult) : DetailsState
}

@HiltViewModel
class ScanDetailsViewModel @Inject constructor(
    savedState: SavedStateHandle,
    repo: ScanResultsRepository,
) : ViewModel() {

    val historyId: String = checkNotNull(savedState["id"]) { "missing id arg" }

    val state: StateFlow<DetailsState> = repo.get(historyId)
        .let { flow ->
            kotlinx.coroutines.flow.flow {
                flow.collect { r ->
                    emit(if (r == null) DetailsState.Missing else DetailsState.Ready(r))
                }
            }
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), DetailsState.Loading)
}
