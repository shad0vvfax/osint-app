package com.osint.scanner.ui.screens

import android.content.ContentResolver
import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.osint.scanner.data.models.Hit
import com.osint.scanner.data.models.ScanResult
import com.osint.scanner.data.models.ScanStatus
import com.osint.scanner.data.models.Severity
import com.osint.scanner.data.repository.HistoryRepository
import com.osint.scanner.data.repository.ScanRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.URLEncoder
import java.time.Instant
import javax.inject.Inject

@HiltViewModel
class ImageScanViewModel @Inject constructor(
    private val scanRepo: ScanRepository,
    private val historyRepo: HistoryRepository,
) : ViewModel() {

    private val _state = MutableStateFlow<ScanUiState>(ScanUiState.Idle)
    val state: StateFlow<ScanUiState> = _state.asStateFlow()

    fun scan(resolver: ContentResolver, uri: Uri) {
        _state.value = ScanUiState.Loading
        viewModelScope.launch {
            val (bytes, mime, filename) = withContext(Dispatchers.IO) {
                val b = resolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: return@withContext Triple(null, null, null)
                val m = resolver.getType(uri) ?: "image/jpeg"
                val n = uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { null }
                    ?: "image-${System.currentTimeMillis()}.jpg"
                Triple(b, m, n)
            }
            if (bytes == null) {
                _state.value = ScanUiState.Error("Could not read the selected image.")
                return@launch
            }
            if (bytes.size > MAX_BYTES) {
                _state.value = ScanUiState.Error(
                    "Image is ${bytes.size / (1024 * 1024)} MB; backend cap is ${MAX_BYTES / (1024 * 1024)} MB."
                )
                return@launch
            }
            scanRepo.scanImage(bytes, filename!!, mime!!)
                .onSuccess { result ->
                    _state.value = ScanUiState.Success(result)
                    runCatching { historyRepo.record(result) }
                }
                .onFailure { _state.value = ScanUiState.Error(it.message ?: "Unknown error") }
        }
    }

    /** No-op "re-scan" for a stored image target: rebuild the launchers on the client. */
    fun rehydrateFromUrl(hostedUrl: String) {
        if (hostedUrl.isBlank()) return
        val now = Instant.now().toString()
        val result = ScanResult(
            target = hostedUrl,
            scan_type = "image",
            started_at = now,
            finished_at = now,
            duration_ms = 0,
            hits = buildLaunchers(hostedUrl),
            errors = emptyList(),
        )
        _state.value = ScanUiState.Success(result)
    }

    companion object {
        private const val MAX_BYTES = 8 * 1024 * 1024
    }
}

private fun buildLaunchers(hostedUrl: String): List<Hit> {
    val u = URLEncoder.encode(hostedUrl, "UTF-8")
    return listOf(
        Hit(
            source = "image_host", category = "hosted_copy",
            title = "Hosted copy of your image", url = hostedUrl,
            status = ScanStatus.found, severity = Severity.info,
            summary = "The reverse-image engines below fetch the image from this URL.",
        ),
        Hit(
            source = "google_lens", category = "reverse_image",
            title = "Search this image on Google Lens",
            url = "https://lens.google.com/uploadbyurl?url=$u",
            status = ScanStatus.found, severity = Severity.info,
        ),
        Hit(
            source = "yandex", category = "reverse_image",
            title = "Search this image on Yandex",
            url = "https://yandex.com/images/search/?rpt=imageview&url=$u",
            status = ScanStatus.found, severity = Severity.info,
        ),
        Hit(
            source = "tineye", category = "reverse_image",
            title = "Search this image on TinEye",
            url = "https://www.tineye.com/search/?url=$u",
            status = ScanStatus.found, severity = Severity.info,
        ),
        Hit(
            source = "bing", category = "reverse_image",
            title = "Search this image on Bing Visual Search",
            url = "https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:$u",
            status = ScanStatus.found, severity = Severity.info,
        ),
    )
}
