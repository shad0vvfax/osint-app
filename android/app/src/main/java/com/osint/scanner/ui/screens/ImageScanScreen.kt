package com.osint.scanner.ui.screens

import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import com.osint.scanner.ui.components.ResultList
import java.io.InputStream

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ImageScanScreen(
    onBack: () -> Unit,
    /** If set, skip the picker and show reverse-search launchers for this hosted URL. */
    prefilledTarget: String? = null,
    vm: ImageScanViewModel = hiltViewModel(),
) {
    val context = LocalContext.current
    val state by vm.state.collectAsState()
    var pickedUri by rememberSaveable { mutableStateOf<Uri?>(null) }

    LaunchedEffect(prefilledTarget) {
        if (!prefilledTarget.isNullOrBlank()) vm.rehydrateFromUrl(prefilledTarget)
    }

    val picker = rememberLauncherForActivityResult(
        ActivityResultContracts.PickVisualMedia()
    ) { uri -> if (uri != null) pickedUri = uri }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Image") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, null)
                    }
                },
            )
        }
    ) { padding ->
        Column(modifier = Modifier.padding(padding).padding(16.dp)) {
            if (prefilledTarget.isNullOrBlank()) {
                OutlinedButton(
                    onClick = {
                        picker.launch(PickVisualMediaRequest(
                            ActivityResultContracts.PickVisualMedia.ImageOnly
                        ))
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Default.PhotoLibrary, null)
                    Spacer(Modifier.width(8.dp))
                    Text(if (pickedUri == null) "Pick an image" else "Pick a different image")
                }

                pickedUri?.let { uri ->
                    Spacer(Modifier.height(12.dp))
                    Thumbnail(uri)
                    Spacer(Modifier.height(12.dp))
                    Button(
                        onClick = { vm.scan(context.contentResolver, uri) },
                        enabled = state !is ScanUiState.Loading,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Default.Search, null)
                        Spacer(Modifier.width(8.dp))
                        Text(if (state is ScanUiState.Loading) "Uploading…" else "Reverse-search")
                    }
                }

                Spacer(Modifier.height(8.dp))
                Text(
                    "The image is forwarded to a public image host (catbox / litterbox / " +
                        "uguu / 0x0.st, configurable on the backend; the preferred host is " +
                        "tried first and the others are the fallback chain) so the " +
                        "reverse-search engines can fetch it. EXIF is parsed locally on the " +
                        "backend. Nothing is uploaded on your behalf if the backend sets " +
                        "IMAGE_HOST=none.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                )
            }

            Spacer(Modifier.height(16.dp))
            when (val s = state) {
                is ScanUiState.Idle -> if (prefilledTarget.isNullOrBlank()) {
                    Text(
                        "Pick a photo to parse its EXIF and launch Google Lens, Yandex, " +
                            "TinEye and Bing Visual Search against it.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                    )
                }
                is ScanUiState.Loading -> LinearProgressIndicator(Modifier.fillMaxWidth())
                is ScanUiState.Error -> ErrorBanner(s.message)
                is ScanUiState.Success -> ResultList(s.result.hits, s.result.errors)
            }
        }
    }
}

@Composable
private fun Thumbnail(uri: Uri) {
    val context = LocalContext.current
    val bmp = remember(uri) {
        runCatching {
            context.contentResolver.openInputStream(uri)?.use(::decodeDownsampled)
        }.getOrNull()
    }
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(180.dp)
            .clip(RoundedCornerShape(8.dp))
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(8.dp)),
        contentAlignment = Alignment.Center,
    ) {
        if (bmp != null) {
            Image(
                bitmap = bmp.asImageBitmap(),
                contentDescription = "Selected image preview",
                contentScale = ContentScale.Fit,
                modifier = Modifier.fillMaxSize(),
            )
        } else {
            Text("Preview unavailable", style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun ErrorBanner(message: String) {
    Card(colors = CardDefaults.cardColors(
        containerColor = MaterialTheme.colorScheme.errorContainer)) {
        Text("Scan failed: $message", modifier = Modifier.padding(12.dp))
    }
}

/** Decodes a thumbnail-sized bitmap so we don't blow up the heap on a 50 MP phone photo. */
private fun decodeDownsampled(input: InputStream): android.graphics.Bitmap? {
    val bytes = input.readBytes()
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
    val target = 1024
    var sample = 1
    while (bounds.outWidth / sample > target || bounds.outHeight / sample > target) {
        sample *= 2
    }
    val opts = BitmapFactory.Options().apply { inSampleSize = sample }
    return BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
}
