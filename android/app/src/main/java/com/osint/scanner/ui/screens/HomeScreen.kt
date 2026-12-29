package com.osint.scanner.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import com.osint.scanner.data.models.ScanType
import com.osint.scanner.data.repository.ConnectionStatus

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    onScanTypeSelected: (ScanType) -> Unit,
    onOpenSettings: () -> Unit = {},
    vm: HomeViewModel = hiltViewModel(),
) {
    val status by vm.status.collectAsState()
    LaunchedEffect(Unit) { vm.probeIfIdle() }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("OSINT Scanner", fontWeight = FontWeight.SemiBold)
                        Text("open-source intelligence toolkit",
                             style = MaterialTheme.typography.labelMedium)
                    }
                },
                actions = {
                    ConnectionDot(status, onClick = { vm.recheck() })
                    IconButton(onClick = onOpenSettings) {
                        Icon(Icons.Filled.Settings, contentDescription = "Settings")
                    }
                },
            )
        }
    ) { padding ->
        LazyVerticalGrid(
            columns = GridCells.Fixed(2),
            contentPadding = PaddingValues(16.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.padding(padding),
        ) {
            items(ScanType.entries) { type ->
                ScanTile(type, onClick = { onScanTypeSelected(type) })
            }
        }
    }
}

@Composable
private fun ConnectionDot(status: ConnectionStatus, onClick: () -> Unit) {
    val (color, label) = when (status) {
        ConnectionStatus.Idle -> Color(0xFF9E9E9E) to "Backend status unknown — tap to check"
        ConnectionStatus.Testing -> Color(0xFFFFB300) to "Checking backend…"
        is ConnectionStatus.Ok -> Color(0xFF2E7D32) to "Backend reachable (${status.typeCount} types)"
        is ConnectionStatus.Failed -> Color(0xFFC62828) to "Backend unreachable: ${status.reason}"
    }
    Box(
        modifier = Modifier
            .padding(end = 4.dp)
            .size(32.dp)
            .clip(CircleShape)
            .clickable(onClick = onClick)
            .semantics { contentDescription = label },
        contentAlignment = Alignment.Center,
    ) {
        if (status is ConnectionStatus.Testing) {
            CircularProgressIndicator(
                color = color,
                strokeWidth = 2.dp,
                modifier = Modifier.size(14.dp),
            )
        } else {
            Box(
                modifier = Modifier
                    .size(10.dp)
                    .clip(CircleShape)
                    .background(color),
            )
        }
    }
}

private fun iconFor(type: ScanType): ImageVector = when (type) {
    ScanType.EMAIL    -> Icons.Outlined.Email
    ScanType.USERNAME -> Icons.Outlined.Person
    ScanType.PHONE    -> Icons.Outlined.Phone
    ScanType.PASSWORD -> Icons.Outlined.Lock
    ScanType.DOMAIN   -> Icons.Outlined.Public
    ScanType.IP       -> Icons.Outlined.Dns
    ScanType.NAME     -> Icons.Outlined.Badge
    ScanType.IMAGE    -> Icons.Outlined.Image
    ScanType.NETWORK  -> Icons.Outlined.Router
}

@Composable
private fun ScanTile(type: ScanType, onClick: () -> Unit) {
    ElevatedCard(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth().height(140.dp),
    ) {
        Column(
            modifier = Modifier.padding(16.dp).fillMaxSize(),
            verticalArrangement = Arrangement.SpaceBetween,
        ) {
            Icon(iconFor(type), contentDescription = null,
                 tint = MaterialTheme.colorScheme.primary)
            Column {
                Text(type.label, style = MaterialTheme.typography.titleMedium,
                     fontWeight = FontWeight.SemiBold)
                Text(type.hint, style = MaterialTheme.typography.bodySmall,
                     color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f))
            }
        }
    }
}
