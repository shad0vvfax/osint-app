package com.osint.scanner.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.osint.scanner.data.models.ScanType

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    onScanTypeSelected: (ScanType) -> Unit,
    onOpenSettings: () -> Unit = {},
) {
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

private fun iconFor(type: ScanType): ImageVector = when (type) {
    ScanType.EMAIL    -> Icons.Outlined.Email
    ScanType.USERNAME -> Icons.Outlined.Person
    ScanType.PHONE    -> Icons.Outlined.Phone
    ScanType.PASSWORD -> Icons.Outlined.Lock
    ScanType.DOMAIN   -> Icons.Outlined.Public
    ScanType.IP       -> Icons.Outlined.Dns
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
