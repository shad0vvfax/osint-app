package com.osint.scanner.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.osint.scanner.data.models.Severity

@Composable
fun SeverityChip(severity: Severity, modifier: Modifier = Modifier) {
    val (bg, fg) = when (severity) {
        Severity.critical -> Color(0xFFB00020) to Color.White
        Severity.high     -> Color(0xFFE53935) to Color.White
        Severity.medium   -> Color(0xFFFB8C00) to Color.White
        Severity.low      -> Color(0xFFFFB300) to Color(0xFF3E2723)
        Severity.info     -> Color(0xFF546E7A) to Color.White
    }
    Text(
        text = severity.name.uppercase(),
        style = MaterialTheme.typography.labelSmall,
        fontWeight = FontWeight.Bold,
        color = fg,
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(bg)
            .padding(horizontal = 8.dp, vertical = 2.dp),
    )
}
