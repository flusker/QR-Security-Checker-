package com.example.qrphishing

/**
 * Экран истории проверок и карточки элементов истории.
 */

import android.net.Uri
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import com.example.qrphishing.data.CheckHistoryEntity
import com.example.qrphishing.data.SecurityCheckRepository
import com.google.gson.Gson
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.*

@Composable
fun HistoryScreen(navController: NavController, repository: SecurityCheckRepository, navigationData: MutableState<Pair<String?, String?>?>) {
    val historyFlow = remember { runCatching { repository.getHistory() }.getOrNull() }
    val history by (historyFlow ?: flowOf(emptyList())).collectAsState(initial = emptyList())
    val gson = Gson()
    val dateFormat = SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault())
    val scope = rememberCoroutineScope()
    
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
    ) {
        Text(
            "История проверок",
            style = MaterialTheme.typography.headlineMedium,
            modifier = Modifier.padding(bottom = 16.dp)
        )
        
        if (historyFlow == null) {
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    "Не удалось загрузить историю",
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.error
                )
            }
        } else if (history.isEmpty()) {
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    "История пуста",
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(history, key = { it.id }) { item ->
                    HistoryItem(
                        item = item,
                        dateFormat = dateFormat,
                        gson = gson,
                        onItemClick = { url ->
                            val cleanLink = url.trim().replace("\n", "").replace("\r", "")
                            val base64Encoded = android.util.Base64.encodeToString(
                                cleanLink.toByteArray(java.nio.charset.StandardCharsets.UTF_8),
                                android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
                            )
                            val safeEncoded = base64Encoded
                                .replace("/", "_SLASH_")
                                .replace("?", "_QUESTION_")
                                .replace("&", "_AMPERSAND_")
                                .replace("=", "_EQUALS_")
                                .replace("+", "_PLUS_")
                            // Используем глобальное состояние для передачи данных
                            navigationData.value = safeEncoded to (item.source ?: "")
                            navController.navigate("scanResultScreen")
                        },
                        onDeleteClick = {
                            scope.launch {
                                repository.deleteHistory(item.id)
                            }
                        }
                    )
                }
            }
        }
    }
}

@Composable
fun HistoryItem(
    item: CheckHistoryEntity,
    dateFormat: SimpleDateFormat,
    gson: Gson,
    onItemClick: (String) -> Unit,
    onDeleteClick: () -> Unit
) {
    val result = try {
        gson.fromJson(item.securityResultJson, SecurityResult::class.java)
    } catch (e: Exception) {
        null
    }
    val overall = result?.overall ?: parseThreatLevel(item.overallThreatLevel)
    
    Card(
        onClick = { onItemClick(item.url) },
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant
        )
    ) {
        Column(
            modifier = Modifier.padding(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = item.url,
                        style = MaterialTheme.typography.bodyMedium,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = dateFormat.format(Date(item.timestamp)),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                
                // Индикатор уровня угрозы
                overall?.let { level ->
                    val threatColor = levelColor(level)
                    Surface(
                        color = threatColor.copy(alpha = 0.2f),
                        shape = MaterialTheme.shapes.small
                    ) {
                        Text(
                            text = threatLevelToRussian(level),
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            style = MaterialTheme.typography.labelSmall,
                            color = threatColor
                        )
                    }
                } ?: run {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = MaterialTheme.shapes.small
                    ) {
                        Text(
                            text = "Неизвестно",
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
            
            // Кнопка удаления
            Spacer(modifier = Modifier.height(8.dp))
            TextButton(
                onClick = onDeleteClick,
                colors = ButtonDefaults.textButtonColors(
                    contentColor = MaterialTheme.colorScheme.error
                )
            ) {
                Text("Удалить")
            }
        }
    }
}

private fun parseThreatLevel(value: String?): ThreatLevel? {
    if (value.isNullOrBlank()) return null
    return when (value.uppercase(Locale.getDefault())) {
        "SAFE" -> ThreatLevel.SAFE
        "SUSPICIOUS", "LOW", "MEDIUM" -> ThreatLevel.SUSPICIOUS
        "DANGEROUS", "HIGH", "CRITICAL" -> ThreatLevel.DANGEROUS
        else -> null
    }
}