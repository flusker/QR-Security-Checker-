@file:Suppress("UnsafeOptInUsageError")

package com.example.qrphishing

/**
 * Точки входа и экраны приложения на Compose.
 */

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.ImageDecoder
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.MediaStore
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Settings
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.navigation.NavController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import androidx.lifecycle.SavedStateHandle
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.common.InputImage
import androidx.camera.core.*
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import com.example.qrphishing.BuildConfig
import com.example.qrphishing.data.SecurityCheckRepository
import com.example.qrphishing.data.SecurityCheckResult
import com.example.qrphishing.data.CheckError
import com.example.qrphishing.data.NetworkMonitor
import com.example.qrphishing.data.ApiKeysManager
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import kotlinx.coroutines.flow.first

@OptIn(ExperimentalMaterial3Api::class)
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val navController = rememberNavController()

            val lightColors = lightColorScheme(
                primary = Color(0xFF1976D2),       // Синий — кнопки, акценты
                onPrimary = Color.White,           // Текст на кнопках

                background = Color(0xFFF7F9FC),    // Светлый фон приложения
                onBackground = Color(0xFF1A1A1A),  // Основной текст (тёмный)

                surface = Color.White,             // Поверхности (карточки, панели)
                onSurface = Color(0xFF1A1A1A),     // Текст на поверхностях

                secondary = Color(0xFF64B5F6),     // Второстепенные элементы (иконки, ссылки)
                onSecondary = Color.White,         // Текст на второстепенных элементах

                error = Color(0xFFD32F2F),         // Ошибки
                onError = Color.White              // Текст на ошибках
            )


            val darkColors = darkColorScheme(
                primary = Color.DarkGray,
                onPrimary = Color.White,
                background = Color.Black,
                onBackground = Color.White,
                surface = Color.Black,
                onSurface = Color.White
            )

            MaterialTheme(colorScheme = lightColors) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    val context = LocalContext.current
                    // Доступ к API-ключам
                    val apiKeysManager = remember { ApiKeysManager(context.applicationContext) }
                    
                    // Хранилище для переходов (URL + источник)
                    val navigationData = remember { mutableStateOf<Pair<String?, String?>?>(null) }
                    
                    // Счётчик изменений ключей
                    var apiKeysVersion by remember { mutableStateOf(0) }
                    
                    // Берём ключи из настроек, иначе из BuildConfig
                    // Перечитываем ключи при изменении apiKeysVersion
                    val savedVtKey = remember(apiKeysVersion) { apiKeysManager.getVirusTotalApiKey() }
                    val savedGsKey = remember(apiKeysVersion) { apiKeysManager.getGoogleSafeBrowsingApiKey() }
                    val virusTotalKey = if (savedVtKey.isNotBlank()) savedVtKey else BuildConfig.VIRUSTOTAL_API_KEY
                    val googleKey = if (savedGsKey.isNotBlank()) savedGsKey else BuildConfig.GOOGLE_SAFEBROWSING_API_KEY
                    
                    // Создаём репозиторий с ключами и пересоздаём при изменениях
                    val repository = remember(virusTotalKey, googleKey, apiKeysVersion) {
                        try {
                            SecurityCheckRepository(
                                context.applicationContext,
                                virusTotalKey,
                                googleKey
                            )
                        } catch (e: Exception) {
                            e.printStackTrace()
                            // Запасной вариант — без базы данных (только офлайн)
                            null
                        }
                    }
                    val networkMonitor = remember { 
                        try {
                            NetworkMonitor(context.applicationContext)
                        } catch (e: Exception) {
                            e.printStackTrace()
                            null
                        }
                    }
                    
                    if (repository == null || networkMonitor == null) {
                        // Показываем ошибку инициализации
                        Box(
                            modifier = Modifier.fillMaxSize(),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                "Ошибка инициализации приложения. Перезапустите приложение.",
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                    } else {
                        // Навигация по экранам приложения
                        NavHost(navController = navController, startDestination = "firstScreen") {
                            composable("firstScreen") { 
                                FirstScreen(navController, repository!!, navigationData, apiKeysManager) 
                            }
                            composable("settingsScreen") {
                                SettingsScreen(navController, apiKeysManager) {
                                    // Обновляем репозиторий при смене ключей
                                    apiKeysVersion++
                                }
                            }
                        composable("manualInputScreen") { ManualInputScreen(navController, navigationData) }
                        composable(
                            route = "displayScreen"
                        ) { backStackEntry ->
                            val navData = navigationData.value
                            val linkEncoded = navData?.first ?: ""
                            val source = navData?.second ?: ""
                            // Восстанавливаем символы и декодируем base64
                            val link = try {
                                if (linkEncoded.isNotBlank()) {
                                    // Восстанавливаем замененные символы
                                    val restored = linkEncoded
                                        .replace("_SLASH_", "/")
                                        .replace("_QUESTION_", "?")
                                        .replace("_AMPERSAND_", "&")
                                        .replace("_EQUALS_", "=")
                                        .replace("_PLUS_", "+")
                                    // Декодируем base64
                                    String(android.util.Base64.decode(restored.toByteArray(StandardCharsets.UTF_8), android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING))
                                } else ""
                            } catch (e: Exception) {
                                e.printStackTrace()
                                // Если не base64 — возвращаем как есть
                                linkEncoded
                            }
                            DisplayScreen(link, source, navController, navigationData)
                        }
                        composable(
                            route = "scanResultScreen"
                        ) { backStackEntry ->
                            // Берём данные из navigationData или SavedStateHandle
                            val navData = navigationData.value
                            val linkEncoded = navData?.first ?: (backStackEntry.savedStateHandle.get<String>("link") ?: "")
                            val source = navData?.second ?: backStackEntry.savedStateHandle.get<String>("source")
                            // Восстанавливаем символы и декодируем base64
                            val link = try {
                                if (linkEncoded.isNotBlank()) {
                                    // Восстанавливаем замененные символы
                                    val restored = linkEncoded
                                        .replace("_SLASH_", "/")
                                        .replace("_QUESTION_", "?")
                                        .replace("_AMPERSAND_", "&")
                                        .replace("_EQUALS_", "=")
                                        .replace("_PLUS_", "+")
                                    // Декодируем base64
                                    String(android.util.Base64.decode(restored.toByteArray(StandardCharsets.UTF_8), android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING))
                                } else ""
                            } catch (e: Exception) {
                                e.printStackTrace()
                                // Если не base64 — возвращаем как есть
                                linkEncoded
                            }
                            if (repository != null && networkMonitor != null) {
                                ScanResultScreen(link, source, navController, repository!!, networkMonitor!!)
                            } else {
                                Box(
                                    modifier = Modifier.fillMaxSize(),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        "Ошибка инициализации. Перезапустите приложение.",
                                        color = MaterialTheme.colorScheme.error
                                    )
                                }
                            }
                        }
                        composable("cameraScanScreen") { CameraScanScreen(navController, navigationData) }
                            composable("historyScreen") { 
                                HistoryScreen(navController, repository!!, navigationData) 
                            }
                        }
                    }
                }
            }
        }
    }
}

// Перевод уровней опасностей
fun threatLevelToRussian(level: ThreatLevel): String = when (level) {
    ThreatLevel.SAFE -> "Безопасно"
    ThreatLevel.SUSPICIOUS -> "Может быть опасно"
    ThreatLevel.DANGEROUS -> "Опасно"
}

fun levelColor(level: ThreatLevel): Color = when (level) {
    ThreatLevel.SAFE -> Color(0xFF2E7D32) // зелёный
    ThreatLevel.SUSPICIOUS -> Color(0xFFF9A825) // янтарный
    ThreatLevel.DANGEROUS -> Color(0xFFD32F2F) // красный
}


@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FirstScreen(navController: NavController, repository: SecurityCheckRepository, navigationData: MutableState<Pair<String?, String?>?>, apiKeysManager: ApiKeysManager) {
    val context = LocalContext.current

    val galleryLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
            if (uri != null) {
                try {
                    val image: InputImage = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        val source = ImageDecoder.createSource(context.contentResolver, uri)
                        InputImage.fromBitmap(ImageDecoder.decodeBitmap(source), 0)
                    } else {
                        @Suppress("DEPRECATION")
                        val bitmap = MediaStore.Images.Media.getBitmap(context.contentResolver, uri)
                        InputImage.fromBitmap(bitmap, 0)
                    }

                    val scanner = BarcodeScanning.getClient()
                    scanner.process(image)
                        .addOnSuccessListener { barcodes ->
                            if (barcodes.isNotEmpty()) {
                                val rawValue = barcodes.first().rawValue
                                if (!rawValue.isNullOrEmpty()) {
                                    val cleanLink = rawValue.trim().replace("\n", "").replace("\r", "")
                                    val base64Encoded = android.util.Base64.encodeToString(
                                        cleanLink.toByteArray(StandardCharsets.UTF_8),
                                        android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
                                    )
                                    val safeEncoded = base64Encoded
                                        .replace("/", "_SLASH_")
                                        .replace("?", "_QUESTION_")
                                        .replace("&", "_AMPERSAND_")
                                        .replace("=", "_EQUALS_")
                                        .replace("+", "_PLUS_")
                                    navigationData.value = safeEncoded to "gallery"
                                    navController.navigate("displayScreen")
                                } else {
                                    Toast.makeText(context, "QR-код не найден", Toast.LENGTH_SHORT).show()
                                }
                            } else {
                                Toast.makeText(context, "QR-код не найден", Toast.LENGTH_SHORT).show()
                            }
                        }
                        .addOnFailureListener {
                            Toast.makeText(context, "Ошибка при обработке", Toast.LENGTH_SHORT).show()
                        }
                } catch (e: Exception) {
                    Toast.makeText(context, "Ошибка загрузки изображения", Toast.LENGTH_SHORT).show()
                }
            }
        }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Bondarev2025 QR Security") },
                actions = {
                    IconButton(onClick = { navController.navigate("settingsScreen") }) {
                        Icon(
                            imageVector = Icons.Default.Settings,
                            contentDescription = "Настройки"
                        )
                    }
                }
            )
        }
    ) { paddingValues ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(MaterialTheme.colorScheme.background)
                .padding(paddingValues)
                .padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Button(
                onClick = { navController.navigate("cameraScanScreen") },
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary
                ),
                modifier = Modifier.fillMaxWidth()
            ) { Text("Сканировать QR через камеру") }

            Spacer(modifier = Modifier.height(16.dp))

            Button(
                onClick = { galleryLauncher.launch("image/*") },
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary
                ),
                modifier = Modifier.fillMaxWidth()
            ) { Text("Загрузить QR из картинки") }

            Spacer(modifier = Modifier.height(16.dp))

            Button(
                onClick = { navController.navigate("manualInputScreen") },
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary
                ),
                modifier = Modifier.fillMaxWidth()
            ) { Text("Ввести ссылку вручную") }
            
            Spacer(modifier = Modifier.height(16.dp))
            
            Button(
                onClick = { navController.navigate("historyScreen") },
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary
                ),
                modifier = Modifier.fillMaxWidth()
            ) { Text("История проверок") }
        }
    }
}

@Composable
fun ManualInputScreen(navController: NavController, navigationData: MutableState<Pair<String?, String?>?>) {
    var link by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .padding(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        OutlinedTextField(
            value = link,
            onValueChange = { link = it },
            placeholder = { Text("https://example.com") },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
            singleLine = true,
            colors = OutlinedTextFieldDefaults.colors(
                focusedTextColor = MaterialTheme.colorScheme.onSurface,
                unfocusedTextColor = MaterialTheme.colorScheme.onSurface,
                disabledTextColor = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f),
                cursorColor = MaterialTheme.colorScheme.primary,
                focusedPlaceholderColor = MaterialTheme.colorScheme.onSurfaceVariant,
                unfocusedPlaceholderColor = MaterialTheme.colorScheme.onSurfaceVariant,
                focusedBorderColor = MaterialTheme.colorScheme.primary,
                unfocusedBorderColor = MaterialTheme.colorScheme.outline,
                focusedContainerColor = MaterialTheme.colorScheme.surface,
                unfocusedContainerColor = MaterialTheme.colorScheme.surface,
                disabledContainerColor = MaterialTheme.colorScheme.surface
            ),
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(modifier = Modifier.height(16.dp))
        Button(
            onClick = {
                if (link.isNotBlank()) {
                    val cleanLink = link.trim().replace("\n", "").replace("\r", "")
                    val base64Encoded = android.util.Base64.encodeToString(
                        cleanLink.toByteArray(StandardCharsets.UTF_8),
                        android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
                    )
                    val safeEncoded = base64Encoded
                        .replace("/", "_SLASH_")
                        .replace("?", "_QUESTION_")
                        .replace("&", "_AMPERSAND_")
                        .replace("=", "_EQUALS_")
                        .replace("+", "_PLUS_")
                    navigationData.value = safeEncoded to "manual"
                    navController.navigate("displayScreen")
                }
            },
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary
            ),
            modifier = Modifier.fillMaxWidth()
        ) { Text("Подтвердить") }
    }
}

@Composable
fun DisplayScreen(link: String?, source: String?, navController: NavController, navigationData: MutableState<Pair<String?, String?>?>) {
    val title = when (source) {
        "manual" -> "Ссылка"
        "camera" -> "Сканированный QR"
        "gallery" -> "QR из картинки"
        else -> "Содержание QR-кода"
    }
    val isValidUrl = !link.isNullOrBlank() && UrlUtils.isValidUrl(link)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .padding(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Text("$title: ${link ?: "пусто"}", color = MaterialTheme.colorScheme.onBackground)
        Spacer(modifier = Modifier.height(16.dp))
        if (!link.isNullOrBlank() && isValidUrl) {
            Button(
                onClick = {
                    // Очищаем URL и кодируем в base64
                    val cleanLink = link.trim().replace("\n", "").replace("\r", "")
                    val base64Encoded = android.util.Base64.encodeToString(
                        cleanLink.toByteArray(StandardCharsets.UTF_8),
                        android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
                    )
                    // Заменяем все потенциально проблемные символы на безопасные
                    val safeEncoded = base64Encoded
                        .replace("/", "_SLASH_")
                        .replace("?", "_QUESTION_")
                        .replace("&", "_AMPERSAND_")
                        .replace("=", "_EQUALS_")
                        .replace("+", "_PLUS_")
                    // Используем глобальное состояние для передачи данных
                    navigationData.value = safeEncoded to (source ?: "")
                    navController.navigate("scanResultScreen")
                },
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary
                ),
                modifier = Modifier.fillMaxWidth()
            ) { Text("Проверить ссылку") }
        } else if (!link.isNullOrBlank()) {
            Text(
                "Это не ссылка. Содержимое отображено без проверки.",
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
fun ScanResultScreen(
    link: String?, 
    source: String?,
    navController: NavController,
    repository: SecurityCheckRepository,
    networkMonitor: NetworkMonitor
) {
    val context = LocalContext.current
    val decodedLink = remember(link) {
        link ?: ""
    }

    // Состояния проверки и диалог открытия ссылки
    var isRunning by remember { mutableStateOf(true) }
    var checkResult by remember { mutableStateOf<SecurityCheckResult?>(null) }
    var showOpenLinkDialog by remember { mutableStateOf(false) }
    var refreshNonce by remember { mutableStateOf(0) }
    var forceRefresh by remember { mutableStateOf(false) }
    
    // Мониторинг интернета
    var isOnline by remember { mutableStateOf(networkMonitor.isOnlineNow()) }
    LaunchedEffect(Unit) {
        try {
            networkMonitor.isOnline.collect { online ->
                isOnline = online
            }
        } catch (e: Exception) {
            e.printStackTrace()
            isOnline = false
        }
    }

    // Основной запуск проверки: локальная валидация + офлайн/онлайн проверки
    var errorMsg by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(decodedLink, refreshNonce) {
        if (decodedLink.isNotBlank()) {
            isRunning = true
            checkResult = null
            errorMsg = null
            val shouldForceRefresh = forceRefresh
            forceRefresh = false
            // Проверяем наличие API ключей (из настроек или BuildConfig)
            val apiKeysManager = ApiKeysManager(context)
            val vtKey = apiKeysManager.getVirusTotalApiKey().takeIf { it.isNotBlank() } 
                ?: BuildConfig.VIRUSTOTAL_API_KEY
            val gsKey = apiKeysManager.getGoogleSafeBrowsingApiKey().takeIf { it.isNotBlank() } 
                ?: BuildConfig.GOOGLE_SAFEBROWSING_API_KEY
            
            if (vtKey.isBlank() || gsKey.isBlank()) {
                checkResult = SecurityCheckResult(
                    result = null,
                    isFromCache = false,
                    cacheAge = null,
                    error = CheckError.ValidationError("API ключи не настроены. Перейдите в Настройки для их настройки.")
                )
                isRunning = false
                return@LaunchedEffect
            }
            
            try {
                repository.checkSecurity(decodedLink, source, forceRefresh = shouldForceRefresh).collect { result ->
                    checkResult = result
                    isRunning = false
                }
            } catch (e: Exception) {
                e.printStackTrace()
                // Пытаемся выполнить хотя бы офлайн проверку
                try {
                    val offlineResult = com.example.qrphishing.data.OfflineChecksEnhancer.enhancedLocalChecks(decodedLink)
                    val overall = offlineResult.map { it.level }.maxByOrNull { levelPriority(it) } ?: ThreatLevel.SAFE
                    checkResult = SecurityCheckResult(
                        result = SecurityResult(overall, offlineResult),
                        isFromCache = false,
                        cacheAge = null,
                        error = CheckError.UnknownError("Ошибка при проверке: ${e.message}. Выполнена только офлайн проверка.", e)
                    )
                } catch (e2: Exception) {
                    e2.printStackTrace()
                    checkResult = SecurityCheckResult(
                        result = null,
                        isFromCache = false,
                        cacheAge = null,
                        error = CheckError.UnknownError("Критическая ошибка: ${e.message}", e)
                    )
                }
                isRunning = false
            }
        } else {
            checkResult = SecurityCheckResult(
                result = null,
                isFromCache = false,
                cacheAge = null,
                error = CheckError.ValidationError("Ссылка пуста")
            )
            isRunning = false
        }
    }
    
    val result = checkResult?.result
    val overallLevel = result?.overall ?: ThreatLevel.SAFE
    val bgColor = levelColor(overallLevel).copy(alpha = 0.08f)

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(bgColor)
            .padding(12.dp)
    ) {
        Column(
            modifier = Modifier.fillMaxSize()
        ) {
            Text("Проверяем ссылку:", style = MaterialTheme.typography.titleMedium)
            Spacer(modifier = Modifier.height(8.dp))
            Text(decodedLink, style = MaterialTheme.typography.bodyMedium)
            Spacer(modifier = Modifier.height(8.dp))
            Button(
                onClick = {
                    forceRefresh = true
                    refreshNonce++
                },
                enabled = !isRunning,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.secondary,
                    contentColor = MaterialTheme.colorScheme.onSecondary
                ),
                modifier = Modifier.fillMaxWidth()
            ) { Text("Обновить проверку") }

            Spacer(modifier = Modifier.height(16.dp))

            if (isRunning) {
                CircularProgressIndicator()
                Spacer(modifier = Modifier.height(8.dp))
                Text("Проверка… (ожидание результатов от сервисов, это может занять несколько секунд)")
            }

            // Показываем информацию о кэше
            checkResult?.let { cr ->
                if (cr.isFromCache) {
                    Spacer(modifier = Modifier.height(8.dp))
                    val cacheAgeText = if (cr.cacheAge != null) {
                        val hours = cr.cacheAge / (60 * 60 * 1000)
                        if (hours < 1) "менее часа назад"
                        else "$hours ч. назад"
                    } else "из кэша"
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.secondaryContainer
                        )
                    ) {
                        Text(
                            "ℹ️ Результаты из кэша ($cacheAgeText)",
                            modifier = Modifier.padding(8.dp),
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
                
                // Показываем предупреждение об отсутствии интернета
                if (!isOnline && !cr.isFromCache) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer
                        )
                    ) {
                        Text(
                            "⚠️ Нет интернет-соединения. Выполнена только офлайн проверка.",
                            modifier = Modifier.padding(8.dp),
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }
            
            // Показываем ошибки
            checkResult?.error?.let { error ->
                Spacer(modifier = Modifier.height(8.dp))
                val errorMessage = when (error) {
                    is CheckError.NetworkError -> "🌐 Ошибка сети: ${error.message}"
                    is CheckError.ApiError -> "🔌 Ошибка API: ${error.message}"
                    is CheckError.ValidationError -> "❌ Ошибка валидации: ${error.message}"
                    is CheckError.UnknownError -> "⚠️ Ошибка: ${error.message}"
                }
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer
                    )
                ) {
                    Text(
                        errorMessage,
                        modifier = Modifier.padding(8.dp),
                        color = MaterialTheme.colorScheme.onErrorContainer
                    )
                }
            }
            
            // Показываем локальные ошибки (например, при попытке открыть ссылку)
            errorMsg?.let { msg ->
                Spacer(modifier = Modifier.height(8.dp))
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer
                    )
                ) {
                    Text(
                        msg,
                        modifier = Modifier.padding(8.dp),
                        color = MaterialTheme.colorScheme.onErrorContainer
                    )
                }
            }

            result?.let { r ->
                Spacer(modifier = Modifier.height(12.dp))
                val overallText = threatLevelToRussian(r.overall)
                Text("Общий уровень: $overallText", style = MaterialTheme.typography.titleMedium)
                Spacer(modifier = Modifier.height(8.dp))

                Column(
                    modifier = Modifier
                        .weight(1f)
                        .verticalScroll(rememberScrollState())
                ) {
                    val sorted = r.details.sortedWith(compareByDescending<CheckDetail> {
                        when (it.name) {
                            "VirusTotal" -> 2
                            "Google Safe Browsing" -> 1
                            else -> 0
                        }
                    }.thenByDescending { levelPriority(it.level) })

                    sorted.forEach { d ->
                        val cardColor = levelColor(d.level).copy(alpha = 0.12f)
                        Card(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 6.dp),
                            colors = CardDefaults.cardColors(containerColor = cardColor)
                        ) {
                            Column(modifier = Modifier.padding(8.dp)) {
                                Text("${d.name} — ${threatLevelToRussian(d.level)}", style = MaterialTheme.typography.titleSmall)
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(d.description.ifBlank { "Угроз не найдено" }, style = MaterialTheme.typography.bodySmall)

                                // Для VirusTotal — показать/скрыть детали
                                if (d.name == "VirusTotal") {
                                    val expanded = remember(d.name) { mutableStateOf(false) }
                                    Spacer(modifier = Modifier.height(6.dp))
                                    TextButton(onClick = { expanded.value = !expanded.value }) {
                                        Text(if (expanded.value) "Скрыть детали" else "Показать детали")
                                    }
                                    if (expanded.value) {
                                        Spacer(modifier = Modifier.height(6.dp))

                                        Text(
                                            "Результаты проверок",
                                            style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Bold),
                                            modifier = Modifier.padding(vertical = 4.dp)
                                        )

                                        d.details?.let { detailsText ->
                                            val lines = detailsText.split("\n").filter { it.isNotBlank() }

                                            Column(modifier = Modifier.fillMaxWidth()) {
                                                lines.forEachIndexed { idx, line ->
                                                    val parts = line.split("\t")
                                                    val engineName = parts.getOrNull(0) ?: ""
                                                    val categoryRus = parts.getOrNull(1) ?: ""
                                                    val resultText = parts.getOrNull(2) ?: ""

                                                    Row(
                                                        modifier = Modifier
                                                            .fillMaxWidth()
                                                            .padding(vertical = 6.dp),
                                                        verticalAlignment = Alignment.CenterVertically
                                                    ) {
                                                        Text(
                                                            text = engineName,
                                                            modifier = Modifier.weight(1f),
                                                            style = MaterialTheme.typography.bodySmall
                                                        )
                                                        Text(
                                                            text = categoryRus,
                                                            modifier = Modifier.weight(1f),
                                                            style = MaterialTheme.typography.bodySmall
                                                        )
                                                        Text(
                                                            text = resultText,
                                                            modifier = Modifier.weight(1f),
                                                            style = MaterialTheme.typography.bodySmall
                                                        )
                                                    }

                                                    if (idx < lines.size - 1) {
                                                        Divider(modifier = Modifier.fillMaxWidth())
                                                    }
                                                }
                                            }
                                        } ?: Text("Деталей нет", style = MaterialTheme.typography.bodySmall)
                                    }


                                }

                                // Сырой JSON не показываем по умолчанию
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))
                Button(
                    onClick = {
                        if (UrlUtils.isDangerousUrl(decodedLink)) {
                            errorMsg = "Ошибка: Невозможно открыть опасную ссылку (${Uri.parse(decodedLink).scheme})"
                        } else if (!UrlUtils.isValidUrl(decodedLink)) {
                            errorMsg = "Ошибка: Некорректный формат URL"
                        } else {
                            // Для безопасных ссылок - сразу переход
                            if (overallLevel == ThreatLevel.SAFE) {
                                try {
                                    val urlToOpen = UrlUtils.addHttpsIfMissing(decodedLink)
                                    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(urlToOpen))
                                    context.startActivity(intent)
                                } catch (e: Exception) {
                                    errorMsg = "Ошибка открытия ссылки: ${e.message}"
                                }
                            } else {
                                // Для остальных уровней - показываем диалог
                                showOpenLinkDialog = true
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.primary,
                        contentColor = MaterialTheme.colorScheme.onPrimary
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Перейти по ссылке") }
                
                // Диалог предупреждения перед переходом по ссылке
                if (showOpenLinkDialog) {
                    val isBlocked = overallLevel == ThreatLevel.DANGEROUS
                    
                    AlertDialog(
                        onDismissRequest = { showOpenLinkDialog = false },
                        title = { 
                            Text(
                                if (isBlocked) "⚠️ ВНИМАНИЕ: Вредоносная ссылка" 
                                else "⚠️ Предупреждение"
                            ) 
                        },
                        text = {
                            Column {
                                if (isBlocked) {
                                    Text(
                                        text = "🚫 Переход по этой ссылке ЗАБЛОКИРОВАН",
                                        color = MaterialTheme.colorScheme.error,
                                        style = MaterialTheme.typography.bodyLarge.copy(fontWeight = FontWeight.Bold)
                                    )
                                    Spacer(modifier = Modifier.height(12.dp))
                                    Text(
                                        text = "Ссылка имеет ${threatLevelToRussian(overallLevel)} и может быть вредоносной.",
                                        style = MaterialTheme.typography.bodyMedium
                                    )
                                    Spacer(modifier = Modifier.height(8.dp))
                                    Text(
                                        text = "Рекомендуется не переходить по этой ссылке.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                } else {
                                    Text(
                                        text = "Ссылка имеет уровень риска: ${threatLevelToRussian(overallLevel)}",
                                        color = MaterialTheme.colorScheme.error,
                                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Bold)
                                    )
                                    Spacer(modifier = Modifier.height(8.dp))
                                    Text(
                                        text = "Вы уверены, что хотите перейти по ссылке?",
                                        style = MaterialTheme.typography.bodyMedium
                                    )
                                }
                                Spacer(modifier = Modifier.height(12.dp))
                                Text(
                                    text = decodedLink,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        },
                        confirmButton = {
                            // Для заблокированных ссылок кнопка "Перейти" не показывается
                            if (!isBlocked) {
                                TextButton(
                                    onClick = {
                                        showOpenLinkDialog = false
                                        try {
                                            val urlToOpen = UrlUtils.addHttpsIfMissing(decodedLink)
                                            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(urlToOpen))
                                            context.startActivity(intent)
                                        } catch (e: Exception) {
                                            errorMsg = "Ошибка открытия ссылки: ${e.message}"
                                        }
                                    }
                                ) {
                                    Text("Перейти")
                                }
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { showOpenLinkDialog = false }) {
                                Text(if (isBlocked) "Закрыть" else "Отмена")
                            }
                        }
                    )
                }
            }
        }
    }
}

@Composable
fun CameraScanScreen(navController: NavController, navigationData: MutableState<Pair<String?, String?>?>) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var scannedLink by remember { mutableStateOf<String?>(null) }

    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                    PackageManager.PERMISSION_GRANTED
        )
    }

    val cameraExecutor: ExecutorService = remember { Executors.newSingleThreadExecutor() }

    // Освобождаем ресурсы камеры при выходе из экрана
    DisposableEffect(Unit) {
        onDispose {
            cameraExecutor.shutdown()
            try {
                if (!cameraExecutor.awaitTermination(3, java.util.concurrent.TimeUnit.SECONDS)) {
                    cameraExecutor.shutdownNow()
                }
            } catch (e: InterruptedException) {
                cameraExecutor.shutdownNow()
            }
        }
    }

    val cameraPermissionLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            hasCameraPermission = granted
        }

    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
    ) {
        if (hasCameraPermission && scannedLink == null) {
            AndroidView(
                factory = { ctx ->
                    @OptIn(androidx.camera.core.ExperimentalGetImage::class)
                    val previewView = PreviewView(ctx)

                    val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
                    cameraProviderFuture.addListener({
                        val cameraProvider = cameraProviderFuture.get()
                        val preview = Preview.Builder().build().also {
                            it.setSurfaceProvider(previewView.surfaceProvider)
                        }

                        val barcodeScanner = BarcodeScanning.getClient()
                        val imageAnalysis = ImageAnalysis.Builder()
                            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                            .build()

                        imageAnalysis.setAnalyzer(cameraExecutor) { imageProxy ->
                            try {
                                @Suppress("UnsafeOptInUsageError")
                                val mediaImage = imageProxy.image
                                if (mediaImage != null) {
                                    val inputImage =
                                        InputImage.fromMediaImage(
                                            mediaImage,
                                            imageProxy.imageInfo.rotationDegrees
                                        )
                                    barcodeScanner.process(inputImage)
                                        .addOnSuccessListener { barcodes ->
                                            for (barcode in barcodes) {
                                                val rawValue = barcode.rawValue
                                                if (!rawValue.isNullOrEmpty()) {
                                                    scannedLink = rawValue
                                                    break
                                                }
                                            }
                                        }
                                        .addOnFailureListener { }
                                        .addOnCompleteListener { imageProxy.close() }
                                } else {
                                    imageProxy.close()
                                }
                            } catch (e: Exception) {
                                imageProxy.close()
                            }
                        }

                        val cameraSelector = CameraSelector.DEFAULT_BACK_CAMERA
                        try {
                            cameraProvider.unbindAll()
                            cameraProvider.bindToLifecycle(
                                lifecycleOwner,
                                cameraSelector,
                                preview,
                                imageAnalysis
                            )
                        } catch (e: Exception) {
                            e.printStackTrace()
                        }

                    }, ContextCompat.getMainExecutor(ctx))

                    previewView
                },
                modifier = Modifier.fillMaxSize()
            )
        }

        scannedLink?.let { link ->
            val cleanLink = link.trim().replace("\n", "").replace("\r", "")
            val base64Encoded = android.util.Base64.encodeToString(
                cleanLink.toByteArray(StandardCharsets.UTF_8),
                android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP
            )
            val safeEncoded = base64Encoded
                .replace("/", "_SLASH_")
                .replace("?", "_QUESTION_")
                .replace("&", "_AMPERSAND_")
                .replace("=", "_EQUALS_")
                .replace("+", "_PLUS_")
            LaunchedEffect(link) {
                navigationData.value = safeEncoded to "camera"
                navController.navigate("displayScreen") {
                    popUpTo("cameraScanScreen") { inclusive = true }
                }
            }
        }
    }
}

@Composable
fun SettingsScreen(navController: NavController, apiKeysManager: ApiKeysManager, onKeysChanged: () -> Unit = {}) {
    val context = LocalContext.current
    var virusTotalKey by remember { mutableStateOf(apiKeysManager.getVirusTotalApiKey()) }
    var googleKey by remember { mutableStateOf(apiKeysManager.getGoogleSafeBrowsingApiKey()) }
    var showInstructions by remember { mutableStateOf(false) }
    var showSaveSuccess by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // Заголовок
        Text(
            text = "Настройки API ключей",
            style = MaterialTheme.typography.headlineMedium,
            modifier = Modifier.padding(bottom = 24.dp)
        )

        // Поле для VirusTotal API ключа
        OutlinedTextField(
            value = virusTotalKey,
            onValueChange = { virusTotalKey = it },
            label = { Text("VirusTotal API ключ") },
            placeholder = { Text("Введите ваш VirusTotal API ключ") },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 16.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedTextColor = MaterialTheme.colorScheme.onSurface,
                unfocusedTextColor = MaterialTheme.colorScheme.onSurface,
                focusedBorderColor = MaterialTheme.colorScheme.primary,
                unfocusedBorderColor = MaterialTheme.colorScheme.outline
            )
        )

        // Поле для Google Safe Browsing API ключа
        OutlinedTextField(
            value = googleKey,
            onValueChange = { googleKey = it },
            label = { Text("Google Safe Browsing API ключ") },
            placeholder = { Text("Введите ваш Google Safe Browsing API ключ") },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 16.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedTextColor = MaterialTheme.colorScheme.onSurface,
                unfocusedTextColor = MaterialTheme.colorScheme.onSurface,
                focusedBorderColor = MaterialTheme.colorScheme.primary,
                unfocusedBorderColor = MaterialTheme.colorScheme.outline
            )
        )

        // Кнопка сохранения
        Button(
            onClick = {
                apiKeysManager.saveVirusTotalApiKey(virusTotalKey)
                apiKeysManager.saveGoogleSafeBrowsingApiKey(googleKey)
                showSaveSuccess = true
                onKeysChanged()
                Toast.makeText(context, "Ключи сохранены!", Toast.LENGTH_SHORT).show()
            },
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 16.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary
            )
        ) {
            Text("Сохранить")
        }

        // Кнопка "Как получить ключи?"
        Button(
            onClick = { showInstructions = true },
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 16.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.secondary,
                contentColor = MaterialTheme.colorScheme.onSecondary
            )
        ) {
            Text("Как получить ключи?")
        }

        // Кнопка "Назад"
        Button(
            onClick = { navController.popBackStack() },
            modifier = Modifier.fillMaxWidth(),
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                contentColor = MaterialTheme.colorScheme.onSurfaceVariant
            )
        ) {
            Text("Назад")
        }

        // Диалог с инструкцией
        if (showInstructions) {
            AlertDialog(
                onDismissRequest = { showInstructions = false },
                title = { Text("Как получить API ключи") },
                text = {
                    Column(
                        modifier = Modifier.verticalScroll(rememberScrollState())
                    ) {
                        Text(
                            text = "VirusTotal API ключ:",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(bottom = 8.dp)
                        )
                        Text(
                            text = "1. Зарегистрируйтесь на сайте VirusTotal",
                            modifier = Modifier.padding(bottom = 4.dp)
                        )
                        Text(
                            text = "2. Перейдите в настройки профиля",
                            modifier = Modifier.padding(bottom = 4.dp)
                        )
                        Text(
                            text = "3. Скопируйте ваш API ключ",
                            modifier = Modifier.padding(bottom = 16.dp)
                        )
                        TextButton(
                            onClick = {
                                try {
                                    val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://www.virustotal.com/gui/join-us"))
                                    context.startActivity(intent)
                                } catch (e: Exception) {
                                    Toast.makeText(context, "Не удалось открыть ссылку", Toast.LENGTH_SHORT).show()
                                }
                            },
                            modifier = Modifier.padding(bottom = 16.dp)
                        ) {
                            Text(
                                text = "Открыть: https://www.virustotal.com/gui/join-us",
                                color = MaterialTheme.colorScheme.primary
                            )
                        }

                        Divider(modifier = Modifier.padding(vertical = 8.dp))

                        Text(
                            text = "Google Safe Browsing API ключ:",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(bottom = 8.dp)
                        )
                        Text(
                            text = "1. Перейдите в Google Cloud Console",
                            modifier = Modifier.padding(bottom = 4.dp)
                        )
                        Text(
                            text = "2. Создайте новый проект или выберите существующий",
                            modifier = Modifier.padding(bottom = 4.dp)
                        )
                        Text(
                            text = "3. Включите API \"Safe Browsing API\"",
                            modifier = Modifier.padding(bottom = 4.dp)
                        )
                        Text(
                            text = "4. Перейдите в \"Credentials\" и создайте новый API ключ",
                            modifier = Modifier.padding(bottom = 4.dp)
                        )
                        Text(
                            text = "5. Скопируйте ключ",
                            modifier = Modifier.padding(bottom = 16.dp)
                        )
                        TextButton(
                            onClick = {
                                try {
                                    val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://console.cloud.google.com/apis/credentials"))
                                    context.startActivity(intent)
                                } catch (e: Exception) {
                                    Toast.makeText(context, "Не удалось открыть ссылку", Toast.LENGTH_SHORT).show()
                                }
                            }
                        ) {
                            Text(
                                text = "Открыть: https://console.cloud.google.com/apis/credentials",
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
                },
                confirmButton = {
                    TextButton(onClick = { showInstructions = false }) {
                        Text("Понятно")
                    }
                }
            )
        }
    }
}
