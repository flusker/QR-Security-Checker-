package com.example.qrphishing.data

/**
 * Репозиторий проверок: кэш, история и запуск проверок.
 */

import android.content.Context
import com.example.qrphishing.QrSecurityChecker
import com.example.qrphishing.SecurityResult
import com.example.qrphishing.ThreatLevel
import com.example.qrphishing.levelPriority
import com.google.gson.Gson
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow

/**
 * Repository для управления проверками безопасности с кэшированием
 */
class SecurityCheckRepository(
    private val context: Context,
    private val virusTotalApiKey: String,
    private val googleApiKey: String
) {
    private val database = try {
        AppDatabase.getDatabase(context)
    } catch (e: Exception) {
        e.printStackTrace()
        throw RuntimeException("Не удалось инициализировать базу данных: ${e.message}", e)
    }
    private val historyDao = database.checkHistoryDao()
    private val networkMonitor = try {
        NetworkMonitor(context)
    } catch (e: Exception) {
        e.printStackTrace()
        throw RuntimeException("Не удалось инициализировать NetworkMonitor: ${e.message}", e)
    }
    private val securityChecker = QrSecurityChecker(context, virusTotalApiKey, googleApiKey)
    private val gson = Gson()
    
    companion object {
        // Кэш действителен 24 часа
        private const val CACHE_VALIDITY_MS = 24 * 60 * 60 * 1000L
    }
    
    /**
     * Выполняет проверку безопасности URL с использованием кэша
     */
    suspend fun checkSecurity(
        url: String,
        source: String? = null,
        forceRefresh: Boolean = false
    ): Flow<SecurityCheckResult> = flow {
        try {
            // Проверяем интернет
            val isOnline = try {
                networkMonitor.isOnlineNow()
            } catch (e: Exception) {
                e.printStackTrace()
                false // Если ошибка проверки сети, считаем что интернета нет
            }
            
            if (!isOnline) {
                if (!forceRefresh) {
                // Пытаемся получить из кэша
                val cached = try {
                    historyDao.getLatestByUrl(url)
                } catch (e: Exception) {
                    e.printStackTrace()
                    null // Если ошибка чтения из БД, продолжаем без кэша
                }
                if (cached != null) {
                    try {
                        val cacheAge = System.currentTimeMillis() - cached.timestamp
                        val result = gson.fromJson(cached.securityResultJson, SecurityResult::class.java)
                        emit(SecurityCheckResult(
                            result = result,
                            isFromCache = true,
                            cacheAge = cacheAge,
                            error = null
                        ))
                        return@flow
                    } catch (e: Exception) {
                        e.printStackTrace()
                        // Если ошибка парсинга, продолжаем с офлайн проверкой
                    }
                }
                }
                // Нет интернета (или принудительное обновление) — выполняем только офлайн проверки
                val offlineResult = performOfflineCheck(url)
                emit(SecurityCheckResult(
                    result = offlineResult,
                    isFromCache = false,
                    cacheAge = null,
                    error = CheckError.NetworkError(
                        if (forceRefresh) "Нет интернет-соединения. Обновление невозможно, выполнена офлайн проверка."
                        else "Нет интернет-соединения. Выполнена только офлайн проверка."
                    )
                ))
                return@flow
            }
            
            // Есть интернет - проверяем кэш
            val cached = try {
                historyDao.getLatestByUrl(url)
            } catch (e: Exception) {
                e.printStackTrace()
                null // Если ошибка чтения из БД, продолжаем без кэша
            }
            if (cached != null && !forceRefresh) {
                val cacheAge = System.currentTimeMillis() - cached.timestamp
                if (cacheAge < CACHE_VALIDITY_MS) {
                    // Кэш еще действителен
                    try {
                        val result = gson.fromJson(cached.securityResultJson, SecurityResult::class.java)
                        emit(SecurityCheckResult(
                            result = result,
                            isFromCache = true,
                            cacheAge = cacheAge,
                            error = null
                        ))
                        return@flow
                    } catch (e: Exception) {
                        e.printStackTrace()
                        // Если ошибка парсинга JSON, продолжаем с новой проверкой
                    }
                }
            }
            
            // Выполняем полную проверку
            try {
                val result = securityChecker.runFullCheck(url)
                
                // Сохраняем в историю
                try {
                    val historyEntity = CheckHistoryEntity(
                        url = url,
                        timestamp = System.currentTimeMillis(),
                        overallThreatLevel = result.overall.name,
                        securityResultJson = gson.toJson(result),
                        source = source
                    )
                    historyDao.insert(historyEntity)
                } catch (e: Exception) {
                    e.printStackTrace()
                    // Если ошибка сохранения в БД, продолжаем без сохранения
                }
                
                emit(SecurityCheckResult(
                    result = result,
                    isFromCache = false,
                    cacheAge = null,
                    error = null
                ))
            } catch (e: Exception) {
                e.printStackTrace()
                // Ошибка при проверке - пытаемся вернуть кэш или офлайн результат
                val cached = try {
                    historyDao.getLatestByUrl(url)
                } catch (e2: Exception) {
                    e2.printStackTrace()
                    null
                }
                if (cached != null) {
                    try {
                        val cacheAge = System.currentTimeMillis() - cached.timestamp
                        val result = gson.fromJson(cached.securityResultJson, SecurityResult::class.java)
                        emit(SecurityCheckResult(
                            result = result,
                            isFromCache = true,
                            cacheAge = cacheAge,
                            error = CheckError.ApiError("Ошибка API: ${e.message}. Показаны кэшированные результаты.")
                        ))
                    } catch (e2: Exception) {
                        e2.printStackTrace()
                        // Если ошибка парсинга кэша, выполняем офлайн проверку
                        val offlineResult = performOfflineCheck(url)
                        emit(SecurityCheckResult(
                            result = offlineResult,
                            isFromCache = false,
                            cacheAge = null,
                            error = CheckError.ApiError("Ошибка API: ${e.message}. Выполнена только офлайн проверка.")
                        ))
                    }
                } else {
                    // Выполняем офлайн проверку
                    val offlineResult = performOfflineCheck(url)
                    emit(SecurityCheckResult(
                        result = offlineResult,
                        isFromCache = false,
                        cacheAge = null,
                        error = CheckError.ApiError("Ошибка API: ${e.message}. Выполнена только офлайн проверка.")
                    ))
                }
            }
        } catch (e: Exception) {
            e.printStackTrace()
            // Критическая ошибка - выполняем только офлайн проверку
            val offlineResult = performOfflineCheck(url)
            emit(SecurityCheckResult(
                result = offlineResult,
                isFromCache = false,
                cacheAge = null,
                error = CheckError.UnknownError("Критическая ошибка: ${e.message}", e)
            ))
        }
    }
    
    /**
     * Выполняет только офлайн проверки
     */
    private suspend fun performOfflineCheck(url: String): SecurityResult {
        val details = OfflineChecksEnhancer.enhancedLocalChecks(url)
        val overall = details.map { it.level }.maxByOrNull { levelPriority(it) } ?: ThreatLevel.SAFE
        
        return SecurityResult(overall, details)
    }
    
    /**
     * Получает историю проверок
     */
    fun getHistory(): Flow<List<CheckHistoryEntity>> {
        return historyDao.getAllHistory()
    }
    
    /**
     * Поиск в истории
     */
    fun searchHistory(query: String): Flow<List<CheckHistoryEntity>> {
        return historyDao.searchHistory(query)
    }
    
    /**
     * Удаляет запись из истории
     */
    suspend fun deleteHistory(id: Long) {
        historyDao.deleteById(id)
    }
    
    /**
     * Очищает старые записи (старше 30 дней)
     */
    suspend fun cleanOldHistory() {
        val thirtyDaysAgo = System.currentTimeMillis() - (30L * 24 * 60 * 60 * 1000)
        historyDao.deleteOldEntries(thirtyDaysAgo)
    }
    
    /**
     * Получает последнюю проверку для URL
     */
    suspend fun getLatestCheck(url: String): CheckHistoryEntity? {
        return historyDao.getLatestByUrl(url)
    }
}

