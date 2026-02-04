package com.example.qrphishing.data

/**
 * Общие классы результатов проверок и ошибок.
 */

import com.example.qrphishing.SecurityResult

/**
 * Обёртка для представления результатов операций
 */
sealed class Result<out T> {
    data class Success<out T>(val data: T) : Result<T>()
    data class Error(val message: String, val exception: Throwable? = null) : Result<Nothing>()
    object Loading : Result<Nothing>()
}

/**
 * Типы ошибок для более детальной обработки
 */
sealed class CheckError {
    data class NetworkError(val message: String) : CheckError()
    data class ApiError(val message: String, val code: Int? = null) : CheckError()
    data class ValidationError(val message: String) : CheckError()
    data class UnknownError(val message: String, val exception: Throwable? = null) : CheckError()
}

/**
 * Результат проверки безопасности с дополнительной информацией
 */
data class SecurityCheckResult(
    val result: SecurityResult?,
    val isFromCache: Boolean = false,
    val cacheAge: Long? = null, // в миллисекундах
    val error: CheckError? = null
)

