    package com.example.qrphishing

/**
 * Утилиты для нормализации и проверки URL.
 */

    import android.net.Uri

    /**
    * Утилиты для работы с URL: нормализация и проверки.
    */
    object UrlUtils {
        /**
        * Добавляет https:// если протокол отсутствует.
        */
        fun addHttpsIfMissing(url: String): String {
            if (url.isBlank()) return url
            return if (url.startsWith("http://", true) || url.startsWith("https://", true)) {
                url
            } else {
                "https://$url"
            }
        }

        /**
        * Быстрая проверка на опасные схемы, которые нельзя открывать намеренно.
        */
        fun isDangerousUrl(url: String): Boolean {
            val lowerUrl = url.lowercase().trim()
            val dangerousSchemes = listOf(
                "javascript:", "data:", "vbscript:", "file:", "about:",
                "intent:", "sms:", "tel:", "mailto:", "market:"
            )
            return dangerousSchemes.any { lowerUrl.startsWith(it) }
        }

        /**
        * Проверяет валидность URL.
        * Поддерживает строки без протокола (пример: vk.com).
        */
        fun isValidUrl(url: String): Boolean {
            if (url.isBlank()) return false

            return try {
                val normalized = addHttpsIfMissing(url)
                val uri = Uri.parse(normalized)
                uri.scheme != null && uri.host != null && uri.host!!.contains(".")
            } catch (e: Exception) {
                false
            }
        }
    }

