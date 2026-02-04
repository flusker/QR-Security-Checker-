package com.example.qrphishing.data

/**
 * Хранилище API-ключей в SharedPreferences.
 */

import android.content.Context
import android.content.SharedPreferences

/**
 * Менеджер для хранения и получения API-ключей из SharedPreferences
 */
class ApiKeysManager(context: Context) {
    private val prefs: SharedPreferences = context.getSharedPreferences(
        PREFS_NAME,
        Context.MODE_PRIVATE
    )

    companion object {
        private const val PREFS_NAME = "qr_phishing_prefs"
        private const val KEY_VIRUSTOTAL_API_KEY = "virustotal_api_key"
        private const val KEY_GOOGLE_SAFEBROWSING_API_KEY = "google_safebrowsing_api_key"
    }

    /**
     * Сохраняет VirusTotal API ключ
     */
    fun saveVirusTotalApiKey(key: String) {
        prefs.edit().putString(KEY_VIRUSTOTAL_API_KEY, key.trim()).apply()
    }

    /**
     * Сохраняет Google Safe Browsing API ключ
     */
    fun saveGoogleSafeBrowsingApiKey(key: String) {
        prefs.edit().putString(KEY_GOOGLE_SAFEBROWSING_API_KEY, key.trim()).apply()
    }

    /**
     * Получает VirusTotal API ключ (или пустую строку, если не установлен)
     */
    fun getVirusTotalApiKey(): String {
        return prefs.getString(KEY_VIRUSTOTAL_API_KEY, "") ?: ""
    }

    /**
     * Получает Google Safe Browsing API ключ (или пустую строку, если не установлен)
     */
    fun getGoogleSafeBrowsingApiKey(): String {
        return prefs.getString(KEY_GOOGLE_SAFEBROWSING_API_KEY, "") ?: ""
    }

    /**
     * Проверяет, установлены ли оба API ключа
     */
    fun areKeysConfigured(): Boolean {
        return getVirusTotalApiKey().isNotBlank() && getGoogleSafeBrowsingApiKey().isNotBlank()
    }

    /**
     * Очищает сохранённые API ключи
     */
    fun clearKeys() {
        prefs.edit()
            .remove(KEY_VIRUSTOTAL_API_KEY)
            .remove(KEY_GOOGLE_SAFEBROWSING_API_KEY)
            .apply()
    }
}

