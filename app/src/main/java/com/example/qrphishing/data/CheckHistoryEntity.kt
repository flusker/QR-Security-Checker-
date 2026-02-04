package com.example.qrphishing.data

/**
 * Сущность истории проверок для Room.
 */

import androidx.room.Entity
import androidx.room.PrimaryKey
import androidx.room.TypeConverters
import com.example.qrphishing.SecurityResult
import com.google.gson.Gson

/**
 * Entity для хранения истории проверок в Room Database
 */
@Entity(tableName = "check_history")
@TypeConverters(SecurityResultConverters::class)
data class CheckHistoryEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0,
    val url: String,
    val timestamp: Long = System.currentTimeMillis(),
    val overallThreatLevel: String, // Уровень угрозы в виде строки
    val securityResultJson: String, // JSON-представление SecurityResult
    val source: String? = null // источник: "camera", "gallery", "manual"
)

/**
 * Конвертеры для Room
 * Room требует, чтобы конвертеры были классами с пустым конструктором
 */
class SecurityResultConverters {
    companion object {
        private val gson = Gson()
    }
    
    @androidx.room.TypeConverter
    fun fromSecurityResult(value: SecurityResult): String {
        return gson.toJson(value)
    }
    
    @androidx.room.TypeConverter
    fun toSecurityResult(value: String): SecurityResult {
        return gson.fromJson(value, SecurityResult::class.java)
    }
}

