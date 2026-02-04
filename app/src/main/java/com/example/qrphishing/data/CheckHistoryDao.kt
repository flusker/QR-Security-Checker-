package com.example.qrphishing.data

/**
 * DAO для истории проверок.
 */

import androidx.room.*
import kotlinx.coroutines.flow.Flow

/**
 * DAO для работы с историей проверок
 */
@Dao
interface CheckHistoryDao {
    
    @Query("SELECT * FROM check_history ORDER BY timestamp DESC")
    fun getAllHistory(): Flow<List<CheckHistoryEntity>>
    
    @Query("SELECT * FROM check_history WHERE url = :url ORDER BY timestamp DESC LIMIT 1")
    suspend fun getLatestByUrl(url: String): CheckHistoryEntity?
    
    @Query("SELECT * FROM check_history WHERE url = :url ORDER BY timestamp DESC LIMIT 1")
    fun getLatestByUrlFlow(url: String): Flow<CheckHistoryEntity?>
    
    @Query("SELECT * FROM check_history WHERE timestamp > :since ORDER BY timestamp DESC")
    suspend fun getRecentHistory(since: Long): List<CheckHistoryEntity>
    
    @Query("SELECT * FROM check_history WHERE url LIKE '%' || :query || '%' ORDER BY timestamp DESC")
    fun searchHistory(query: String): Flow<List<CheckHistoryEntity>>
    
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(history: CheckHistoryEntity): Long
    
    @Delete
    suspend fun delete(history: CheckHistoryEntity)
    
    @Query("DELETE FROM check_history WHERE id = :id")
    suspend fun deleteById(id: Long)
    
    @Query("DELETE FROM check_history WHERE timestamp < :beforeTimestamp")
    suspend fun deleteOldEntries(beforeTimestamp: Long)
    
    @Query("SELECT COUNT(*) FROM check_history")
    suspend fun getCount(): Int
    
    @Query("SELECT * FROM check_history ORDER BY timestamp DESC LIMIT :limit")
    suspend fun getRecent(limit: Int): List<CheckHistoryEntity>
}

