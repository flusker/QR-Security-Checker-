package com.example.qrphishing

/**
 * Основная логика проверки URL: сетевые проверки, локальные эвристики и агрегация результата.
 */

import com.google.gson.JsonObject
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.logging.HttpLoggingInterceptor
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.*
import java.util.concurrent.TimeUnit
import android.util.Base64
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import java.net.UnknownHostException
import java.net.ConnectException
import java.io.IOException
import java.net.IDN
import java.net.URI
import com.example.qrphishing.BuildConfig

// ---------- Модели ----------
enum class ThreatLevel { SAFE, SUSPICIOUS, DANGEROUS }

data class CheckDetail(
    val name: String,
    val description: String,
    val level: ThreatLevel,
    val details: String? = null,
    val rawJson: String? = null
)

data class SecurityResult(
    val overall: ThreatLevel,
    val details: List<CheckDetail>
)

// ---------- API интерфейсы ----------
interface VirusTotalApi {
    @FormUrlEncoded
    @POST("urls")
    suspend fun postUrl(@Field("url") url: String): Response<JsonObject>

    @GET("analyses/{id}")
    suspend fun getAnalysis(@Path("id") analysisId: String): Response<JsonObject>

    @GET("urls/{id}")
    suspend fun getUrlObject(@Path("id") id: String): Response<JsonObject>
}

interface GoogleSafeBrowsingApi {
    @POST("v4/threatMatches:find")
    suspend fun findMatches(@Query("key") apiKey: String, @Body body: JsonObject): Response<JsonObject>
}

data class EngineVerdict(val engine: String, val category: String, val result: String)

data class VirusTotalResult(
    val engines: List<EngineVerdict>,
    val rawJson: String?,
    val isPending: Boolean = false
)

data class HttpsCheckResult(
    val supportsHttps: Boolean,
    val httpsValid: Boolean,
    val redirectedToHttps: Boolean,
    val finalUrl: String?,
    val error: String?
)

private data class RedirectResult(
    val finalUrl: String,
    val hops: Int,
    val chain: List<String>,
    val error: String?,
    val usedShortener: Boolean
)

// Вспомогательная модель для сортировки и отображения
private data class EngineDisplayRow(
    val engine: String,
    val detected: Boolean,
    val categoryRus: String,
    val threatTypeRus: String // может быть пустым
)

// ---------- QrSecurityChecker ----------
class QrSecurityChecker(
    private val context: Context?,
    private val virusTotalApiKey: String,
    private val googleApiKey: String
) {
    private val vtApi: VirusTotalApi by lazy { createVirusTotalApi() }
    private val gsApi: GoogleSafeBrowsingApi by lazy { createGoogleSafeBrowsingApi() }
    private val shortenerHosts = setOf(
        "bit.ly", "tinyurl.com", "cutt.ly", "t.co", "is.gd", "rebrand.ly",
        "short.link", "ow.ly", "goo.gl", "buff.ly", "bit.do", "shorte.st",
        "adf.ly", "tiny.cc", "v.gd", "q.gs", "yourls.org",
        "clck.ru", "vk.cc", "inlnk.ru", "yagla.tv"
    )

    private fun createVirusTotalApi(): VirusTotalApi {
        val clientBuilder = OkHttpClient.Builder()
            .addInterceptor(Interceptor { chain ->
                val req = chain.request().newBuilder()
                    .addHeader("x-apikey", virusTotalApiKey)
                    .build()
                chain.proceed(req)
            })
            .connectTimeout(30, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
        
        // Логирование только в режиме отладки
        if (BuildConfig.DEBUG) {
            val logging = HttpLoggingInterceptor().apply { 
                level = HttpLoggingInterceptor.Level.BASIC 
            }
            clientBuilder.addInterceptor(logging)
        }
        
        val client = clientBuilder.build()

        return Retrofit.Builder()
            .baseUrl("https://www.virustotal.com/api/v3/")
            .client(client)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(VirusTotalApi::class.java)
    }

    private fun createGoogleSafeBrowsingApi(): GoogleSafeBrowsingApi {
        val clientBuilder = OkHttpClient.Builder()
            .connectTimeout(30, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
        
        // Логирование только в режиме отладки
        if (BuildConfig.DEBUG) {
            val logging = HttpLoggingInterceptor().apply { 
                level = HttpLoggingInterceptor.Level.BASIC 
            }
            clientBuilder.addInterceptor(logging)
        }
        
        val client = clientBuilder.build()

        return Retrofit.Builder()
            .baseUrl("https://safebrowsing.googleapis.com/")
            .client(client)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(GoogleSafeBrowsingApi::class.java)
    }

    // Конвертация IDN‑доменов в Punycode для VirusTotal.
    private fun convertUrlToPunycode(url: String): String {
        return try {
            // Используем java.net.URI для правильной обработки URL
            val uri = java.net.URI(url)
            val host = uri.host
            if (host != null && host.contains(".")) {
                // Конвертируем домен в Punycode
                val punycodeHost = IDN.toASCII(host)
                
                // Если домен не изменился, значит он уже в ASCII или не содержит IDN символов
                if (punycodeHost == host) {
                    return url
                }
                
                // Собираем URL обратно с использованием java.net.URI
                val newUri = java.net.URI(
                    uri.scheme,
                    uri.userInfo,
                    punycodeHost,
                    uri.port,
                    uri.path,
                    uri.query,
                    uri.fragment
                )
                
                newUri.toString()
            } else {
                url
            }
        } catch (e: Exception) {
            // Если не удалось разобрать URL, возвращаем как есть
            url
        }
    }
    
    // VirusTotal: отправка URL, ожидание анализа и получение результата.
    suspend fun checkVirusTotal(url: String): VirusTotalResult = withContext(Dispatchers.IO) {
        try {
            // Конвертируем URL в Punycode для поддержки кириллических доменов
            val normalizedUrl = convertUrlToPunycode(url)
            val postResp = vtApi.postUrl(normalizedUrl)
            if (!postResp.isSuccessful) {
                return@withContext VirusTotalResult(emptyList(), "VT submit failed: ${postResp.code()}")
            }
            val postBody = postResp.body()
            val analysisId = postBody?.getAsJsonObject("data")?.get("id")?.asString
                ?: return@withContext VirusTotalResult(emptyList(), postBody?.toString())

            // Короткий опрос, чтобы не зависать.
            val maxAttempts = 12  // Уменьшено с 30 до 12 (максимум 24 секунды вместо 75)
            val delayMillis = 2000L  // Уменьшено с 2500 до 2000 мс
            var analysisBody: JsonObject? = null
            var analysisCompleted = false

            for (attempt in 0 until maxAttempts) {
                try {
                    val analysisResp = vtApi.getAnalysis(analysisId)
                    if (analysisResp.isSuccessful) {
                        analysisBody = analysisResp.body()
                        val attributes = analysisBody
                            ?.getAsJsonObject("data")
                            ?.getAsJsonObject("attributes")
                        val status = attributes?.get("status")?.asString
                        if (status.equals("completed", true)) {
                            analysisCompleted = true
                            break
                        }
                    } else if (analysisResp.code() == 404) {
                        // Анализ не найден, возможно URL уже проверялся ранее
                        // Попробуем получить данные напрямую из URL объекта
                        break
                    }
                } catch (e: Exception) {
                    // Если это последняя попытка, не продолжаем
                    if (attempt == maxAttempts - 1) break
                }
                delay(delayMillis)
            }

            // Получаем объект URL и читаем last_analysis_results.
            // VirusTotal требует base64url без паддинга и переносов.
            val urlId = Base64.encodeToString(
                normalizedUrl.toByteArray(Charsets.UTF_8),
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
            )
            val urlObjResp = try { vtApi.getUrlObject(urlId) } catch (_: Exception) { null }
            if (urlObjResp != null && urlObjResp.isSuccessful) {
                val urlObjBody = urlObjResp.body()
                val attributes = urlObjBody?.getAsJsonObject("data")?.getAsJsonObject("attributes")
                val lastAnalysisResults = attributes?.getAsJsonObject("last_analysis_results")
                val engines = mutableListOf<EngineVerdict>()

                if (lastAnalysisResults != null) {
                    for ((engineName, jsonElement) in lastAnalysisResults.entrySet()) {
                        val obj = jsonElement.asJsonObject
                        val category = obj.get("category")?.asString ?: ""
                        val result = obj.get("result")?.asString ?: ""
                        engines.add(EngineVerdict(engineName, category, result))
                    }
                    return@withContext VirusTotalResult(engines, urlObjBody?.toString(), isPending = false)
                }
            }

            // Запасной вариант — вернуть сырой JSON, если он есть.
            VirusTotalResult(emptyList(), analysisBody?.toString(), isPending = !analysisCompleted)
        } catch (e: Exception) {
            VirusTotalResult(emptyList(), "Exception: ${e.message}", isPending = false)
        }
    }

    // Проверка Google Safe Browsing.
    suspend fun checkSafeBrowsing(url: String): Pair<Boolean, String?> = withContext(Dispatchers.IO) {
        try {
            val body = JsonObject().apply {
                val client = JsonObject().apply {
                    addProperty("clientId", "qr-phishing-app")
                    addProperty("clientVersion", "1.0")
                }
                add("client", client)
                val threatInfo = JsonObject().apply {
                    add("threatTypes", com.google.gson.JsonArray().apply {
                        add("MALWARE"); add("SOCIAL_ENGINEERING"); add("UNWANTED_SOFTWARE")
                    })
                    add("platformTypes", com.google.gson.JsonArray().apply { add("ANY_PLATFORM") })
                    add("threatEntryTypes", com.google.gson.JsonArray().apply { add("URL") })
                    add("threatEntries", com.google.gson.JsonArray().apply {
                        add(JsonObject().apply { addProperty("url", url) })
                    })
                }
                add("threatInfo", threatInfo)
            }
            val resp = gsApi.findMatches(googleApiKey, body)
            if (!resp.isSuccessful) return@withContext false to "GSB failed: ${resp.code()}"
            val json = resp.body()
            val hasMatches = json?.has("matches") == true
            hasMatches to json?.toString()
        } catch (e: Exception) {
            false to "Exception: ${e.message}"
        }
    }

    // ---------------- URL утилиты ----------------
    private fun withScheme(original: String, scheme: String): String {
        return if (original.startsWith("http://", true) || original.startsWith("https://", true)) {
            original.replaceFirst(Regex("^https?://", RegexOption.IGNORE_CASE), "$scheme://")
        } else "$scheme://$original"
    }

    private fun ensureHttpScheme(url: String): String {
        return if (url.startsWith("http://", true) || url.startsWith("https://", true)) {
            url
        } else {
            "https://$url"
        }
    }

    private fun isShortenerHost(host: String?): Boolean {
        val cleanHost = host?.lowercase()?.removePrefix("www.") ?: return false
        return cleanHost in shortenerHosts
    }

    private fun resolveLocation(currentUrl: String, location: String): String? {
        val current = currentUrl.toHttpUrlOrNull()
        val resolved = current?.resolve(location)
        return resolved?.toString() ?: location
    }

    private fun upgradeToHttpsIfShortener(url: String): String {
        val normalized = url
        val host = try { URI(normalized).host } catch (_: Exception) { null }
        return if (normalized.startsWith("http://", true) && isShortenerHost(host)) {
            normalized.replaceFirst(Regex("^http://", RegexOption.IGNORE_CASE), "https://")
        } else {
            normalized
        }
    }

    // Разворачиваем сокращатели через редиректы (3xx) и, при необходимости, через WebView.
    private suspend fun resolveShortUrlIfNeeded(url: String): RedirectResult = withContext(Dispatchers.IO) {
        val normalizedUrl = ensureHttpScheme(url.trim())
        val host = try { URI(normalizedUrl).host } catch (_: Exception) { null }
        val isShortener = isShortenerHost(host)
        if (!isShortener) {
            return@withContext RedirectResult(
                finalUrl = normalizedUrl,
                hops = 0,
                chain = listOf(normalizedUrl),
                error = null,
                usedShortener = false
            )
        }

        val client = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .build()

        val chain = mutableListOf(normalizedUrl)
        var currentUrl = normalizedUrl
        var error: String? = null
        val maxHops = 5

        repeat(maxHops) {
            currentUrl = upgradeToHttpsIfShortener(currentUrl)
            fun executeRequest(method: String): okhttp3.Response? {
                val request = okhttp3.Request.Builder()
                    .url(currentUrl)
                    .method(method, null)
                    .build()
                return try {
                    client.newCall(request).execute()
                } catch (e: Exception) {
                    error = "Ошибка запроса: ${e.message}"
                    null
                }
            }

            val response = executeRequest("HEAD") ?: return@repeat
            response.use {
                val code = it.code
                val location = it.header("Location")
                if (code == 405 || code == 403) {
                    val getResp = executeRequest("GET") ?: return@repeat
                    getResp.use { gr ->
                        val getLocation = gr.header("Location")
                        val getCode = gr.code
                        if (getCode in 300..399 && !getLocation.isNullOrBlank()) {
                            val resolved = resolveLocation(currentUrl, getLocation)
                            if (resolved == null) {
                                error = "Не удалось разобрать Location"
                                return@repeat
                            }
                            if (chain.contains(resolved)) {
                                error = "Обнаружен цикл редиректов"
                                return@repeat
                            }
                            chain.add(resolved)
                            currentUrl = resolved
                            return@repeat
                        }
                        return@repeat
                    }
                }

                if (code in 300..399 && !location.isNullOrBlank()) {
                    val resolved = resolveLocation(currentUrl, location)?.let { upgradeToHttpsIfShortener(it) }
                    if (resolved == null) {
                        error = "Не удалось разобрать Location"
                        return@repeat
                    }
                    if (chain.contains(resolved)) {
                        error = "Обнаружен цикл редиректов"
                        return@repeat
                    }
                    chain.add(resolved)
                    currentUrl = resolved
                } else {
                    return@repeat
                }
            }
        }

        val redirectResult = RedirectResult(
            finalUrl = currentUrl,
            hops = chain.size - 1,
            chain = chain,
            error = error,
            usedShortener = true
        )

        if (redirectResult.hops == 0 && redirectResult.error == null) {
            val webViewUrl = resolveWithWebView(normalizedUrl)
            if (!webViewUrl.isNullOrBlank() && webViewUrl != normalizedUrl) {
                return@withContext RedirectResult(
                    finalUrl = webViewUrl,
                    hops = 1,
                    chain = listOf(normalizedUrl, webViewUrl),
                    error = null,
                    usedShortener = true
                )
            }
        }

        redirectResult
    }

    // Пытаемся получить конечный URL через WebView, если редиректы не сработали.
    private suspend fun resolveWithWebView(url: String): String? {
        val appContext = context?.applicationContext ?: return null
        return withContext(Dispatchers.Main) {
            kotlinx.coroutines.suspendCancellableCoroutine { cont ->
                var finished = false
                val webView = WebView(appContext)
                val handler = Handler(Looper.getMainLooper())
                val timeout = Runnable {
                    if (!finished) {
                        finished = true
                        webView.stopLoading()
                        webView.destroy()
                        cont.resume(null) {}
                    }
                }

                webView.settings.javaScriptEnabled = true
                webView.webViewClient = object : WebViewClient() {
                    override fun shouldOverrideUrlLoading(
                        view: WebView,
                        request: WebResourceRequest
                    ): Boolean {
                        return false
                    }

                    override fun onPageFinished(view: WebView, finishedUrl: String) {
                        if (finished) return
                        if (finishedUrl.isNotBlank() && finishedUrl != url) {
                            finished = true
                            handler.removeCallbacks(timeout)
                            view.stopLoading()
                            view.destroy()
                            cont.resume(finishedUrl) {}
                        }
                    }
                }

                handler.postDelayed(timeout, 8000)
                cont.invokeOnCancellation {
                    handler.removeCallbacks(timeout)
                    webView.stopLoading()
                    webView.destroy()
                }
                webView.loadUrl(url)
            }
        }
    }

    // Проверка HTTPS

    // Проверяем HTTPS и редирект HTTP → HTTPS.
    suspend fun checkHttpsSupport(originalUrl: String): HttpsCheckResult = withContext(Dispatchers.IO) {
        val httpsUrl = withScheme(originalUrl, "https")
        val httpUrl = withScheme(originalUrl, "http")

        val client = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(10, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()

        var supportsHttps = false
        var httpsValid = false
        var finalUrl: String? = null
        var errorMsg: String? = null
        var redirectedToHttps = false

        try {
            var req = okhttp3.Request.Builder().url(httpsUrl).head().build()
            var resp = client.newCall(req).execute()
            if (resp.code == 405) {
                resp.close()
                req = okhttp3.Request.Builder().url(httpsUrl).get().build()
                resp = client.newCall(req).execute()
            }
            supportsHttps = true
            httpsValid = true
            finalUrl = resp.request.url.toString()
            resp.close()
        } catch (e: Exception) {
            when (e) {
                is SSLHandshakeException, is SSLPeerUnverifiedException -> {
                    supportsHttps = true; httpsValid = false; errorMsg = "SSL error: ${e.message}"
                }
                is UnknownHostException, is ConnectException, is IOException -> {
                    supportsHttps = false; httpsValid = false; errorMsg = "Connection error: ${e.message}"
                }
                else -> { supportsHttps = false; httpsValid = false; errorMsg = "Error: ${e.message}" }
            }
        }

        try {
            var reqHttp = okhttp3.Request.Builder().url(httpUrl).head().build()
            var respHttp = client.newCall(reqHttp).execute()
            if (respHttp.code == 405) {
                respHttp.close()
                reqHttp = okhttp3.Request.Builder().url(httpUrl).get().build()
                respHttp = client.newCall(reqHttp).execute()
            }
            val code = respHttp.code
            if (code in 300..399) {
                val loc = respHttp.header("Location")
                if (loc != null && loc.startsWith("https://", true)) redirectedToHttps = true
            }
            respHttp.close()
        } catch (_: Exception) {}

        HttpsCheckResult(supportsHttps, httpsValid, redirectedToHttps, finalUrl, errorMsg)
    }

    // ---------------- Классификация движков ----------------
    private fun classifyEngineForDisplay(ev: EngineVerdict): EngineDisplayRow {
        val resLow = ev.result.lowercase()
        val catLow = ev.category.lowercase()

        // 1) приоритет фишинга
        if (resLow.contains("phish") || catLow == "phishing") {
            return EngineDisplayRow(ev.engine, true, "Обнаружено", "Фишинг")
        }

        // 2) маркеры вредоносности
        val malwareMarkers = listOf("malware", "trojan", "ransom", "ransomware", "virus", "worm", "backdoor", "exploit", "spyware", "adware")
        if (malwareMarkers.any { it in resLow } || catLow == "malicious") {
            val typeRus = when {
                resLow.contains("trojan") -> "Троян"
                resLow.contains("ransom") || resLow.contains("ransomware") -> "Шифровальщик"
                resLow.contains("virus") -> "Вирус"
                resLow.contains("worm") -> "Червь"
                resLow.contains("backdoor") -> "Бэкдор"
                resLow.contains("spyware") -> "Шпионское ПО"
                resLow.contains("adware") -> "Рекламное ПО"
                else -> "Вредоносное ПО"
            }
            return EngineDisplayRow(ev.engine, true, "Обнаружено", typeRus)
        }

        // 3) подозрительный сайт
        if (resLow.contains("suspicious") || catLow == "suspicious") {
            return EngineDisplayRow(ev.engine, true, "Обнаружено", "Подозрительный сайт")
        }

        // 4) чистый / не обнаружено / безопасный / без оценки
        return EngineDisplayRow(ev.engine, false, "Не обнаружено", "")
    }

    // Итоговый вердикт из сетевых и локальных сигналов.
    suspend fun runFullCheck(url: String): SecurityResult = withContext(Dispatchers.Default) {
        // Базовая проверка строки.
        val trimmedUrl = url.trim()
        if (trimmedUrl.isBlank()) {
            return@withContext SecurityResult(
                ThreatLevel.DANGEROUS,
                listOf(CheckDetail("Ошибка", "URL пуст или не указан", ThreatLevel.DANGEROUS))
            )
        }
        
        // Стоп для опасных схем.
        val lowerUrl = trimmedUrl.lowercase()
        val dangerousSchemes = listOf("javascript:", "data:", "vbscript:", "file:", "about:")
        if (dangerousSchemes.any { lowerUrl.startsWith(it) }) {
            return@withContext SecurityResult(
                ThreatLevel.DANGEROUS,
                listOf(CheckDetail("Ошибка", "Обнаружена опасная схема URL", ThreatLevel.DANGEROUS))
            )
        }
        
        val details = mutableListOf<CheckDetail>()

        val redirectInfo = resolveShortUrlIfNeeded(trimmedUrl)
        val effectiveUrl = redirectInfo.finalUrl
        if (redirectInfo.usedShortener) {
            if (redirectInfo.hops > 0 && redirectInfo.error == null) {
                details.add(
                    CheckDetail(
                        "Сокращатель ссылок",
                        "Обнаружен сокращатель. Итоговый URL: ${redirectInfo.finalUrl} (переходов: ${redirectInfo.hops})",
                        ThreatLevel.SUSPICIOUS
                    )
                )
            } else if (redirectInfo.error != null) {
                details.add(
                    CheckDetail(
                        "Сокращатель ссылок",
                        "Не удалось получить итоговый URL: ${redirectInfo.error}",
                        ThreatLevel.SUSPICIOUS
                    )
                )
            } else {
                details.add(
                    CheckDetail(
                        "Сокращатель ссылок",
                        "Обнаружен сокращатель, но редиректов не найдено",
                        ThreatLevel.SUSPICIOUS
                    )
                )
            }
        }

        val httpsProbe = try { checkHttpsSupport(effectiveUrl) } catch (e: Exception) { HttpsCheckResult(false, false, false, null, "Exception: ${e.message}") }

        val httpsDesc = when {
            httpsProbe.supportsHttps && httpsProbe.httpsValid -> "Поддерживается HTTPS. Финальный URL: ${httpsProbe.finalUrl ?: "-"}"
            httpsProbe.supportsHttps && !httpsProbe.httpsValid -> "HTTPS доступен, но сертификат/рукопожатие не прошло (${httpsProbe.error ?: "SSL error"})"
            httpsProbe.redirectedToHttps -> "HTTP перенаправляет на HTTPS (найден редирект)"
            !httpsProbe.supportsHttps -> "HTTPS не доступен (${httpsProbe.error ?: "нет соединения"})"
            else -> "Неизвестно"
        }

        val httpsLevel = when {
            httpsProbe.supportsHttps && httpsProbe.httpsValid -> ThreatLevel.SAFE
            httpsProbe.supportsHttps && !httpsProbe.httpsValid -> ThreatLevel.DANGEROUS
            httpsProbe.redirectedToHttps -> ThreatLevel.SUSPICIOUS
            else -> ThreatLevel.SUSPICIOUS
        }

        details.add(CheckDetail("HTTPS", httpsDesc, httpsLevel, if (!httpsProbe.httpsValid) "Ошибка: ${httpsProbe.error}" else null))

        // --- VirusTotal ---
        val vtResult = checkVirusTotal(effectiveUrl)

        // Готовим строки для отображения.
        val displayRows = vtResult.engines.map { ev -> classifyEngineForDisplay(ev) }

        // Счётчики по типам угроз.
        val phishingCount = displayRows.count { it.categoryRus == "Обнаружено" && it.threatTypeRus.equals("Фишинг", true) }
        val maliciousCount = displayRows.count { it.categoryRus == "Обнаружено" && it.threatTypeRus != "" && !it.threatTypeRus.equals("Фишинг", true) && !it.threatTypeRus.equals("Подозрительный сайт", true) }
        val suspiciousCount = displayRows.count { it.categoryRus == "Обнаружено" && it.threatTypeRus.equals("Подозрительный сайт", true) }

        fun sourcesCountString(n: Int): String = when {
            n % 100 in 11..14 -> "$n источников"
            n % 10 == 1 -> "$n источник"
            n % 10 in 2..4 -> "$n источника"
            else -> "$n источников"
        }

        val vtDescription = if (phishingCount == 0 && maliciousCount == 0 && suspiciousCount == 0) {
            if (vtResult.isPending) "Результаты VirusTotal ещё формируются" else "Угроз не найдено"
        } else {
            val parts = mutableListOf<String>()
            if (phishingCount > 0) parts.add("Фишинг (${sourcesCountString(phishingCount)})")
            if (maliciousCount > 0) parts.add("Вредоносный сайт (${sourcesCountString(maliciousCount)})")
            if (suspiciousCount > 0) parts.add("Подозрительный сайт (${sourcesCountString(suspiciousCount)})")
            "Обнаружены угрозы: ${parts.joinToString(", ")}"
        }

        val vtLevel = when {
            phishingCount > 0 || maliciousCount > 0 -> ThreatLevel.DANGEROUS
            suspiciousCount >= 1 -> ThreatLevel.SUSPICIOUS
            vtResult.isPending -> ThreatLevel.SUSPICIOUS
            else -> ThreatLevel.SAFE
        }

        // Формируем таблицу: движок \t Обнаружено/Не обнаружено \t Тип угрозы.
        val enginesDetails = if (displayRows.isNotEmpty()) {
            displayRows
                .sortedWith(compareByDescending<EngineDisplayRow> { it.detected }.thenBy { it.engine.lowercase() })
                .joinToString("\n") { row ->
                    "${row.engine}\t${row.categoryRus}\t${row.threatTypeRus}"
                }
        } else null

        // Если ничего не нашли и есть сообщение об ошибке/сырой ответ — покажем его, чтобы пользователь знал причину
        val vtDetailDescription = when {
            vtResult.engines.isEmpty() && !vtResult.rawJson.isNullOrBlank() -> {
                "$vtDescription (доп. сведения: ${vtResult.rawJson})"
            }
            else -> vtDescription
        }

        details.add(CheckDetail("VirusTotal", vtDetailDescription, vtLevel, enginesDetails, vtResult.rawJson))

        // --- Google Safe Browsing ---
        val (gsMatch, gsRaw) = checkSafeBrowsing(effectiveUrl)
        val gsLevel = if (gsMatch) ThreatLevel.DANGEROUS else ThreatLevel.SAFE
        details.add(CheckDetail("Google Safe Browsing",
            if (gsMatch) "Совпадение с базой угроз Google" else "Угроз не найдено",
            gsLevel, null, gsRaw))

        // Улучшенные локальные проверки
        details.addAll(com.example.qrphishing.data.OfflineChecksEnhancer.enhancedLocalChecks(effectiveUrl))

        val overall = details.map { it.level }.maxByOrNull { levelPriority(it) } ?: ThreatLevel.SAFE
        SecurityResult(overall, details)
    }
}

// Общая функция для определения приоритета уровня угрозы
fun levelPriority(l: ThreatLevel) = when (l) {
    ThreatLevel.SAFE -> 0
    ThreatLevel.SUSPICIOUS -> 1
    ThreatLevel.DANGEROUS -> 2
}
