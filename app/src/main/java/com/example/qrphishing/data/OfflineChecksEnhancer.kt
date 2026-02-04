package com.example.qrphishing.data

/**
 * Локальные эвристики для анализа URL без сети.
 */

import com.example.qrphishing.CheckDetail
import com.example.qrphishing.ThreatLevel
import java.net.URI

/**
 * Улучшенные офлайн проверки для анализа URL
 */
object OfflineChecksEnhancer {
    
    /**
     * Известные бренды для проверки на typosquatting
     */
    private val knownBrands = listOf(
        "google", "facebook", "amazon", "microsoft", "apple", "netflix",
        "paypal", "ebay", "twitter", "instagram", "youtube", "linkedin",
        "github", "dropbox", "spotify", "uber", "airbnb", "booking",
        "adobe", "salesforce", "slack", "zoom", "stripe", "shopify",
        "oracle", "intel", "amd", "nvidia", "cisco",
        "cloudflare", "mozilla", "telegram", "whatsapp", "tiktok",
        "reddit", "pinterest", "snapchat", "steam", "steamcommunity", "epicgames",
        "playstation", "xbox", "nintendo", "twitch", "discord",
        "yahoo", "outlook", "hotmail", "office", "onedrive",
        "aliexpress", "alibaba", "walmart", "target", "costco",
        "bestbuy", "ikea", "booking", "tripadvisor",
        "sberbank", "tinkoff", "tbank", "yandex", "mail", "vk", "ok", "avito", "rutube", "max",
        "gosuslugi", "nalog", "alfabank", "vtb", "raiffeisen", "gazprombank", "rosselkhozbank",
        "psbank", "sovcombank", "unicredit", "rosbank", "otkritie",
        "yoomoney", "webmoney", "mir",
        "megafon", "mts", "beeline", "tele2", "rostelecom",
        "ozon", "wildberries", "lamoda", "citilink", "dns", "eldorado",
        "mvideo", "svyaznoy", "moysklad", "kontur", "tinkofftravel"
    )
    
    /**
     * Подозрительные замены символов для typosquatting
     */
    private val suspiciousReplacements = mapOf(
        "rn" to "m",
        "vv" to "w",
        "0" to "o",
        "1" to "i",
        "3" to "e",
        "5" to "s",
        "8" to "b",
        "@" to "a",
        "$" to "s"
    )
    
    /**
     * Улучшенные локальные проверки
     */
    fun enhancedLocalChecks(url: String): List<CheckDetail> {
        val checks = mutableListOf<CheckDetail>()
        
        try {
            val uri = try { URI(url) } catch (e: Exception) { null }
            val host = uri?.host?.lowercase() ?: ""
            val path = uri?.path?.lowercase() ?: ""
            // Берем основную часть домена
            val domain = host.split(".").let { parts ->
                if (parts.size >= 2) parts[parts.size - 2] else parts.firstOrNull().orEmpty()
            }
            
            // 1. Тайпсквоттинг (похожие домены)
            val typosquattingResult = checkTyposquatting(domain, host)
            checks.add(typosquattingResult)
            
            // 2. Проверка на сокращатели ссылок
            val shortenerResult = checkUrlShortener(host)
            checks.add(shortenerResult)
            
            // 3. Проверка на опасные расширения файлов
            val dangerousExtResult = checkDangerousExtensions(path)
            checks.add(dangerousExtResult)
            
            // 4. Проверка на фишинговые ключевые слова
            val phishingKeywordsResult = checkPhishingKeywords(url)
            checks.add(phishingKeywordsResult)
            
            // 5. IP вместо домена
            val ipResult = checkIpAddress(host)
            checks.add(ipResult)
            
            // 6. Длина URL
            val lengthResult = checkUrlLength(url)
            checks.add(lengthResult)
            
            // 7. Проверка на подозрительное кодирование
            val encodingResult = checkSuspiciousEncoding(url)
            checks.add(encodingResult)
            
            // 8. Проверка на вредоносные паттерны
            val maliciousPatternsResult = checkMaliciousPatterns(url)
            checks.add(maliciousPatternsResult)
            
            // 9. Проверка на подозрительные поддомены
            val subdomainResult = checkSuspiciousSubdomains(host)
            checks.add(subdomainResult)
            
            // 10. Проверка на использование цифр в домене (подозрительно)
            val numbersResult = checkNumbersInDomain(domain)
            checks.add(numbersResult)
            
            // 11. Проверка на использование дефисов (может быть подозрительно)
            val hyphensResult = checkHyphensInDomain(domain)
            checks.add(hyphensResult)
            
            // 12. Проверка на очень длинные домены
            val longDomainResult = checkLongDomain(host)
            checks.add(longDomainResult)
            
        } catch (e: Exception) {
            checks.add(CheckDetail("Ошибка разбора URL", "${e.message}", ThreatLevel.DANGEROUS))
        }
        
        return checks
    }
    
    /**
     * Проверка на typosquatting (поддельные домены, похожие на известные бренды)
     */
    private fun checkTyposquatting(domain: String, host: String): CheckDetail {
        if (domain.isEmpty()) {
            return CheckDetail("Тайпсквоттинг", "Не удалось извлечь домен", ThreatLevel.SAFE)
        }
        
        val suspiciousBrands = mutableListOf<String>()
        
        // Проверяем каждый известный бренд
        for (brand in knownBrands) {
            // Точное совпадение - это нормально
            if (domain == brand) {
                return CheckDetail("Тайпсквоттинг", "Домен соответствует известному бренду", ThreatLevel.SAFE)
            }
            
            // Проверяем на похожесть
            if (isSimilarDomain(domain, brand)) {
                suspiciousBrands.add(brand)
            }
        }
        
        if (suspiciousBrands.isNotEmpty()) {
            return CheckDetail(
                "Тайпсквоттинг",
                "Домен похож на известные бренды: ${suspiciousBrands.joinToString(", ")}. Возможна подделка!",
                ThreatLevel.SUSPICIOUS
            )
        }
        
        return CheckDetail("Тайпсквоттинг", "Домен не похож на известные бренды", ThreatLevel.SAFE)
    }
    
    /**
     * Проверяет, похож ли домен на известный бренд
     */
    private fun isSimilarDomain(domain: String, brand: String): Boolean {
        // Минимальная длина для сравнения
        if (domain.length < 3 || brand.length < 3) {
            return false
        }
        
        // Проверка на замену символов (по одному символу, не подстроки)
        var normalizedDomain = domain
        suspiciousReplacements.forEach { (replacement, original) ->
            // Заменяем только если это отдельный символ или короткая подстрока
            if (replacement.length == 1) {
                normalizedDomain = normalizedDomain.replace(replacement, original)
            } else if (replacement.length == 2 && domain.contains(replacement)) {
                // Для "rn" -> "m" и "vv" -> "w" проверяем контекст
                normalizedDomain = normalizedDomain.replace(replacement, original)
            }
        }
        
        // Если после замены похожих символов получилось точное совпадение — это подозрительно
        if (normalizedDomain == brand && domain != brand) {
            return true
        }
        
        // Проверка на расстояние Левенштейна (упрощенная версия)
        if (normalizedDomain.length == brand.length) {
            var differences = 0
            for (i in normalizedDomain.indices) {
                if (normalizedDomain[i] != brand[i]) {
                    differences++
                }
            }
            // Если отличается на 1-2 символа - подозрительно
            if (differences <= 2 && differences > 0) {
                return true
            }
        }
        
        // Проверка на добавление/удаление символов
        // Схожесть проверяем по началу/окончанию домена, без простых вхождений
        if (normalizedDomain.length > brand.length) {
            // Домен длиннее бренда - проверяем начало или конец
            if (normalizedDomain.startsWith(brand) && normalizedDomain.length - brand.length <= 3) {
                // Пример: "mail123"
                return true
            }
            if (normalizedDomain.endsWith(brand) && normalizedDomain.length - brand.length <= 3) {
                // Пример: "123mail"
                return true
            }
        } else if (brand.length > normalizedDomain.length) {
            // Бренд длиннее домена - проверяем только если домен достаточно длинный
            if (normalizedDomain.length >= 3 && brand.startsWith(normalizedDomain) && 
                brand.length - normalizedDomain.length <= 2) {
                // Слишком короткий домен пропускаем
                return false
            }
        }
        
        return false
    }
    
    /**
     * Проверка на сокращатели ссылок
     */
    private fun checkUrlShortener(host: String): CheckDetail {
        val shorteners = listOf(
            "bit.ly", "tinyurl.com", "cutt.ly", "t.co", "is.gd", "rebrand.ly",
            "short.link", "ow.ly", "goo.gl", "buff.ly", "bit.do", "shorte.st",
            "adf.ly", "tiny.cc", "v.gd", "q.gs", "yourls.org",
            "clck.ru", "vk.cc", "inlnk.ru", "yagla.tv"
        )
        // Проверяем только точное совпадение домена или что домен равен сокращателю
        // Не используем совпадение по окончанию, чтобы не ловить лишнее
        val isShort = shorteners.any { shortener ->
            host == shortener || host == "www.$shortener"
        }
        
        return CheckDetail(
            "Сокращатель ссылок",
            if (isShort) "Домен является сокращателем ссылок. Ссылка может вести куда угодно!" 
            else "Домен не является сокращателем",
            if (isShort) ThreatLevel.SUSPICIOUS else ThreatLevel.SAFE
        )
    }
    
    /**
     * Проверка на опасные расширения файлов
     */
    private fun checkDangerousExtensions(path: String): CheckDetail {
        // .com не включаем — это часть домена, не расширение
        val dangerous = listOf(
            ".exe", ".bat", ".cmd", ".pif", ".scr", ".vbs", ".js",
            ".jar", ".apk", ".dmg", ".deb", ".rpm", ".msi", ".sh", ".ps1"
        )
        // Проверяем расширения только в конце пути файла (после последнего слэша)
        val hasDangerExt = if (path.isNotBlank()) {
            val fileName = path.substringAfterLast("/")
            dangerous.any { ext -> fileName.endsWith(ext, ignoreCase = true) }
        } else {
            false
        }
        
        return CheckDetail(
            "Опасное расширение",
            if (hasDangerExt) "В пути обнаружено потенциально опасное расширение файла" 
            else "Расширений не обнаружено",
            if (hasDangerExt) ThreatLevel.DANGEROUS else ThreatLevel.SAFE
        )
    }
    
    /**
     * Проверка на фишинговые ключевые слова
     */
    private fun checkPhishingKeywords(url: String): CheckDetail {
        // Проверяем фишинговые ключевые слова только в пути, а не в домене
        // Легитимные сайты часто используют эти слова в поддоменах
        val uri = try { URI(url) } catch (e: Exception) { null }
        val urlPath = uri?.path?.lowercase() ?: ""
        val urlQuery = uri?.query?.lowercase() ?: ""
        val searchText = (urlPath + " " + urlQuery).lowercase()
        
        // Более специфичные фишинговые паттерны (не просто подстроки)
        val phishingKeywords = listOf(
            "verify-account", "security-alert", "unusual-activity",
            "account-suspended", "verify-your-account", "update-account",
            "action-required", "urgent-action"
        )
        
        // Проверяем как отдельные слова/фразы, а не просто подстроки
        val found = phishingKeywords.filter { keyword ->
            // Проверяем как отдельное слово (с границами или дефисами)
            val pattern = Regex("(^|[^a-z])${keyword.replace("-", "[-_]")}([^a-z]|$)")
            pattern.containsMatchIn(searchText)
        }
        
        // Также проверяем отдельные подозрительные слова, но только в контексте фишинга
        val suspiciousWords = listOf("suspended", "expired", "urgent")
        val foundWords = suspiciousWords.filter { word ->
            // Ищем слово с границами, но только если оно не часть нормального пути
            val pattern = Regex("(^|[^a-z-])$word([^a-z-]|$)")
            pattern.containsMatchIn(searchText) && !searchText.contains("password-reset") // исключаем легитимные случаи
        }
        
        val allFound = found + foundWords
        
        return CheckDetail(
            "Фишинговые ключевые слова",
            if (allFound.isNotEmpty()) "Найдены подозрительные слова: ${allFound.joinToString(", ")}" 
            else "Ключевых слов не найдено",
            if (allFound.isNotEmpty()) ThreatLevel.SUSPICIOUS else ThreatLevel.SAFE
        )
    }
    
    /**
     * Проверка на IP вместо домена
     */
    private fun checkIpAddress(host: String): CheckDetail {
        // Срабатывает только если весь домен — IP
        val ipPattern = Regex("^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$")
        val hasIp = ipPattern.matches(host)
        
        return CheckDetail(
            "IP вместо домена",
            if (hasIp) "В адресе используется IP-адрес вместо домена: $host" 
            else "Домен указан нормально",
            if (hasIp) ThreatLevel.SUSPICIOUS else ThreatLevel.SAFE
        )
    }
    
    /**
     * Проверка длины URL
     */
    private fun checkUrlLength(url: String): CheckDetail {
        val length = url.length
        val lengthLevel = if (length > 500) ThreatLevel.SUSPICIOUS else ThreatLevel.SAFE
        
        return CheckDetail(
            "Длина URL",
            "Длина: $length символов",
            lengthLevel
        )
    }
    
    /**
     * Проверка на подозрительное кодирование
     */
    private fun checkSuspiciousEncoding(url: String): CheckDetail {
        val suspiciousEncoding = mutableListOf<String>()
        
        // Ищем Base64 только в пути и параметрах
        val uri = try { URI(url) } catch (e: Exception) { null }
        val urlPath = uri?.path?.lowercase() ?: ""
        val urlQuery = uri?.query?.lowercase() ?: ""
        val pathAndQuery = urlPath + urlQuery
        
        // Проверяем только если строка похожа на Base64
        if (pathAndQuery.contains("base64", true)) {
        // Ищем длинные base64-подобные строки
            val base64Pattern = Regex("[A-Za-z0-9+/=]{20,}")
            if (base64Pattern.containsMatchIn(pathAndQuery)) {
                suspiciousEncoding.add("Base64")
            }
        }
        
        // URL‑кодирование нормально, поэтому порог выше
        val pctCount = Regex("%[0-9A-Fa-f]{2}").findAll(url).count()
        val pctRatio = if (url.length > 0) pctCount.toFloat() / url.length else 0f
        // Проверяем процент закодированных символов, а не абсолютное число
        if (pctRatio > 0.15 && pctCount > 30) { // Более 15% закодированных символов И более 30 символов
            suspiciousEncoding.add("URL encoding (${pctCount} символов, ${(pctRatio * 100).toInt()}%)")
        }
        
        // Проверка на двойное кодирование
        val doubleEncoded = url.contains("%25") // %25 = закодированный %
        if (doubleEncoded) {
            suspiciousEncoding.add("Двойное кодирование")
        }
        
        return CheckDetail(
            "Подозрительное кодирование",
            if (suspiciousEncoding.isNotEmpty()) "Обнаружено: ${suspiciousEncoding.joinToString(", ")}" 
            else "Не обнаружено",
            if (suspiciousEncoding.isNotEmpty()) ThreatLevel.SUSPICIOUS else ThreatLevel.SAFE
        )
    }
    
    /**
     * Проверка на вредоносные паттерны
     */
    private fun checkMaliciousPatterns(url: String): CheckDetail {
        val uri = try { URI(url) } catch (e: Exception) { null }
        val scheme = uri?.scheme?.lowercase() ?: ""
        val path = uri?.path?.lowercase() ?: ""
        val query = uri?.query?.lowercase() ?: ""
        
        // Критичные паттерны в начале URL
        val criticalPatterns = listOf(
            "javascript:", "data:text/html", "vbscript:", "file:"
        )
        val foundCritical = criticalPatterns.any { scheme.startsWith(it) || url.lowercase().startsWith(it) }
        
        // Паттерны в пути
        val pathPatterns = listOf(
            "eval\\(", "document.write", "onclick=", "onload=", "onerror="
        )
        val foundInPath = pathPatterns.filter { 
            Regex(it, RegexOption.IGNORE_CASE).containsMatchIn(path) 
        }
        
        // В параметрах могут быть легитимные случаи
        // Проверяем только если они выглядят подозрительно
        val suspiciousQueryPatterns = listOf("javascript:", "data:text/html")
        val foundInQuery = suspiciousQueryPatterns.filter { 
            query.contains(it, true) && !query.contains("javascript:void(0)", true) // исключаем легитимные случаи
        }
        
        val allFound = mutableListOf<String>()
        if (foundCritical) allFound.add("Опасная схема URL")
        allFound.addAll(foundInPath)
        allFound.addAll(foundInQuery)
        
        val threatLevel = if (foundCritical) ThreatLevel.DANGEROUS 
                         else if (allFound.isNotEmpty()) ThreatLevel.DANGEROUS 
                         else ThreatLevel.SAFE
        
        return CheckDetail(
            "Вредоносные паттерны",
            if (allFound.isNotEmpty()) "Найдены: ${allFound.joinToString(", ")}" 
            else "Не обнаружено",
            threatLevel
        )
    }
    
    /**
     * Проверка на подозрительные поддомены
     */
    private fun checkSuspiciousSubdomains(host: String): CheckDetail {
        val parts = host.split(".")
        if (parts.size < 2) {
            return CheckDetail("Подозрительные поддомены", "Поддомены выглядят нормально", ThreatLevel.SAFE)
        }
        
        val rootDomain = if (parts.size >= 2) {
            parts.takeLast(2).joinToString(".")
        } else {
            host
        }
        
        // Известные домены, где такие поддомены нормальны
        val trustedDomains = listOf("google.com", "microsoft.com", "paypal.com", "apple.com", 
                                   "amazon.com", "facebook.com", "github.com", "yandex.ru",
                                   "mail.ru", "vk.com", "ok.ru", "wikipedia.org", "m.wikipedia.org")
        
        // Если это известный домен, не проверяем поддомены
        if (trustedDomains.contains(rootDomain.lowercase()) || trustedDomains.contains(host.lowercase())) {
            return CheckDetail("Подозрительные поддомены", "Поддомены выглядят нормально", ThreatLevel.SAFE)
        }
        
        // Проверяем подозрительные слова в поддоменах (первые части, не последние 2)
        val suspiciousSubdomains = listOf("verify", "update", "suspended", "expired", "urgent", 
                                         "security-alert", "account-verify")
        val subdomainParts = parts.take(parts.size - 2) // Все части кроме корневого домена
        
        val found = subdomainParts.any { part -> 
            suspiciousSubdomains.any { suspicious -> 
                part.lowercase() == suspicious || part.lowercase().contains(suspicious)
            }
        }
        
        // Также проверяем слишком много поддоменов (более 3 поддоменов)
        val tooManySubdomains = subdomainParts.size > 3
        
        if (found || tooManySubdomains) {
            val reason = when {
                found -> "Обнаружены подозрительные поддомены: ${subdomainParts.joinToString(".")}"
                tooManySubdomains -> "Слишком много поддоменов (${subdomainParts.size}): ${subdomainParts.joinToString(".")}"
                else -> "Подозрительная структура поддоменов"
            }
            return CheckDetail(
                "Подозрительные поддомены",
                reason,
                ThreatLevel.SUSPICIOUS
            )
        }
        
        return CheckDetail("Подозрительные поддомены", "Поддомены выглядят нормально", ThreatLevel.SAFE)
    }
    
    /**
     * Проверка на использование цифр в домене
     */
    private fun checkNumbersInDomain(domain: String): CheckDetail {
        val numbersCount = domain.count { it.isDigit() }
        val numbersRatio = if (domain.isNotEmpty()) numbersCount.toFloat() / domain.length else 0f
        
        // Исключаем известные легитимные паттерны
        val startsWithDigit = domain.isNotEmpty() && domain[0].isDigit()
        
        // Повышаем порог до 40% и не считаем подозрительным если цифра в начале
        val isSuspicious = numbersRatio > 0.4 && !startsWithDigit && numbersCount > 2
        
        return CheckDetail(
            "Цифры в домене",
            if (isSuspicious) "Много цифр в домене (${numbersCount} из ${domain.length}). Подозрительно!" 
            else "Количество цифр нормальное",
            if (isSuspicious) ThreatLevel.SUSPICIOUS else ThreatLevel.SAFE
        )
    }
    
    /**
     * Проверка на использование дефисов в домене
     */
    private fun checkHyphensInDomain(domain: String): CheckDetail {
        val hyphenCount = domain.count { it == '-' }
        
        // Проверяем подозрительное расположение дефисов (подряд или в начале/конце)
        val hasConsecutiveHyphens = domain.contains("--")
        val startsOrEndsWithHyphen = domain.startsWith("-") || domain.endsWith("-")
        
        // Повышаем порог до 3 дефисов, но проверяем подозрительное расположение
        val isSuspicious = hyphenCount > 3 || hasConsecutiveHyphens || startsOrEndsWithHyphen
        
        return CheckDetail(
            "Дефисы в домене",
            when {
                hasConsecutiveHyphens -> "Подряд идущие дефисы в домене. Подозрительно!"
                startsOrEndsWithHyphen -> "Дефис в начале или конце домена. Подозрительно!"
                hyphenCount > 3 -> "Много дефисов в домене ($hyphenCount). Может быть подозрительно!"
                else -> "Количество дефисов нормальное"
            },
            if (isSuspicious) ThreatLevel.SUSPICIOUS else ThreatLevel.SAFE
        )
    }
    
    /**
     * Проверка на очень длинные домены
     */
    private fun checkLongDomain(host: String): CheckDetail {
        val domainLength = host.length
        
        return CheckDetail(
            "Длина домена",
            if (domainLength > 50) "Очень длинный домен ($domainLength символов). Подозрительно!" 
            else "Длина домена нормальная",
            if (domainLength > 50) ThreatLevel.SUSPICIOUS else ThreatLevel.SAFE
        )
    }
}

