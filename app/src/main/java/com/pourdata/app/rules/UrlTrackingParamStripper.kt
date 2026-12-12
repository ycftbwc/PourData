package com.pourdata.app.rules

import android.content.res.AssetManager
import org.json.JSONObject
import java.util.regex.Pattern
import java.util.regex.PatternSyntaxException

data class StripResult(
    val cleanedUrl: String,
    val strippedCount: Int,
    val strippedParams: List<String>
)

object UrlTrackingParamStripper {
    private val DEFAULT_EXACT_PARAMS = setOf(
        "fbclid",
        "gclid",
        "dclid",
        "gbraid",
        "wbraid",
        "msclkid",
        "mc_eid",
        "mc_cid",
        "igshid",
        "twclid",
        "si",
        "yclid",
        "oly_anon_id",
        "oly_enc_id",
        "_hsenc",
        "_hsmi",
        "mkt_tok",
        "vero_id",
        "ref_src",
        "ref_url",
        "s_cid",
        "spm",
        "_openstat",
        "irclickid"
    )

    private val DEFAULT_REGEX_PARAMS = listOfNotNull(
        compilePattern("^utm_.*")
    )

    private data class ProviderRule(
        val name: String,
        val urlPattern: Pattern,
        val rules: List<Pattern>,
        val exceptions: List<Pattern>
    )

    private data class RuleSet(
        val globalExact: Set<String>,
        val globalRegex: List<Pattern>,
        val providers: List<ProviderRule>
    )

    private val defaultRuleSet = RuleSet(
        globalExact = DEFAULT_EXACT_PARAMS,
        globalRegex = DEFAULT_REGEX_PARAMS,
        providers = emptyList()
    )

    @Volatile
    private var activeRuleSet: RuleSet = defaultRuleSet

    private fun compilePattern(pattern: String): Pattern? {
        if (pattern.isEmpty()) return null
        return try {
            Pattern.compile(pattern, Pattern.CASE_INSENSITIVE)
        } catch (_: PatternSyntaxException) {
            null
        }
    }

    fun loadFromAssets(
        assetManager: AssetManager,
        assetPath: String = "rules/tracking_params.json"
    ) {
        val json = assetManager.open(assetPath).bufferedReader().use { it.readText() }
        loadFromJson(json)
    }

    fun loadFromJson(json: String) {
        val root = JSONObject(json)

        val exactSet = HashSet<String>()
        val exactArr = root.optJSONArray("globalExact")
        if (exactArr != null) {
            for (i in 0 until exactArr.length()) {
                val p = exactArr.optString(i, "").trim().lowercase()
                if (p.isNotEmpty()) {
                    exactSet.add(p)
                }
            }
        }

        val regexList = ArrayList<Pattern>()
        val regexArr = root.optJSONArray("globalRegex")
        if (regexArr != null) {
            for (i in 0 until regexArr.length()) {
                val compiled = compilePattern(regexArr.optString(i, ""))
                if (compiled != null) {
                    regexList.add(compiled)
                }
            }
        }

        val providerList = ArrayList<ProviderRule>()
        val providersArr = root.optJSONArray("providers")
        if (providersArr != null) {
            for (i in 0 until providersArr.length()) {
                val obj = providersArr.optJSONObject(i) ?: continue
                val name = obj.optString("name", "")
                val urlPattern = compilePattern(obj.optString("urlPattern", "")) ?: continue

                val rules = ArrayList<Pattern>()
                val rulesArr = obj.optJSONArray("rules")
                if (rulesArr != null) {
                    for (j in 0 until rulesArr.length()) {
                        val compiled = compilePattern(rulesArr.optString(j, ""))
                        if (compiled != null) {
                            rules.add(compiled)
                        }
                    }
                }
                if (rules.isEmpty()) continue

                val exceptions = ArrayList<Pattern>()
                val excArr = obj.optJSONArray("exceptions")
                if (excArr != null) {
                    for (j in 0 until excArr.length()) {
                        val compiled = compilePattern(excArr.optString(j, ""))
                        if (compiled != null) {
                            exceptions.add(compiled)
                        }
                    }
                }

                providerList.add(
                    ProviderRule(
                        name = name,
                        urlPattern = urlPattern,
                        rules = rules,
                        exceptions = exceptions
                    )
                )
            }
        }

        activeRuleSet = RuleSet(
            globalExact = if (exactSet.isEmpty()) DEFAULT_EXACT_PARAMS else exactSet,
            globalRegex = if (regexList.isEmpty()) DEFAULT_REGEX_PARAMS else regexList,
            providers = providerList
        )
    }

    fun resetToDefaults() {
        activeRuleSet = defaultRuleSet
    }

    fun stripTrackingParams(url: String): StripResult {
        if (url.isEmpty()) {
            return StripResult(url, 0, emptyList())
        }

        val fragmentIndex = url.indexOf('#')
        val urlWithoutFragment = if (fragmentIndex >= 0) url.substring(0, fragmentIndex) else url
        val fragment = if (fragmentIndex >= 0) url.substring(fragmentIndex) else ""

        val queryIndex = urlWithoutFragment.indexOf('?')
        if (queryIndex < 0) {
            return StripResult(url, 0, emptyList())
        }

        val base = urlWithoutFragment.substring(0, queryIndex)
        val query = urlWithoutFragment.substring(queryIndex + 1)
        if (query.isEmpty()) {
            return StripResult(url, 0, emptyList())
        }

        val rules = activeRuleSet
        val matchingProviders = if (rules.providers.isEmpty()) {
            emptyList()
        } else {
            rules.providers.filter { provider ->
                provider.urlPattern.matcher(urlWithoutFragment).find() &&
                    provider.exceptions.none { exc -> exc.matcher(urlWithoutFragment).find() }
            }
        }

        val keptParams = mutableListOf<String>()
        val strippedParams = mutableListOf<String>()

        for (part in query.split('&')) {
            if (part.isEmpty()) {
                continue
            }
            val eqIndex = part.indexOf('=')
            val key = if (eqIndex >= 0) part.substring(0, eqIndex) else part
            val lowerKey = key.lowercase()

            val isGlobalMatch = rules.globalExact.contains(lowerKey) ||
                rules.globalRegex.any { it.matcher(key).matches() }

            val isProviderMatch = !isGlobalMatch && matchingProviders.any { provider ->
                provider.rules.any { it.matcher(key).matches() }
            }

            if (isGlobalMatch || isProviderMatch) {
                strippedParams.add(key)
            } else {
                keptParams.add(part)
            }
        }

        if (strippedParams.isEmpty()) {
            return StripResult(url, 0, emptyList())
        }

        val cleanedUrl = buildString {
            append(base)
            if (keptParams.isNotEmpty()) {
                append('?')
                append(keptParams.joinToString("&"))
            }
            append(fragment)
        }

        return StripResult(
            cleanedUrl = cleanedUrl,
            strippedCount = strippedParams.size,
            strippedParams = strippedParams
        )
    }
}
