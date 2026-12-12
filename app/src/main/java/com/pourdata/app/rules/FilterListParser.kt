package com.pourdata.app.rules

object FilterListParser {
    private val IGNORED_HOSTS = setOf(
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-allhosts",
        "0.0.0.0"
    )

    private val DOMAIN_REGEX = Regex("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$")

    fun parseHostsOrDomains(rawText: String): Set<String> {
        val domains = linkedSetOf<String>()

        for (rawLine in rawText.lineSequence()) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("!")) {
                continue
            }

            val candidate = extractCandidate(trimmed) ?: continue
            val normalized = candidate.lowercase()

            if (normalized in IGNORED_HOSTS) {
                continue
            }
            if (DOMAIN_REGEX.matches(normalized)) {
                domains.add(normalized)
            }
        }

        return domains
    }

    private fun extractCandidate(line: String): String? {
        // Strip inline comments
        val withoutComment = line.substringBefore('#').substringBefore('!').trim()
        if (withoutComment.isEmpty()) {
            return null
        }

        // AdGuard / ABP format: ||example.com^ or ||example.com^$...
        if (withoutComment.startsWith("||")) {
            val afterPrefix = withoutComment.substring(2)
            val domainPart = afterPrefix.substringBefore('^').substringBefore('$').substringBefore('/')
            return domainPart.takeIf { it.isNotEmpty() }
        }

        // Hosts format: 0.0.0.0 example.com or 127.0.0.1 example.com
        val parts = withoutComment.split(Regex("\\s+"))
        return when {
            parts.size >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1" || parts[0] == "::1" || parts[0] == "::") -> {
                parts[1]
            }
            parts.size == 1 -> parts[0]
            else -> null
        }
    }
}
