package com.pourdata.app.dns

import java.util.Locale
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

data class DnsDecision(
    val blocked: Boolean,
    val matchedRule: String? = null,
    val isDohEndpoint: Boolean = false,
)

class DnsSinkholeEngine {

    private val lock = ReentrantReadWriteLock()
    private val blocklist = HashSet<String>()
    private val whitelist = HashSet<String>()

    fun loadBlocklist(domains: Collection<String>) {
        lock.write {
            blocklist.clear()
            for (domain in domains) {
                val normalized = normalizeDomain(domain)
                if (normalized.isNotEmpty()) {
                    blocklist.add(normalized)
                }
            }
        }
    }

    fun addBlockedDomains(domains: Collection<String>) {
        lock.write {
            for (domain in domains) {
                val normalized = normalizeDomain(domain)
                if (normalized.isNotEmpty()) {
                    blocklist.add(normalized)
                }
            }
        }
    }

    fun setWhitelist(domains: Collection<String>) {
        lock.write {
            whitelist.clear()
            for (domain in domains) {
                val normalized = normalizeDomain(domain)
                if (normalized.isNotEmpty()) {
                    whitelist.add(normalized)
                }
            }
        }
    }

    fun isBlocked(domain: String, blockDoh: Boolean = false): DnsDecision {
        val normalized = normalizeDomain(domain)
        if (normalized.isEmpty()) return DnsDecision(blocked = false)

        lock.read {
            if (findMatchingDomain(normalized, whitelist) != null) {
                return DnsDecision(blocked = false)
            }

            val blockedRule = findMatchingDomain(normalized, blocklist)
            if (blockedRule != null) {
                return DnsDecision(blocked = true, matchedRule = blockedRule)
            }
        }

        if (blockDoh) {
            val dohMatch = findMatchingDomain(normalized, KNOWN_DOH_DOMAINS)
            if (dohMatch != null) {
                return DnsDecision(blocked = true, matchedRule = dohMatch, isDohEndpoint = true)
            }
        }

        return DnsDecision(blocked = false)
    }

    fun blocklistSize(): Int = lock.read { blocklist.size }

    private fun normalizeDomain(domain: String): String {
        return domain.trim().trimEnd('.').lowercase(Locale.ROOT)
    }

    private fun findMatchingDomain(domain: String, set: Set<String>): String? {
        if (set.isEmpty()) return null
        var current = domain
        while (true) {
            if (set.contains(current)) return current
            val dotIndex = current.indexOf('.')
            if (dotIndex < 0 || dotIndex + 1 >= current.length) break
            current = current.substring(dotIndex + 1)
        }
        return null
    }

    companion object {
        const val DOT_PORT = 853

        val KNOWN_DOH_DOMAINS: Set<String> = setOf(
            "dns.google",
            "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "one.one.one.one",
            "doh.opendns.com",
            "dns.quad9.net",
            "dns.adguard.com",
            "dns.adguard-dns.com",
            "dns.nextdns.io",
            "doh.cleanbrowsing.org",
        )
    }
}
