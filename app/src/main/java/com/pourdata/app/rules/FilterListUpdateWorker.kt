package com.pourdata.app.rules

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.pourdata.app.data.PourDataDatabase
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit

class FilterListUpdateWorker(
    appContext: Context,
    workerParams: WorkerParameters
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        val db = PourDataDatabase.getInstance(applicationContext)
        val dao = db.filterListDao()
        val enabledLists = dao.getAll().filter { it.enabled }

        val filtersDir = File(applicationContext.filesDir, "filters").apply { mkdirs() }

        for (item in enabledLists) {
            try {
                val rawText = when {
                    item.url.startsWith("asset://") -> {
                        val assetPath = item.url.removePrefix("asset://")
                        applicationContext.assets.open(assetPath).bufferedReader().use { it.readText() }
                    }
                    item.url.startsWith("https://") || item.url.startsWith("http://") -> {
                        fetchRemoteText(item.url)
                    }
                    else -> {
                        throw IllegalArgumentException("Unsupported URL scheme: ${item.url}")
                    }
                }

                val domains = FilterListParser.parseHostsOrDomains(rawText)
                val cacheFile = File(filtersDir, "${item.id}.txt")
                cacheFile.writeText(domains.joinToString("\n"))

                dao.upsert(
                    item.copy(
                        domainCount = domains.size,
                        lastUpdatedMs = System.currentTimeMillis(),
                        lastStatus = "Updated"
                    )
                )
            } catch (e: Exception) {
                val msg = e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
                dao.upsert(
                    item.copy(
                        lastStatus = "Error: $msg"
                    )
                )
            }
        }

        return Result.success()
    }

    private fun fetchRemoteText(urlString: String): String {
        val connection = (URL(urlString).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15000
            readTimeout = 20000
            requestMethod = "GET"
            instanceFollowRedirects = true
        }
        return try {
            val code = connection.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code")
            }
            connection.inputStream.bufferedReader().use { it.readText() }
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        const val WORK_NAME = "pourdata_filterlist_update"

        fun schedulePeriodic(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.UNMETERED)
                .build()

            val request = PeriodicWorkRequestBuilder<FilterListUpdateWorker>(24, TimeUnit.HOURS)
                .setConstraints(constraints)
                .build()

            WorkManager.getInstance(context.applicationContext).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request
            )
        }

        fun runNow(context: Context) {
            val request = OneTimeWorkRequestBuilder<FilterListUpdateWorker>().build()

            WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
                WORK_NAME,
                ExistingWorkPolicy.REPLACE,
                request
            )
        }

        fun loadCachedDomains(context: Context): Set<String> {
            val domains = linkedSetOf<String>()

            runCatching {
                context.assets.open("filters/default_blocklist.txt").bufferedReader().use { reader ->
                    domains.addAll(FilterListParser.parseHostsOrDomains(reader.readText()))
                }
            }

            val filtersDir = File(context.filesDir, "filters")
            if (filtersDir.exists() && filtersDir.isDirectory) {
                filtersDir.listFiles { file -> file.isFile && file.extension == "txt" }?.forEach { file ->
                    runCatching {
                        domains.addAll(FilterListParser.parseHostsOrDomains(file.readText()))
                    }
                }
            }

            return domains
        }
    }
}
