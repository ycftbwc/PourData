package com.pourdata.app.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.DataSaverOn
import androidx.compose.material.icons.rounded.FontDownloadOff
import androidx.compose.material.icons.rounded.LinkOff
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.pourdata.app.data.AppSettings
import com.pourdata.app.data.DailyStatEntity
import com.pourdata.app.data.TopSavingItem
import com.pourdata.app.vpn.PrivateDnsStatus
import com.pourdata.app.vpn.VpnMode
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DashboardScreen(
    viewModel: PourDataViewModel,
    onToggleVpn: () -> Unit
) {
    val vpnStatus by viewModel.vpnStatus.collectAsState()
    val settings by viewModel.settings.collectAsState()
    val sessionStats by viewModel.sessionStats.collectAsState()
    val last14Days by viewModel.last14Days.collectAsState()
    val topApps by viewModel.topApps.collectAsState()
    val topDomains by viewModel.topDomains.collectAsState()
    val detectedPrivateDns by viewModel.privateDnsStatus.collectAsState()
    val caCertInstalled by viewModel.caCertInstalled.collectAsState()

    val fontScale = LocalDensity.current.fontScale
    val configuration = LocalConfiguration.current
    val isCompactOrHighScale = fontScale >= 1.3f || configuration.screenWidthDp < 360

    val isRunning = vpnStatus.isRunning
    val effectiveMode = if (settings.deepOptimizationEnabled) VpnMode.DEEP_OPTIMIZATION else VpnMode.DNS_ONLY
    val privateDns = if (isRunning) vpnStatus.privateDnsStatus else detectedPrivateDns

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Master VPN Toggle Card
        val cardColor by animateColorAsState(
            targetValue = if (isRunning) {
                MaterialTheme.colorScheme.primaryContainer
            } else {
                MaterialTheme.colorScheme.surfaceVariant
            },
            label = "vpnCardColor"
        )
        val badgeColor by animateColorAsState(
            targetValue = if (isRunning) Color(0xFF2E7D32) else MaterialTheme.colorScheme.outline,
            label = "vpnBadgeColor"
        )

        Card(
            colors = CardDefaults.cardColors(containerColor = cardColor),
            shape = RoundedCornerShape(20.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(12.dp)
                                .clip(CircleShape)
                                .background(badgeColor)
                        )
                        Text(
                            text = if (isRunning) "PourData Active" else "PourData Paused",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold
                        )
                    }

                    Surface(
                        shape = RoundedCornerShape(50),
                        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.7f)
                    ) {
                        Text(
                            text = if (effectiveMode == VpnMode.DEEP_OPTIMIZATION) {
                                "Mode 2: Deep Optimization"
                            } else {
                                "Mode 1: DNS-Only"
                            },
                            style = MaterialTheme.typography.labelMedium,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }

                Text(
                    text = if (isRunning) {
                        "Local VPN tunnel is active. Active proxy sessions: ${vpnStatus.activeSessions}"
                    } else {
                        "Tap below to start local data-saving VPN. No root required."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Button(
                    onClick = onToggleVpn,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (isRunning) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.primary
                        }
                    )
                ) {
                    Icon(
                        imageVector = Icons.Rounded.PowerSettingsNew,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(if (isRunning) "Stop PourData VPN" else "Start PourData VPN")
                }

                if (isRunning && !settings.deepOptimizationEnabled) {
                    val modeTip = if (privateDns.isActive) {
                        "Private DNS is active (port-53 DNS blocked/hidden). Enable Mode 2: Deep Optimization in Modules to optimize & log HTTP/HTTPS traffic."
                    } else if (!caCertInstalled) {
                        "DNS-Only mode active. Install Root CA and enable Mode 2 in Modules to optimize HTTP/HTTPS traffic."
                    } else {
                        "DNS-Only mode active. Enable Mode 2: Deep Optimization in Modules to optimize & log HTTP/HTTPS traffic."
                    }
                    Text(
                        text = modeTip,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onPrimaryContainer
                    )
                }

                Text(
                    text = "Tip: Add the PourData Quick Settings tile from your notification shade for 1-tap toggle.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // Private DNS Status & Compatibility Card
        PrivateDnsInfoCard(
            status = privateDns,
            settings = settings,
            onBlockDohDotChanged = { block ->
                viewModel.updateSettings { it.copy(blockDohDot = block) }
            }
        )

        // Live Stats Grid (adaptive 1-col or 2-col cards)
        Text(
            text = "Live Session Savings",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold
        )

        if (isCompactOrHighScale) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                StatCard(
                    title = "Data Saved",
                    value = formatBytes(sessionStats.bytesSaved),
                    icon = Icons.Rounded.DataSaverOn,
                    modifier = Modifier.fillMaxWidth()
                )
                StatCard(
                    title = "Time Saved",
                    value = formatLatency(sessionStats.latencySavedMs),
                    icon = Icons.Rounded.Speed,
                    modifier = Modifier.fillMaxWidth()
                )
                StatCard(
                    title = "Trackers Blocked",
                    value = sessionStats.trackersBlocked.toString(),
                    icon = Icons.Rounded.Block,
                    modifier = Modifier.fillMaxWidth()
                )
                StatCard(
                    title = "LocalCDN Hits",
                    value = sessionStats.localCdnHits.toString(),
                    icon = Icons.Rounded.Bolt,
                    modifier = Modifier.fillMaxWidth()
                )
                StatCard(
                    title = "Fonts Dropped",
                    value = sessionStats.fontsDropped.toString(),
                    icon = Icons.Rounded.FontDownloadOff,
                    modifier = Modifier.fillMaxWidth()
                )
                StatCard(
                    title = "Params Stripped",
                    value = sessionStats.paramsStripped.toString(),
                    icon = Icons.Rounded.LinkOff,
                    modifier = Modifier.fillMaxWidth()
                )
                StatCard(
                    title = "Requests",
                    value = sessionStats.totalRequests.toString(),
                    icon = Icons.Rounded.Bolt,
                    modifier = Modifier.fillMaxWidth()
                )
                StatCard(
                    title = "Headers Optimized",
                    value = sessionStats.headersOptimized.toString(),
                    icon = Icons.Rounded.DataSaverOn,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    StatCard(
                        title = "Requests",
                        value = sessionStats.totalRequests.toString(),
                        icon = Icons.Rounded.Bolt,
                        modifier = Modifier.weight(1f)
                    )
                    StatCard(
                        title = "Headers Optimized",
                        value = sessionStats.headersOptimized.toString(),
                        icon = Icons.Rounded.DataSaverOn,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    StatCard(
                        title = "Data Saved",
                        value = formatBytes(sessionStats.bytesSaved),
                        icon = Icons.Rounded.DataSaverOn,
                        modifier = Modifier.weight(1f)
                    )
                    StatCard(
                        title = "Time Saved",
                        value = formatLatency(sessionStats.latencySavedMs),
                        icon = Icons.Rounded.Speed,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    StatCard(
                        title = "Trackers Blocked",
                        value = sessionStats.trackersBlocked.toString(),
                        icon = Icons.Rounded.Block,
                        modifier = Modifier.weight(1f)
                    )
                    StatCard(
                        title = "LocalCDN Hits",
                        value = sessionStats.localCdnHits.toString(),
                        icon = Icons.Rounded.Bolt,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    StatCard(
                        title = "Fonts Dropped",
                        value = sessionStats.fontsDropped.toString(),
                        icon = Icons.Rounded.FontDownloadOff,
                        modifier = Modifier.weight(1f)
                    )
                    StatCard(
                        title = "Params Stripped",
                        value = sessionStats.paramsStripped.toString(),
                        icon = Icons.Rounded.LinkOff,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // 14-Day Bar Chart
        Text(
            text = "14-Day Data Savings",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold
        )
        DailySavingsChartCard(days = last14Days)

        // Top Data-Saving Apps & Domains
        Text(
            text = "Top Data-Saving Apps",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold
        )
        TopSavingsCard(
            items = topApps,
            emptyMessage = "No app savings recorded yet.",
            icon = Icons.Rounded.Shield
        )

        Text(
            text = "Top Optimized Domains",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold
        )
        TopSavingsCard(
            items = topDomains,
            emptyMessage = "No domain savings recorded yet.",
            icon = Icons.Rounded.CleaningServices
        )

        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun StatCard(
    title: String,
    value: String,
    icon: ImageVector,
    modifier: Modifier = Modifier
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Text(
                text = value,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DailySavingsChartCard(days: List<DailyStatEntity>) {
    val fontScale = LocalDensity.current.fontScale
    val chartHeight = (130 * fontScale.coerceIn(1f, 1.5f)).dp

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            if (days.isEmpty() || days.all { it.bytesSaved == 0L }) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 120.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "No daily history yet. Start PourData to track savings.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                val maxBytes = days.maxOf { it.bytesSaved }.coerceAtLeast(1L)
                val barColor = MaterialTheme.colorScheme.primary
                val trackColor = MaterialTheme.colorScheme.surfaceVariant

                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "Peak: ${formatBytes(maxBytes)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = "Total: ${formatBytes(days.sumOf { it.bytesSaved })}",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary
                    )
                }

                Spacer(Modifier.height(12.dp))

                Canvas(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(chartHeight)
                ) {
                    val count = days.size.coerceAtLeast(1)
                    val slotWidth = size.width / count
                    val barWidth = (slotWidth * 0.6f).coerceAtLeast(4f)
                    val corner = CornerRadius(6f, 6f)

                    days.forEachIndexed { index, day ->
                        val ratio = (day.bytesSaved.toFloat() / maxBytes.toFloat()).coerceIn(0f, 1f)
                        val barHeight = (size.height * ratio).coerceAtLeast(if (day.bytesSaved > 0) 6f else 2f)
                        val x = index * slotWidth + (slotWidth - barWidth) / 2f

                        drawRoundRect(
                            color = trackColor,
                            topLeft = Offset(x, 0f),
                            size = Size(barWidth, size.height),
                            cornerRadius = corner
                        )
                        drawRoundRect(
                            color = barColor,
                            topLeft = Offset(x, size.height - barHeight),
                            size = Size(barWidth, barHeight),
                            cornerRadius = corner
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun TopSavingsCard(
    items: List<TopSavingItem>,
    emptyMessage: String,
    icon: ImageVector
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp)
    ) {
        if (items.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                contentAlignment = Alignment.CenterStart
            ) {
                Text(
                    text = emptyMessage,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            Column(modifier = Modifier.padding(12.dp)) {
                items.forEachIndexed { index, item ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier
                                .weight(1f)
                                .padding(end = 8.dp)
                        ) {
                            Icon(
                                imageVector = icon,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(18.dp)
                            )
                            Column {
                                Text(
                                    text = item.label,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Medium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${item.hitCount} optimizations",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        Text(
                            text = formatBytes(item.totalBytesSaved),
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    if (index < items.lastIndex) {
                        HorizontalDivider()
                    }
                }
            }
        }
    }
}

@Composable
internal fun PrivateDnsInfoCard(
    status: PrivateDnsStatus,
    settings: AppSettings,
    onBlockDohDotChanged: (Boolean) -> Unit
) {
    val statusLabel = when {
        status.isActive && status.isStrictMode ->
            "Private DNS: Strict Mode (${status.serverName})"
        status.isActive ->
            "Private DNS: Automatic (DoT :853 Active)"
        else ->
            "Private DNS: Off / Standard DNS"
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (status.isActive) {
                MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.5f)
            } else {
                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
            }
        )
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = statusLabel,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text = "When Android Private DNS (DNS-over-TLS on port 853) is active, queries are encrypted before entering the VPN tunnel so port-53 DNS filtering cannot inspect them.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Text(
                text = "Private DNS compatibility",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                RadioButton(
                    selected = !settings.blockDohDot,
                    onClick = { onBlockDohDotChanged(false) }
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Pass through DoT untouched (Default — Connectivity Guaranteed)",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        text = "Allows TCP/853 through protected sockets so Private DNS works normally.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                RadioButton(
                    selected = settings.blockDohDot,
                    onClick = { onBlockDohDotChanged(true) }
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Block port 853 to force plaintext DNS fallback",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        text = "Sends TCP RST on port 853 so Automatic Private DNS falls back to in-tunnel port 53 filtering.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            if (settings.blockDohDot && status.isStrictMode) {
                Text(
                    text = "Warning: Strict-mode Private DNS (${status.serverName}) will fail to connect if port 853 is blocked.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
    }
}

internal fun formatBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
    val mb = kb / 1024.0
    if (mb < 1024.0) return String.format(Locale.US, "%.2f MB", mb)
    val gb = mb / 1024.0
    return String.format(Locale.US, "%.2f GB", gb)
}

private fun formatLatency(ms: Long): String {
    if (ms < 1000L) return "${ms} ms"
    val sec = ms / 1000.0
    if (sec < 60.0) return String.format(Locale.US, "%.1f s", sec)
    val min = sec / 60.0
    return String.format(Locale.US, "%.1f min", min)
}
