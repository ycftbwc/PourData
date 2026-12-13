package com.pourdata.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ModulesScreen(viewModel: PourDataViewModel) {
    val settings by viewModel.settings.collectAsState()
    val caCertInstalled by viewModel.caCertInstalled.collectAsState()
    val cacheSizeBytes by viewModel.cacheSizeBytes.collectAsState()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Mode 2 Master Toggle
        Card(
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(
                containerColor = if (settings.deepOptimizationEnabled) {
                    MaterialTheme.colorScheme.primaryContainer
                } else {
                    MaterialTheme.colorScheme.surfaceVariant
                }
            ),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                        Text(
                            text = "Mode 2: Deep HTTP/HTTPS Optimization",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Enables LocalCDN, header optimization, font dropping, URL param stripping, and static asset caching.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = settings.deepOptimizationEnabled,
                        onCheckedChange = { checked ->
                            viewModel.updateSettings { it.copy(deepOptimizationEnabled = checked) }
                        }
                    )
                }

                if (!caCertInstalled) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(top = 4.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Warning,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = "Root CA certificate is not installed. Go to Diagnostics & Backup to export and install it for HTTPS optimization.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        }

        // DNS Ad/Tracker Blocker + Sub-toggle
        ModuleSwitchCard(
            title = "DNS Ad & Tracker Blocker",
            description = "Sinkholes ads, analytics, and telemetry domains at the DNS layer (Mode 1 & Mode 2).",
            checked = settings.dnsAdBlockerEnabled,
            onCheckedChange = { checked ->
                viewModel.updateSettings { it.copy(dnsAdBlockerEnabled = checked) }
            },
            subContent = {
                SubToggleRow(
                    title = "Block Port 853 (Force Plaintext DNS Fallback)",
                    description = "Sends TCP RST on port 853 so Automatic Private DNS falls back to in-tunnel port 53 filtering. Off by default to guarantee connectivity.",
                    checked = settings.blockDohDot,
                    enabled = settings.dnsAdBlockerEnabled,
                    onCheckedChange = { checked ->
                        viewModel.updateSettings { it.copy(blockDohDot = checked) }
                    }
                )
            }
        )

        // Header Optimization
        ModuleSwitchCard(
            title = "Header Optimization",
            description = "Injects Save-Data: on and prefers AVIF/WebP in Accept headers while preserving native User-Agent.",
            checked = settings.headerOptimizationEnabled,
            onCheckedChange = { checked ->
                viewModel.updateSettings { it.copy(headerOptimizationEnabled = checked) }
            }
        )

        // LocalCDN Engine
        ModuleSwitchCard(
            title = "LocalCDN Engine",
            description = "Serves common JS/CSS libraries locally at zero bandwidth cost.",
            checked = settings.localCdnEnabled,
            onCheckedChange = { checked ->
                viewModel.updateSettings { it.copy(localCdnEnabled = checked) }
            },
            subContent = {
                SubToggleRow(
                    title = "Allow Closest Version Fallback",
                    description = "Enabled by default and paired with CDN SRI (integrity) attribute stripping so sites like localcdn.org/test/ work seamlessly. Disable to require exact library version matches.",
                    checked = settings.localCdnAllowVersionFallback,
                    enabled = settings.localCdnEnabled,
                    onCheckedChange = { checked ->
                        viewModel.updateSettings { it.copy(localCdnAllowVersionFallback = checked) }
                    }
                )
            }
        )

        // Web Font Dropper + Sub-toggle
        ModuleSwitchCard(
            title = "Web Font Dropper",
            description = "Drops heavy .woff/.woff2/.ttf/.otf web fonts to save data and speed up page rendering.",
            checked = settings.webFontDropperEnabled,
            onCheckedChange = { checked ->
                viewModel.updateSettings { it.copy(webFontDropperEnabled = checked) }
            },
            subContent = {
                SubToggleRow(
                    title = "Keep Icon Fonts",
                    description = "Preserves Font Awesome, Material Icons, Bootstrap Icons, etc.",
                    checked = settings.keepIconFonts,
                    enabled = settings.webFontDropperEnabled,
                    onCheckedChange = { checked ->
                        viewModel.updateSettings { it.copy(keepIconFonts = checked) }
                    }
                )
            }
        )

        // URL Tracking Parameter Stripper
        ModuleSwitchCard(
            title = "URL Tracking Parameter Stripper",
            description = "Strips utm_*, fbclid, gclid, and similar tracking parameters from requests.",
            checked = settings.urlParamStripperEnabled,
            onCheckedChange = { checked ->
                viewModel.updateSettings { it.copy(urlParamStripperEnabled = checked) }
            }
        )

        // Local Static Asset Cache
        ModuleSwitchCard(
            title = "Local Static Asset Cache",
            description = "Caches cacheable static assets locally on device.",
            checked = settings.localResponseCacheEnabled,
            onCheckedChange = { checked ->
                viewModel.updateSettings { it.copy(localResponseCacheEnabled = checked) }
            },
            subContent = {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Cache size: ${formatBytes(cacheSizeBytes)}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.align(Alignment.CenterVertically)
                    )
                    OutlinedButton(onClick = { viewModel.clearHttpCache() }) {
                        Text("Clear Cache")
                    }
                }
            }
        )

        // Image Recompression
        ModuleSwitchCard(
            title = "Image Recompression",
            description = "Optional JPEG recompression to reduce image payload size.",
            checked = settings.imageRecompressionEnabled,
            onCheckedChange = { checked ->
                viewModel.updateSettings { it.copy(imageRecompressionEnabled = checked) }
            }
        )

        // Drop QUIC (UDP 443)
        ModuleSwitchCard(
            title = "Drop QUIC (UDP 443) in Deep Mode",
            description = "Encourages HTTP/2 over TCP so Deep Optimization can inspect and optimize traffic.",
            checked = settings.dropQuicInDeepMode,
            onCheckedChange = { checked ->
                viewModel.updateSettings { it.copy(dropQuicInDeepMode = checked) }
            }
        )

        // Anti-Breakage Safeguards
        Text(
            text = "Anti-Breakage Safeguards",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(top = 6.dp)
        )

        ModuleSwitchCard(
            title = "Auto-Bypass Cloudflare",
            description = "Automatically bypasses Cloudflare Turnstile/Challenge hosts to prevent verification loops.",
            checked = settings.autoBypassCloudflare,
            onCheckedChange = { checked ->
                viewModel.updateSettings { it.copy(autoBypassCloudflare = checked) }
            }
        )

        ModuleSwitchCard(
            title = "Auto-Bypass TLS Cert Pinning",
            description = "Automatically bypasses hosts/apps that fail TLS handshake due to certificate pinning.",
            checked = settings.autoBypassCertPinning,
            onCheckedChange = { checked ->
                viewModel.updateSettings { it.copy(autoBypassCertPinning = checked) }
            }
        )

        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun ModuleSwitchCard(
    title: String,
    description: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    subContent: (@Composable () -> Unit)? = null
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = description,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = checked,
                    onCheckedChange = onCheckedChange
                )
            }

            if (subContent != null) {
                HorizontalDivider()
                subContent()
            }
        }
    }
}

@Composable
private fun SubToggleRow(
    title: String,
    description: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium
            )
            Text(
                text = description,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(
            checked = checked,
            enabled = enabled,
            onCheckedChange = onCheckedChange
        )
    }
}
