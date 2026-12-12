# PourData Architecture (`com.pourdata.app`)

**License:** GPL-3.0-or-later | **SDK:** `minSdk 26` / `targetSdk 35` | **Language:** Kotlin + Jetpack Compose

PourData is a zero-root Android bandwidth-saving and privacy VPN. It operates in two modes so users get immediate ad/tracker blocking and per-app firewalling out of the box, with an opt-in deep HTTP/HTTPS optimization pipeline for maximum data savings.

---

## 1. Dual-Mode Local `VpnService` Overview

### Mode 1: Zero-MITM System-Wide VPN (Default Active, No CA Required)
- **Local `VpnService` (`tun0`)**: Captures IPv4 and IPv6 traffic using a non-blocking NIO/coroutine packet loop. Calls `addDisallowedApplication("com.pourdata.app")` to prevent routing loops.
- **DNS Sinkhole & Private DNS Compatibility**: Intercepts UDP/TCP port 53 packets inside `tun0` and resolves ad, tracker, analytics, and telemetry domains locally (`0.0.0.0` / `::` or `NXDOMAIN`) at ~0ms latency using bundled and updatable filterlists (e.g., Peter Lowe, HaGeZi). DoT/DoH blocking is **disabled by default** (`blockDohDot = false`) for Private DNS compatibility: `PrivateDnsDetector` detects active Android Private DNS, while `TcpRelayManager` and `UdpRelayManager` provide full IPv4/IPv6 relay (passing `TCP/853` through protected sockets and forwarding `A`/`AAAA`/`HTTPS`/`SVCB` bootstrap queries upstream). Optionally, users can enable port 853 blocking to force Automatic Private DNS to fall back to port-53 DNS.
- **Per-App Firewall & Metered Control**: Resolves owning app UID/package via `ConnectivityManager.getConnectionOwnerUid` (Android Q+) and enforces per-app Wi-Fi/Cellular/VPN-bypass rules.

### Mode 2: Deep HTTP/HTTPS Bandwidth Optimizer (Optional Opt-In, User Root CA)
- **Local TLS-Terminating Proxy**: Routes TCP 80/443 streams for non-bypassed apps through an embedded local proxy using a locally generated Root CA installed by the user in Android Settings.
- **Selective QUIC Drop**: Drops UDP 443 (QUIC) for non-bypassed apps in Mode 2 so HTTP/3 cleanly falls back to HTTP/2 over TCP where optimizations apply.
- **Optimization Modules**:
  - **Header Optimization**: Injects `Save-Data: on`, upgrades image `Accept` headers to `image/avif,image/webp,*/*;q=0.8`, and preserves the native Android `User-Agent`.
  - **LocalCDN**: Serves popular JS/CSS libraries (45+ CDN domains, 1,400+ path patterns) from `assets/localcdn/` using `assets/localcdn/mappings.json` with `200 OK` and CORS headers at 0 bytes cellular cost.
  - **Web Font Dropper**: Blocks external `.woff2`/`.woff`/`.ttf`/`.otf` requests while whitelisting icon fonts (Font Awesome, Material Icons/Symbols, Bootstrap Icons, Ionicons).
  - **URL Tracking Parameter Stripper**: Strips tracking query parameters on outbound GET navigations using `assets/rules/tracking_params.json` (ClearURLs, AdGuard, and uBlock Origin rules).
  - **Image Recompression**: Recompresses large JPEG/PNG responses to WebP/AVIF on-device when enabled.
  - **Local Static Asset Cache**: Caches cacheable static assets on disk to eliminate redundant fetches.

---

## 2. Module & Package Layout (`com.pourdata.app`)

```text
com.pourdata.app/
├── vpn/          # PourDataVpnService, TunPacketLoop, IpPacketRouter, UidResolver,
│                 # VpnTileService (Quick Settings), ForegroundNotificationManager
├── dns/          # DnsPacketParser, DnsSinkholeEngine, DotDohBlocker, FilterlistMatcher
├── proxy/        # LocalTcpProxyServer, TlsMitmHandler, RootCaManager, LeafCertCache,
│                 # CertPinningDetector, RawTcpTunnel, HttpPipeline, HeaderOptimizer,
│                 # FontDropper, ImageRecompressor, DiskAssetCache
├── rules/        # UrlParamStripper, PerAppFirewall, DefaultBypassLists, DomainWhitelist
├── cloudflare/   # CloudflareDetector (cookies/headers/paths), CloudflareBypassCache (LRU)
├── localcdn/     # LocalCdnRegistry, LocalCdnMatcher, AssetResponseBuilder
├── data/         # AppDatabase (Room), DAOs, Entities, SettingsRepository (JSON export/import),
│                 # FilterlistUpdateWorker (WorkManager), StatsAggregator
└── ui/           # Compose Material 3 screens: Dashboard, Modules, AppsAndExceptions,
                  # DiagnosticsAndBackup, CaOnboardingWizard, theme/
```

---

## 3. Packet Flow Diagram & Step-by-Step Walkthrough

```text
[App] -> tun0 (IPv4/IPv6, self excluded via addDisallowedApplication)
           │
           ▼
   [IP/TCP/UDP Packet Router]
           │
           ▼
   [App UID Resolver & Per-App Firewall] ──(Blocked on Wi-Fi/Cell)──> [DROP / RST]
           │ (Allowed)
           ├──(UDP/TCP 53)──────────────────> [DNS Sinkhole] ──(Match)──> [Local 0.0.0.0 / NXDOMAIN]
           │                                       └──(Miss)──> [Upstream DNS]
           ├──(TCP 853 / DoH IP in Mode 1/2)──> [Optional DoT/DoH Block] ──> [DROP]
           ├──(UDP 443 QUIC in Mode 2)────────> [Selective QUIC Drop] ────> [DROP -> HTTP/2 Fallback]
           │
           └──(TCP 80 / 443)
                   │
                   ▼
        [Proxy vs. Raw Passthrough Decision Engine]
        Checks: Mode 1? App MITM-bypassed? Default bypass list?
                CloudflareBypassCache? CertPinningBypassTable?
                Non-HTTP protocol (IMAP/SMTP/MQTT)? Streaming media?
                   │
          ┌────────┴────────┐
          │ (Bypass/Mode 1) │ (Mode 2 Intercept)
          ▼                 ▼
   [Raw TCP Tunnel]   [Local TLS Proxy] (Dynamic Leaf Cert; Pinning failure -> Bypass Table + Retry)
                            │
                            ▼
                 [Mode 2 HTTP Optimization Pipeline]
                 1. URL Tracking Param Stripper (GET)
                 2. Cloudflare Cookie/Header/Path Check ──(CF detected)──> [Passthrough + Cache Domain]
                 3. LocalCDN Matcher ─────────────────────(Hit)──────────> [200 OK from assets/localcdn/]
                 4. Local Disk Cache ─────────────────────(Hit)──────────> [200 OK from Disk]
                 5. Web Font Dropper (keep icon fonts) ───(Blocked)──────> [Empty 200/404]
                 6. Header Optimizer (Save-Data, Accept)
                 7. Upstream Forwarder
                 8. Response Inspector:
                    - CF challenge/cookie? -> Add to CloudflareBypassCache
                    - Large JPEG/PNG?      -> Image Recompression (WebP/AVIF)
                    - Cacheable static?    -> Store in Local Disk Cache
```

### Walkthrough
1. **TUN Capture**: `PourDataVpnService` configures `tun0` with IPv4/IPv6 routes and excludes `com.pourdata.app` via `addDisallowedApplication`.
2. **Routing & Firewall**: `IpPacketRouter` parses IP/TCP/UDP headers. `UidResolver` maps the 5-tuple to an app UID/package and enforces per-app Wi-Fi/Cellular rules.
3. **DNS & QUIC Control**: Port 53 traffic hits `DnsSinkholeEngine` (~0ms local block on match). If enabled, DoT (853) and known DoH endpoints are dropped. In Mode 2, UDP 443 (QUIC) is dropped for non-bypassed apps to force HTTP/2 over TCP.
4. **Proxy vs. Passthrough Decision**: TCP 80/443 connections are evaluated against Mode, per-app MITM bypass, default system/banking/streaming bypass lists, `CloudflareBypassCache`, `CertPinningBypassTable`, and initial SNI/protocol bytes (immediately tunneling non-HTTP protocols).
5. **TLS Termination & Pinning Recovery**: For intercepted connections, `TlsMitmHandler` presents a dynamic leaf cert signed by the local Root CA. If the client sends `bad_certificate`/`certificate_unknown` or an immediate RST after `ServerHello`, `(appPackage, sniHostname)` is persisted to `CertPinningBypassTable` and retried via `RawTcpTunnel`.
6. **HTTP Pipeline**: Requests pass sequentially through `UrlParamStripper`, `CloudflareDetector`, `LocalCdnMatcher`, `DiskAssetCache`, `FontDropper`, and `HeaderOptimizer` before forwarding upstream. Responses are inspected for Cloudflare challenges/cookies, optional image recompression, and disk caching.

---

## 4. Data Persistence & Observability

- **Room Database (`AppDatabase`)**:
  - `AppRuleEntity`: Per-app VPN bypass, MITM bypass, Wi-Fi/Cellular firewall flags.
  - `BypassHostEntity`: Auto-detected Cloudflare domains and `(appPackage, sniHostname)` cert-pinning bypass entries, plus user domain whitelist.
  - `TrafficStatsEntity`: Daily aggregated metrics (bytes saved, latency saved, trackers blocked, LocalCDN hits, fonts dropped, params stripped) powering the 14-day Dashboard chart.
  - `ConnectionLogEntity`: Ring-buffered live connection log (Blocked / LocalCDN / Bypassed / Passthrough).
- **Settings & Backup (`SettingsRepository`)**: Stores module toggles and preferences; supports full **JSON export/import** for backup and restore.
- **Background Filterlist Updates (`FilterlistUpdateWorker`)**: `WorkManager` periodic job that downloads and validates updated hosts/domain lists on unmetered/configured networks.
- **System Integration**:
  - **Foreground Notification**: Persistent low-priority notification displaying active mode, live session data saved, and Pause/Resume actions.
  - **Quick Settings (`VpnTileService`)**: Android Quick Settings tile for one-tap VPN toggle.
