# PourData

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

**PourData** is an open-source Android bandwidth-saving and ad/tracker-blocking VPN application (`com.pourdata.app`, `minSdk 26`, `targetSdk 35`). It operates without root access using Android's `VpnService` to reduce mobile data usage, block ads and trackers, and optimize HTTP/HTTPS traffic.

---

## 1. Overview & Features

PourData provides a two-tier architecture so you can choose between zero-MITM network-level filtering or deep HTTP/HTTPS optimization, backed by automatic anti-breakage safeguards.

### Mode 1: Zero-MITM VPN (Default)
* **DNS Sinkhole:** Intercepts DNS queries (`UDP/53`) inside the VPN tunnel and blocks known ad, tracker, and telemetry domains with `NXDOMAIN` responses—before any connection is established.
* **Private DNS (DNS-over-TLS / Port 853) Compatibility:** By default, **Private DNS Compatibility** is set to **Pass through DoT untouched** (`blockDohDot = false`). PourData relays `TCP/853` (IPv4 & IPv6) through protected sockets and forwards `A`/`AAAA`/`HTTPS`/`SVCB` bootstrap queries for the Private DNS provider hostname upstream, ensuring both Automatic and Strict Private DNS never lose connectivity. When Private DNS is active, Android encrypts DNS queries on port 853, bypassing port-53 DNS sinkhole inspection. Two compatibility modes are surfaced in **Dashboard** & **Diagnostics**:
  1. **Pass through DoT untouched (Default):** Connectivity guaranteed for both Automatic and Strict Private DNS; Mode 2 HTTP/HTTPS optimizations and per-app firewall still work.
  2. **Block port 853 (Force plaintext DNS fallback):** Forces Automatic/Opportunistic Private DNS to fall back to standard port-53 DNS inside the VPN tunnel so the DNS sinkhole can filter queries (*Warning:* Strict-mode Private DNS with a custom hostname will not fall back and will fail to resolve).
* **Per-App Metered Firewall:** Restricts background or unwanted apps from consuming mobile data on metered networks using `VpnService.Builder.addDisallowedApplication()`.

### Mode 2: Optional Deep HTTP/HTTPS Optimizer
When enabled (with the user-installed Root CA), PourData routes HTTP (`TCP/80`) and HTTPS (`TCP/443`) traffic through a local TLS proxy (`LocalTlsProxyServer`) to apply bandwidth-saving transformations:
* **Header Optimization:** Strips unnecessary tracking headers and advertises `Accept-Encoding: br, gzip, deflate` and `Save-Data: on`.
* **Expanded LocalCDN Coverage:** Serves popular JavaScript/CSS libraries and frameworks directly from local assets with zero upstream bandwidth. Generated at build time via `python3 tools/build_localcdn.py` from **LocalCDN** (`GPL-3.0`, `codeberg.org/nobody/LocalCDN`), supporting 45+ CDN domains and 1,400+ path patterns with `.jsm` → `application/javascript` MIME handling, SRI-safe exact version matching by default, and optional closest-version fallback.
* **Web Font Dropper with Icon Font Whitelist:** Drops heavy decorative web fonts (`.woff2`, `.woff`, `.ttf`, `.otf`) while whitelisting icon fonts (e.g., FontAwesome, Material Icons) so UI icons remain intact.
* **Extended URL Tracking Parameter Stripper:** Removes known tracking query parameters from outbound requests using `app/src/main/assets/rules/tracking_params.json` (global exact, global regex, and per-host/provider rules with exceptions). Generated at build time via `python3 tools/build_tracking_params.py`, combining **ClearURLs** (`LGPL-3.0`), **AdGuard URL Tracking Filter** (`GPL-3.0`), and **uBlock Origin** (`GPL-3.0`) rules.
* **Local Static Asset Cache:** Caches static assets locally on-device to eliminate redundant downloads.
* **Optional Image Recompression:** Recompresses eligible images to reduce payload size on slow or metered connections.

### Anti-Breakage Safeguards
* **Automatic Cloudflare Bypass:** Detects Cloudflare-protected endpoints and bypasses deep inspection automatically to prevent challenge loops.
* **Automatic TLS Cert-Pinning Bypass:** Detects TLS handshake failures caused by app certificate pinning and automatically falls back to direct passthrough for that host.
* **Non-HTTP Protocol Passthrough:** Passes non-HTTP/HTTPS protocols (e.g., SSH, IMAP, MQTT, QUIC/UDP) directly without interference.

---

## 2. Architecture

PourData separates its packet-level VPN tunnel (`PourDataVpnService`), DNS sinkhole, and local TLS proxy (`LocalTlsProxyServer`) into modular components with clear data flows.

For a detailed breakdown of the packet routing, proxy pipeline, and certificate management, see **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## 3. Build Instructions

### Prerequisites
* **JDK 17** or **JDK 21**
* **Android SDK 35** (with Android SDK Build-Tools and Platform-Tools)

### Build & Test Commands
Run the unit test suite:
```bash
./gradlew testDebugUnitTest
```

Build the debug APK:
```bash
./gradlew assembleDebug
```

The compiled APK will be output to:
`app/build/outputs/apk/debug/app-debug.apk`

### Continuous Integration
Builds and unit tests are automatically verified on push and pull requests via **GitHub Actions** (see `.github/workflows/`).

---

## 4. ADB Install & Run Instructions

1. **Install the debug APK** onto a connected device or emulator:
   ```bash
   adb install -r app/build/outputs/apk/debug/app-debug.apk
   ```

2. **Launch the app** (`MainActivity`):
   ```bash
   adb shell am start -n com.pourdata.app/.MainActivity
   ```

3. **Inspect live logs** from the VPN service and local TLS proxy:
   ```bash
   adb logcat -s PourDataVpnService LocalTlsProxyServer
   ```

---

## 5. Optional Mode 2: Root CA Certificate Setup Guide

Mode 1 works out of the box with no certificate setup. To enable **Mode 2 (Deep HTTP/HTTPS Optimizer)**, you must export and install PourData's locally generated Root CA certificate:

1. Open **PourData** and tap **Export CA Certificate** from the Mode 2 settings or CA onboarding screen. This uses Android's Storage Access Framework (`ACTION_CREATE_DOCUMENT`) to save `pourdata-ca.crt` directly to your chosen device storage location (no share sheet or Bluetooth menu).
2. Tap **Install Certificate (Settings)** in PourData (or manually open Android **Settings** -> **Security** -> **Encryption & credentials** -> **Install a certificate** -> **CA certificate** on Android 11+).
3. Tap **Install anyway** if prompted with the system warning, then select the saved `pourdata-ca.crt` file.
4. Return to **PourData** and toggle **Mode 2 (Deep HTTP/HTTPS Optimizer)** on.

> **Note for Android 7+ (API 24+):** By default, Android apps targeting API 24+ only trust system-preinstalled CAs and ignore user-installed CA certificates unless explicitly opted in via their Network Security Configuration. For apps that reject the user-installed CA or enforce certificate pinning, PourData's **Automatic TLS Cert-Pinning Bypass** will detect the handshake failure and seamlessly fall back to direct passthrough.

### Root auto-install (Magisk/KernelSU/APatch)
On rooted devices with plain `su` granted to PourData (via **Magisk**, **KernelSU**, or **APatch**—no Magisk module required), open **Diagnostics & Backup** and tap **Install automatically (root)** in the Root CA card:
* PourData computes the OpenSSL `subject_hash_old` filename (`<hash>.0`) and overlays the system trust store (`/system/etc/security/cacerts`, plus `/apex/com.android.conscrypt/cacerts` bind-mounts on Android 14+) using `tmpfs`.
* **Not persistent across reboots:** Because this uses a `tmpfs`/bind-mount overlay rather than modifying `/system` or installing a root module, the system CA is cleared on reboot. Simply tap **Install automatically (root)** again after booting to re-apply it.
* Requires granting superuser (`su`) permission to PourData; on non-rooted devices, use the standard **Save CA Certificate (.crt)** + **Install Certificate (Settings)** flow above.

---

## 6. Verification Checklist

Use this checklist to verify that all core PourData features are working as expected:

- [ ] **Unit Tests:** `./gradlew testDebugUnitTest` completes with all tests passing.
- [ ] **DNS Sinkhole:** Enable Mode 1 VPN, visit or query a known ad/tracker domain, and verify it is blocked (`NXDOMAIN`) in `adb logcat -s PourDataVpnService`.
- [ ] **LocalCDN Hits:** Enable Mode 2, load a page referencing a supported CDN library, and confirm local asset serving in `adb logcat -s LocalTlsProxyServer`.
- [ ] **Cloudflare Bypass:** Visit a Cloudflare-protected site with Mode 2 enabled and confirm the site loads normally without infinite challenge loops.
- [ ] **Quick Settings Tile:** Pull down the Android Quick Settings shade, add the **PourData** tile, and verify you can toggle the VPN on/off from the shade.

---

## 7. Credits & Third-Party Rulesets

PourData incorporates or derives data, rulesets, and bundled resources from the following open-source projects (see [NOTICE](NOTICE) for full attributions and license details):

* **ClearURLs** (`LGPL-3.0`) — URL tracking parameter stripping rules.
* **AdGuard URL Tracking Filter** (`GPL-3.0`) — `$removeparam` tracking parameter rules.
* **uBlock Origin Privacy Filters** (`GPL-3.0`) — `$removeparam` tracking parameter rules.
* **LocalCDN** (`GPL-3.0-or-later`) — CDN domain/path mappings and bundled JS/CSS framework resources.

---

## 8. License

PourData is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`).

See [LICENSE](LICENSE) for the full license text.
