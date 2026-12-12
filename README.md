# PourData

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

**PourData** is an open-source Android bandwidth-saving and ad/tracker-blocking VPN application (`com.pourdata.app`, `minSdk 26`, `targetSdk 35`). It operates without root access using Android's `VpnService` to reduce mobile data usage, block ads and trackers, and optimize HTTP/HTTPS traffic.

---

## 1. Overview & Features

PourData provides a two-tier architecture so you can choose between zero-MITM network-level filtering or deep HTTP/HTTPS optimization, backed by automatic anti-breakage safeguards.

### Mode 1: Zero-MITM VPN (Default)
* **DNS Sinkhole:** Intercepts DNS queries (`UDP/53`) inside the VPN tunnel and blocks known ad, tracker, and telemetry domains with `NXDOMAIN` responses—before any connection is established.
* **DoT / DoH Blocking:** Drops DNS-over-TLS (`TCP/853`) and known DNS-over-HTTPS endpoints so apps cannot bypass the local DNS sinkhole.
* **Per-App Metered Firewall:** Restricts background or unwanted apps from consuming mobile data on metered networks using `VpnService.Builder.addDisallowedApplication()`.

### Mode 2: Optional Deep HTTP/HTTPS Optimizer
When enabled (with the user-installed Root CA), PourData routes HTTP (`TCP/80`) and HTTPS (`TCP/443`) traffic through a local TLS proxy (`LocalTlsProxyServer`) to apply bandwidth-saving transformations:
* **Header Optimization:** Strips unnecessary tracking headers and advertises `Accept-Encoding: br, gzip, deflate` and `Save-Data: on`.
* **Zero-Bandwidth LocalCDN:** Serves popular JavaScript libraries and frameworks (e.g., jQuery, Bootstrap, Lodash) directly from local assets with zero upstream bandwidth.
* **Web Font Dropper with Icon Font Whitelist:** Drops heavy decorative web fonts (`.woff2`, `.woff`, `.ttf`, `.otf`) while whitelisting icon fonts (e.g., FontAwesome, Material Icons) so UI icons remain intact.
* **URL Tracking Parameter Stripper:** Removes known tracking query parameters (such as `utm_*`, `fbclid`, `gclid`, `mc_cid`, etc.) from outbound requests.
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

1. Open **PourData** and export the Root CA certificate (`pourdata-root-ca.crt`) from the Mode 2 settings screen.
2. Open Android **Settings** -> **Security** -> **Encryption & credentials** -> **Install a certificate** -> **CA certificate**.
3. Tap **Install anyway** if prompted with the system warning, then select the exported `pourdata-root-ca.crt` file.
4. Return to **PourData** and toggle **Mode 2 (Deep HTTP/HTTPS Optimizer)** on.

> **Note for Android 7+ (API 24+):** By default, Android apps targeting API 24+ only trust system-preinstalled CAs and ignore user-installed CA certificates unless explicitly opted in via their Network Security Configuration. For apps that reject the user-installed CA or enforce certificate pinning, PourData's **Automatic TLS Cert-Pinning Bypass** will detect the handshake failure and seamlessly fall back to direct passthrough.

---

## 6. Verification Checklist

Use this checklist to verify that all core PourData features are working as expected:

- [ ] **Unit Tests:** `./gradlew testDebugUnitTest` completes with all tests passing.
- [ ] **DNS Sinkhole:** Enable Mode 1 VPN, visit or query a known ad/tracker domain, and verify it is blocked (`NXDOMAIN`) in `adb logcat -s PourDataVpnService`.
- [ ] **LocalCDN Hits:** Enable Mode 2, load a page referencing a supported CDN library, and confirm local asset serving in `adb logcat -s LocalTlsProxyServer`.
- [ ] **Cloudflare Bypass:** Visit a Cloudflare-protected site with Mode 2 enabled and confirm the site loads normally without infinite challenge loops.
- [ ] **Quick Settings Tile:** Pull down the Android Quick Settings shade, add the **PourData** tile, and verify you can toggle the VPN on/off from the shade.

---

## 7. License

PourData is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`).

See [LICENSE](LICENSE) for the full license text.
