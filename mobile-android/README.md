# `mobile-android` — PhishGuard Layer 0 Android Client

Kotlin + Jetpack Compose Android client integrating the Tier 1 Rust/ONNX core (`core-rust` via UniFFI) and Tier 2 Go edge API (`edge-api`):

- **Interception Path A (`PhishGuardVpnService`)**: Opens a local DNS-only TUN interface (`10.0.0.2/32`, DNS `10.0.0.1`), inspects outbound UDP/53 queries via Rust (`inspectDnsTunPacket`), calls `VpnService.protect()` on upstream sockets to prevent loops, returns `NXDOMAIN` for confirmed malicious domains, and triggers high-priority local notifications.
- **Interception Path B (`LinkInterceptActivity`)**: Handles `ACTION_VIEW` `http`/`https` links in `singleTop` mode, runs Tier 1 (`< 15 ms`), escalates collisions/uncertain URLs to Tier 2 (`300 ms` timeout) with graceful `"Offline verification only"` fallback, hands safe URLs directly to Chrome/default non-PhishGuard browser (`BrowserHandoff`), and displays a risk-breakdown interstitial (`WarningInterstitialScreen`) with secondary confirmation dialog for dangerous URLs.

## Build & Verify

```bash
# 1. Generate UniFFI Kotlin bindings from core-rust
cd core-rust
cargo build --release --lib
cargo run --bin uniffi-bindgen -- generate \
  --library target/release/libphishguard_core.dylib \
  --language kotlin \
  --no-format \
  --out-dir ../mobile-android/app/src/main/java

# 2. Cross-compile core-rust for Android arm64-v8a (into app/src/main/jniLibs/arm64-v8a/)
cd ../mobile-android
./scripts/build_rust_android.sh

# 3. Format & run JVM unit tests
ktlint "app/src/**/*.kt"
./gradlew testDebugUnitTest --no-daemon

# 4. Build & deploy APK to a USB-connected phone (pointing Tier 2 via adb reverse)
adb reverse tcp:8080 tcp:8080
./gradlew assembleDebug --no-daemon -PedgeApiBaseUrl=http://127.0.0.1:8080
adb install -r app/build/outputs/apk/debug/app-debug.apk
```
