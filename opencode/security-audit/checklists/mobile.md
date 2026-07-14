# Mobile Security Checklist

## Objective
Assess mobile application security (Android/iOS) including insecure data storage, weak authentication, SSL pinning, deep linking, WebView configuration, and platform-specific vulnerabilities.

## Scope
Android: Java/Kotlin source, AndroidManifest.xml, Gradle files, ProGuard rules, res/raw files. iOS: Swift/ObjC source, Info.plist, entitlements, xcconfig files. Cross-platform: React Native, Flutter, Xamarin source and configuration.

## Methodology

1. Identify platform and build configuration
2. Review permission model and data storage
3. Check network communication security (SSL pinning, certificate validation)
4. Analyze authentication and session handling specific to mobile
5. Review WebView and deep link configurations
6. Check for platform-specific vulnerabilities

## Checks

### Data Storage (Insecure)
- [ ] No sensitive data in SharedPreferences (Android) / UserDefaults (iOS)
- [ ] No sensitive data in SQLite without encryption
- [ ] No sensitive data in plist/XML files
- [ ] Keychain (iOS) / Keystore (Android) used for credential storage
- [ ] No sensitive data in logs (NSLog, Log.d, System.out)
- [ ] No sensitive data in crash logs
- [ ] No sensitive data in app backups
- [ ] Screenshot prevention for sensitive screens
- [ ] Data wiping on app uninstall verified

### Network Communication
- [ ] SSL pinning implemented (not just certificate validation)
- [ ] No `allowArbitraryLoads` for HTTP (iOS ATS)
- [ ] No `usesCleartextTraffic` (Android)
- [ ] TLS 1.2+ enforced
- [ ] Certificate validation not disabled (no trusting all certs)
- [ ] WebSocket connections use WSS
- [ ] Certificate transparency checking (iOS)

### Authentication & Session
- [ ] Biometric authentication with fallback policy defined
- [ ] Session tokens stored in Keychain/Keystore (not SharedPreferences)
- [ ] Token refresh mechanism with proper validation
- [ ] Session timeout on app backgrounding
- [ ] No long-lived API keys in app binary
- [ ] OAuth redirect URI validation (no universal link hijacking)
- [ ] AppAuth library used for OAuth (not WebView-based OAuth)

### Deep Links / Universal Links
- [ ] Deep link URLs validated (host, path, parameters)
- [ ] No sensitive actions exposed via deep links without authentication
- [ ] Intent validation (Android: verify intent filters)
- [ ] Universal links (iOS) properly configured on server
- [ ] No URL scheme hijacking (register unique schemes)
- [ ] App Links (Android) verified with Digital Asset Links
- [ ] `apple-app-site-association` (iOS) file served over HTTPS

### WebView Configuration
- [ ] JavaScript disabled unless required
- [ ] `setJavaScriptEnabled(false)` = default
- [ ] No `setAllowFileAccess(true)` (Android)
- [ ] No `setAllowContentAccess(true)` (Android)
- [ ] No `setAllowFileAccessFromFileURLs(true)` (Android)
- [ ] `mixedContentMode` set to `NEVER_ALLOW` (Android)
- [ ] `WKWebView` configuration prevents UIWebView pitfalls (iOS)
- [ ] WebView URL navigation validated
- [ ] No JavaScript bridge exposing sensitive native methods

### Platform Permissions
- [ ] Minimum permissions requested (principle of least privilege)
- [ ] Permissions at runtime (not install-time for dangerous permissions)
- [ ] Permission rationale shown before requesting
- [ ] No unnecessary permission combinations
- [ ] Location: foreground only, coarse-grained when possible
- [ ] Photo/Gallery: scoped storage access (Android 10+)

### Binary Protection
- [ ] Code obfuscation enabled (ProGuard/DexGuard Android, LLVM obfuscation iOS)
- [ ] Debuggable flag disabled in release builds
- [ ] Root/jailbreak detection implemented (with fallback, not hard block)
- [ ] Emulator detection for sensitive operations
- [ ] App tampering detection
- [ ] Dynamically loaded code from trusted sources only
- [ ] Repackaging detection

### Third-Party Libraries
- [ ] SDKs reviewed for data collection practices
- [ ] Analytics SDKs not receiving PII
- [ ] Advertising ID usage compliant with privacy regulations
- [ ] Push notification handling secure (no arbitrary data display without sanitization)
- [ ] Payment SDKs properly integrated (no card data in app memory)

### IPC / Intents
- [ ] Exported components (Activities, Services, BroadcastReceivers, ContentProviders) authenticated
- [ ] `android:exported="false"` for internal components
- [ ] Intent filters properly scoped
- [ ] Binder communications with permission checks
- [ ] Custom URL schemes not exposed to other apps

## Evidence Required
- AndroidManifest.xml or Info.plist
- Network security configuration (Android network_security_config.xml, iOS ATS)
- Keychain/Keystore usage code
- Deep link / universal link configuration
- WebView configuration code
- ProGuard rules / build configuration

## Expected Outcome
- Data storage risk assessment (local and in-transit)
- Authentication/session handling vulnerabilities
- Deep link hijacking and injection risks
- WebView attack surface analysis
- Platform-specific vulnerability identification
- Privacy compliance assessment (GDPR, CCPA, Play Store/App Store policies)
