# iOS Pentesting Cheatsheet

A practical reference covering iOS application security testing — what to look for, how to find it, and how to fix it. Aligned with OWASP MASVS / MSTG.

---

## Table of Contents

1. [Environment & Tooling](#1-environment--tooling)
2. [IPA File Analysis](#2-ipa-file-analysis)
3. [Binary Analysis with radare2 & Friends](#3-binary-analysis-with-radare2--friends)
4. [Insecure Data Storage](#4-insecure-data-storage)
5. [Insecure Communication](#5-insecure-communication)
6. [Authentication & Session Management](#6-authentication--session-management)
7. [Cryptography Issues](#7-cryptography-issues)
8. [Runtime Manipulation](#8-runtime-manipulation)
9. [Jailbreak Detection & Bypasses](#9-jailbreak-detection--bypasses)
10. [Anti-Debug / Anti-Tamper](#10-anti-debug--anti-tamper)
11. [IPC, URL Schemes & Universal Links](#11-ipc-url-schemes--universal-links)
12. [WebViews](#12-webviews)
13. [Logs, Backups & Caches](#13-logs-backups--caches)
14. [Reporting Quick Reference](#14-reporting-quick-reference)

---

## 1. Environment & Tooling

### Test device
- Jailbroken iPhone/iPad (checkra1n, palera1n, Dopamine depending on iOS version).
- Or use a corellium / iOS simulator (limited — no full ARM64 native runtime).

### Essential tools

| Category | Tools |
|---|---|
| Static / Binary | `radare2` (r2), `otool`, `jtool2`, `class-dump`, `nm`, `strings`, `Hopper`, `Ghidra`, `IDA` |
| IPA handling | `unzip`, `ipatool`, `Clutch`, `frida-ios-dump`, `bagbak` |
| Dynamic | `frida`, `objection`, `cycript` (legacy), `LLDB`, `debugserver` |
| Network | `Burp Suite`, `mitmproxy`, `Charles`, `Wireshark` |
| All-in-one | `MobSF` (Mobile Security Framework) |
| On-device | `Filza`, `NewTerm`, `OpenSSH`, `Frida-server`, `SSL Kill Switch 3` |

### Useful one-liners
```bash
# Install frida-tools
pip3 install frida-tools objection

# Connect to device over USB
iproxy 2222 22                 # forward SSH
ssh root@localhost -p 2222     # default pw: alpine

# List installed apps via frida
frida-ps -Uai
```

---

## 2. IPA File Analysis

### What an IPA actually is
An IPA is just a ZIP file. Structure:

```
MyApp.ipa
└── Payload/
    └── MyApp.app/
        ├── MyApp                 # Mach-O binary
        ├── Info.plist            # config
        ├── embedded.mobileprovision
        ├── _CodeSignature/
        ├── Frameworks/           # third-party libs
        ├── Assets.car
        └── *.nib / *.storyboardc
```

### Extracting & first look
```bash
unzip MyApp.ipa -d MyApp_extracted
cd MyApp_extracted/Payload/MyApp.app

# Identify the binary
file MyApp
otool -hv MyApp                  # Mach-O header
otool -L MyApp                   # linked libraries
```

### What to look for in the IPA

| Artifact | What to check | Tool |
|---|---|---|
| `Info.plist` | URL schemes, ATS settings, transport security exceptions, `NSAllowsArbitraryLoads`, background modes, permissions strings | `plutil -p Info.plist` |
| `embedded.mobileprovision` | Entitlements, dev/prod build, team ID, devices | `security cms -D -i embedded.mobileprovision` |
| `*.entitlements` | `keychain-access-groups`, `application-groups`, `com.apple.developer.associated-domains`, `get-task-allow` | `codesign -d --entitlements - MyApp` |
| Frameworks/ | Outdated/vulnerable third-party SDKs (Firebase, AFNetworking, Alamofire, OpenSSL) | `otool -L`, version strings |
| Binary | Encryption status (FairPlay), PIE, stack canary, ARC, hardcoded secrets | `otool`, `radare2`, `strings` |
| Resources | API endpoints, hardcoded keys in plists / JSON / SQLite | `strings`, `grep -r` |
| `*.car` files | Hidden images / debug assets | `acextract`, `cartool` |
| `*.nib` | Hardcoded test credentials in UI | `ibtool --dump <file>` |

### Quick recon commands
```bash
# Dump all strings >7 chars; great for endpoints, keys, debug logs
strings -a -n 7 MyApp | sort -u > strings.txt
grep -Ei "http(s)?://|api[_-]?key|secret|token|password|aws|firebase" strings.txt

# Pretty-print binary plist
plutil -convert xml1 -o - Info.plist

# List all URL schemes the app registers
/usr/libexec/PlistBuddy -c "Print :CFBundleURLTypes" Info.plist

# Dump entitlements
codesign -d --entitlements :- MyApp 2>/dev/null
ldid -e MyApp                        # alternative on Linux
```

### Decrypting the binary
Apps from the App Store are FairPlay-encrypted. You need a decrypted IPA before static analysis is useful.

```bash
# Check encryption
otool -arch arm64 -Vl MyApp | grep -A 4 LC_ENCRYPTION_INFO
# cryptid 1 = encrypted, 0 = decrypted

# Dump decrypted IPA from a jailbroken device
frida-ios-dump -l                    # list apps
frida-ios-dump -H 127.0.0.1 com.example.app

# Alternative: bagbak (works on modern iOS)
bagbak com.example.app
```

**Fix (vendor side):** App Store encryption is automatic; do not rely on it as a security boundary. Use code obfuscation, runtime integrity checks, and never put secrets in the binary.

---

## 3. Binary Analysis with radare2 & Friends

### Loading the binary in radare2
```bash
r2 -A MyApp                          # -A runs aaa analysis on load
# Common sessions:
r2 -AA MyApp                         # deeper analysis (slower)
```

### Essential r2 commands

| Goal | Command |
|---|---|
| List functions | `afl` |
| Search for function by name | `afl~login`  (~ = grep) |
| Disassemble function | `pdf @ sym._loginUser` |
| List imports | `iiq` |
| List exports | `iE` |
| List sections | `iS` |
| List strings | `iz` (data section) / `izz` (whole binary) |
| Find references to string | `axt @@ str.password` |
| Show entitlements / headers | `i` |
| Search bytes / regex | `/ "password"`, `/R pop` (ROP gadgets) |
| Check binary protections | `iI` (PIE, NX, canary, etc.) |
| Class dump (Obj-C) | `ic`, `icc`, `ic*` |
| Method dump | `ic <ClassName>` |
| Visual graph mode | `VV @ sym.func` |
| Decompile (with r2ghidra plugin) | `pdg @ sym.func` |

### Checking binary protections (critical first step)
```bash
r2 -A MyApp
[0x0]> iI
```
Look for:

| Flag | Want | Means |
|---|---|---|
| `pic` / `PIE` | true | ASLR works |
| `canary` | true | Stack smashing protection |
| `nx` | true | Non-executable stack |
| `crypto` | false (after decrypt) | FairPlay decrypted |
| `arc` | true | Automatic Reference Counting |
| `stripped` | false (during testing) | Symbols available |

**Fix:** Enable PIE (`-fPIE`), stack canaries (`-fstack-protector-all`), ARC, and strip release builds. In Xcode: Build Settings → "Position-Independent Executables" = YES.

### class-dump (Objective-C headers)
```bash
class-dump -H MyApp -o ./headers
ls headers/                          # one .h per class
grep -r "password\|token\|debug\|admin" headers/
```
For Swift, symbols are mangled. Use:
```bash
nm MyApp | xcrun swift-demangle
r2: is~Swift
```

### otool quick wins
```bash
otool -L MyApp                       # linked libs (find old SDKs)
otool -Iv MyApp | less               # imports
otool -ov MyApp | less               # Obj-C metadata
otool -arch arm64 -Vl MyApp          # load commands
```

### Hunting for secrets
```bash
# In r2
[0x0]> izz~api_key
[0x0]> izz~http
[0x0]> izz~Bearer

# Outside r2
rabin2 -zz MyApp | grep -Ei "aws|api[_-]key|secret|token|jwt|firebase|sk_live"
```

**Fix:** Never store secrets in the binary. Use a secure backend, short-lived tokens, the Keychain with appropriate access classes, and consider App Attest / DeviceCheck for client integrity.

---

## 4. Insecure Data Storage

### What to look for

| Location | Path | Check |
|---|---|---|
| **NSUserDefaults** | `Library/Preferences/<bundle>.plist` | Tokens, PII, flags |
| **plist files** | `Documents/`, `Library/` | Any sensitive data |
| **SQLite / Core Data** | `Documents/*.sqlite`, `*.db` | Plaintext rows |
| **Realm** | `Documents/*.realm` | Open with Realm Studio |
| **Cache** | `Library/Caches/` | Cached API responses, images of sensitive screens |
| **Snapshots** | `Library/Caches/Snapshots/` | Screenshots taken when backgrounding — often contain account data |
| **Keychain** | system DB | Should be the *only* secret store |
| **WebView storage** | `Library/WebKit/`, `Cookies.binarycookies` | Tokens, session cookies |
| **iCloud / NSUbiquitousKeyValueStore** | iCloud container | Sensitive data syncing off-device |

### Finding the app sandbox on jailbroken device
```bash
# Via objection
objection -g com.example.app explore
ios env

# Via frida
frida -U -n MyApp
> ObjC.classes.NSFileManager.defaultManager().URLsForDirectory_inDomains_(9,1).objectAtIndex_(0).path()
```

### Pulling app data
```bash
# Over SSH
scp -r -P 2222 root@localhost:/var/mobile/Containers/Data/Application/<UUID>/ ./loot/

# Or objection
ios filesystem download /var/mobile/.../Documents/db.sqlite ./db.sqlite
```

### Dumping the Keychain
```bash
objection -g com.example.app explore
ios keychain dump
ios keychain dump --json keychain.json
```

Check `kSecAttrAccessible` value for each item:

| Value | Risk |
|---|---|
| `kSecAttrAccessibleAlways` | ❌ Deprecated, accessible without unlock |
| `kSecAttrAccessibleAlwaysThisDeviceOnly` | ❌ Same, but not synced |
| `kSecAttrAccessibleAfterFirstUnlock` | ⚠ OK for background tasks |
| `kSecAttrAccessibleWhenUnlocked` | ✅ Good default |
| `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` | ✅ Best — requires passcode |

### Fixes
- Store secrets **only** in the Keychain with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` and, where supported, `SecAccessControl` with `.biometryCurrentSet` or `.userPresence`.
- For SQLite/Core Data containing sensitive data, use SQLCipher or enable iOS Data Protection class `NSFileProtectionComplete`.
- Set `NSFileProtectionComplete` on files via `FileManager.setAttributes`.
- Prevent screenshot snapshots: set a blur/cover view in `applicationWillResignActive`.
- Disable iCloud backup of sensitive files: set `URLResourceKey.isExcludedFromBackupKey = true`.
- Disable autocomplete / clipboard exposure for sensitive `UITextField` (`isSecureTextEntry`, `textContentType = .oneTimeCode` where appropriate).

---

## 5. Insecure Communication

### What to check
- All endpoints over HTTPS (TLS 1.2+).
- App Transport Security (ATS) not disabled globally.
- Certificate pinning present and correctly implemented.
- No mixed content; no fallback to HTTP.
- Sensitive data not in URLs/query strings.
- WebView content over HTTPS.

### ATS misconfig in Info.plist
Look for:
```xml
<key>NSAppTransportSecurity</key>
<dict>
  <key>NSAllowsArbitraryLoads</key><true/>           <!-- 🚩 -->
  <key>NSAllowsArbitraryLoadsInWebContent</key><true/>
  <key>NSExceptionDomains</key>
  <dict>
    <key>example.com</key>
    <dict>
      <key>NSExceptionAllowsInsecureHTTPLoads</key><true/>  <!-- 🚩 -->
      <key>NSIncludesSubdomains</key><true/>
    </dict>
  </dict>
</dict>
```

### Proxying traffic
1. Install Burp CA on device: `Settings → General → VPN & Device Management → Profile → Install`. Then **enable full trust** in `Settings → General → About → Certificate Trust Settings`.
2. Set HTTP proxy in Wi-Fi settings to Burp.
3. If traffic doesn't appear → SSL pinning.

### Bypassing SSL pinning

```bash
# Easiest — objection
objection -g com.example.app explore
ios sslpinning disable

# Frida + script (universal-ish)
frida -U -f com.example.app -l ios-ssl-bypass.js --no-pause

# System-wide (jailbroken): SSL Kill Switch 3 via Sileo
```

Common pinning implementations to look for in the binary:
- `AFSecurityPolicy` (AFNetworking) — search for `setPinnedCertificates:`
- `NSURLSession` `URLSession:didReceiveChallenge:` overrides
- `TrustKit` framework
- Custom `SecTrustEvaluate` calls

In r2:
```
[0x0]> izz~SecTrust
[0x0]> ic~Pinning
[0x0]> axt @@ sym.objc:NSURLSessionDelegate.URLSession_didReceiveChallenge_completionHandler_
```

### Fixes
- Enforce HTTPS everywhere; remove ATS exceptions; do not set `NSAllowsArbitraryLoads`.
- Implement certificate or public key pinning (TrustKit is well-maintained).
- Reject self-signed/invalid certs in `URLSessionDelegate`.
- Never put session tokens or PII in URL query strings (logged in proxies, server logs, browser history).
- Use `Authorization` header, not URL params.

---

## 6. Authentication & Session Management

### What to check
- Login over HTTPS only.
- Tokens stored in Keychain, not `NSUserDefaults`.
- Session timeout / token refresh logic on the server.
- Biometric prompts use `LAContext` with proper `evaluatePolicy` — `.deviceOwnerAuthenticationWithBiometrics` rejects passcode fallback when not desired.
- Biometric result must gate access to a Keychain item via `SecAccessControl`, not just a boolean returned to client code (which Frida can flip).
- Account lockout / brute-force protection on server.
- Logout invalidates token server-side.

### Common findings
- `LAContext.evaluatePolicy` callback's `success` bool used purely client-side → Frida can hook and force `success = true`.
- Refresh tokens with no expiry / no rotation.
- Tokens logged via `NSLog` / `print`.

### Fixes
- Tie biometric auth to a cryptographic operation: store a key in Keychain protected by `.biometryCurrentSet`, and require an actual decrypt/sign to proceed.
- Server-side enforcement for everything sensitive — never trust the client.
- Rotate refresh tokens on use; bind tokens to device via App Attest.

---

## 7. Cryptography Issues

### What to look for in the binary
```bash
# In r2 / strings
izz~CCCrypt
izz~kCCAlgorithmDES
izz~MD5
izz~SHA1
izz~ECB
```

Red flags:
- DES / 3DES / RC4
- MD5 / SHA1 for security purposes
- ECB mode (`kCCOptionECBMode`)
- Static IVs (look for `memset(iv, 0, ...)` or hardcoded byte arrays near `CCCrypt`)
- Hardcoded keys (high-entropy strings near `CCCrypt`/`SecKeyCreate*`)
- Custom "encryption" (XOR with static key)
- `arc4random()` used where `SecRandomCopyBytes` is required

### Fixes
- Use AES-GCM (or AES-CBC with HMAC) via `CryptoKit` (`AES.GCM.seal/.open`).
- Generate IVs with `SecRandomCopyBytes`, never reuse.
- Use SHA-256+ for hashing; PBKDF2 / Argon2 / scrypt for passwords.
- Derive keys from user secrets via PBKDF2 with ≥100k iterations.
- Prefer Apple's `CryptoKit` over CommonCrypto for new code.

---

## 8. Runtime Manipulation

### Objection essentials
```bash
objection -g com.example.app explore

# Inside the prompt:
ios hooking list classes
ios hooking list class_methods <ClassName>
ios hooking watch class <ClassName>
ios hooking watch method "-[LoginVC validatePassword:]" --dump-args --dump-return
ios hooking set return_value "-[JailbreakDetection isJailbroken]" false
ios ui dump                 # current view hierarchy
ios ui screenshot ss.png
ios nsuserdefaults get
ios pasteboard monitor
ios cookies get
ios plist cat <path>
```

### Frida quick recipes

**Hook an Obj-C method:**
```javascript
var LoginVC = ObjC.classes.LoginViewController;
Interceptor.attach(LoginVC['- validatePassword:'].implementation, {
    onEnter(args) {
        console.log('pwd =', new ObjC.Object(args[2]).toString());
    },
    onLeave(retval) {
        console.log('returned', retval);
        retval.replace(0x1);   // force "valid"
    }
});
```

**Hook a Swift function (need symbol):**
```bash
frida-trace -U -m "*[*Login*]" MyApp                 # Obj-C
frida-trace -U -i "*decrypt*" MyApp                  # imports
```

**Dump decrypted strings at runtime:**
```javascript
Interceptor.attach(Module.findExportByName(null, 'CCCrypt'), {
    onEnter(args) {
        this.out = args[5];
        this.len = args[7].toInt32();
    },
    onLeave() {
        console.log(hexdump(this.out, { length: this.len }));
    }
});
```

### Fixes
- Implement runtime integrity / anti-Frida checks (detect `frida-gadget`, suspicious threads, `/usr/lib/frida-*`, port 27042).
- Use Apple's **App Attest** to verify legitimate, unmodified app instances on the server.
- Move sensitive logic server-side; the client should never be the authority.

---

## 9. Jailbreak Detection & Bypasses

### How apps detect jailbreak
- File existence checks: `/Applications/Cydia.app`, `/usr/sbin/sshd`, `/bin/bash`, `/etc/apt`, `/var/lib/cydia`, `/private/var/lib/apt/`, `/usr/libexec/sftp-server`, `/Library/MobileSubstrate/MobileSubstrate.dylib`.
- URL scheme: `cydia://`, `sileo://`, `zbra://`.
- Sandbox escape: try `fork()`, write to `/private/jailbreak.txt`.
- `dyld` inspecting loaded libraries for `MobileSubstrate`, `SubstrateLoader`, `frida`.
- `stat`/`fopen` on suspicious paths.

### Bypasses
```bash
objection -g com.example.app explore
ios jailbreak disable

# Or Liberty Lite / A-Bypass / Shadow on the device
# Or Frida with anti-jb scripts (search "ios-jailbreak-bypass.js")
```

### Fixes
- Use multiple, layered checks (file paths + syscall behavior + dynamic library inspection).
- Obfuscate strings used in checks; resolve paths at runtime, not as plain string literals.
- Verify integrity via App Attest server-side; refuse service to attested-bad clients.
- Don't rely on detection alone — assume the client is hostile.

---

## 10. Anti-Debug / Anti-Tamper

### Common techniques
- `ptrace(PT_DENY_ATTACH, ...)` — denies debugger attach.
- `sysctl` with `KERN_PROC` to check `P_TRACED`.
- `getppid()` not equal to 1 (launchd).
- Code signature check (`SecStaticCodeCheckValidity`).
- Symbol presence check (e.g. `_dyld_image_count`).

### Bypass (in r2 / LLDB)
- NOP-out `ptrace` calls or hook them with Frida.
- Patch `sysctl` to clear `P_TRACED`.

### Fixes (vendor)
- Combine multiple techniques; inline them; obfuscate.
- Detect tampering by validating code signature at runtime + remote attestation.
- Crash silently or degrade — don't show "DEBUGGER DETECTED" (helpful for the attacker).

---

## 11. IPC, URL Schemes & Universal Links

### What to check
- All registered URL schemes in `Info.plist` → `CFBundleURLTypes`.
- How they're handled: `application(_:open:options:)`, `scene(_:openURLContexts:)`.
- Whether deep links trigger sensitive actions without auth (e.g. `myapp://transfer?to=X&amount=100`).
- Universal Links: `apple-app-site-association` file on the domain — overly broad paths.
- Pasteboard access (general pasteboard is shared across apps; check what's copied).
- App Groups & shared keychain — broad sharing leaks data to other apps in the group.

### Test
```bash
# Trigger a URL scheme from device
xcrun simctl openurl booted "myapp://path?param=value"

# Or on jailbroken device
uiopen "myapp://admin"
```

### Fixes
- Validate every parameter received via URL scheme / universal link.
- Require authentication before any state-changing action.
- Don't expose admin/debug deep links in release builds.
- Restrict `apple-app-site-association` paths tightly.
- Use private pasteboard for sensitive copy operations; consider `UIPasteboard.OptionsKey.localOnly`.

---

## 12. WebViews

### What to check
- `WKWebView` (good) vs `UIWebView` (deprecated, do not use).
- `javaScriptEnabled` only when needed.
- `WKWebViewConfiguration.allowFileAccessFromFileURLs` and `allowUniversalAccessFromFileURLs` should be false.
- URL scheme handlers (`WKURLSchemeHandler`) and message handlers (`addScriptMessageHandler`) that expose native APIs to JS.
- Loading remote HTML — XSS in any of it can call into native via message handlers.

### Fixes
- Use `WKWebView` only.
- Sanitize and validate all data passed between JS and native.
- Disable JS unless required.
- Don't load attacker-controllable URLs in the same WebView that has privileged message handlers.

---

## 13. Logs, Backups & Caches

### Where data leaks
- `NSLog` / `print` / `os_log` in production — visible via Console.app, `idevicesyslog`, sysdiagnose.
- Crash logs (`~/Library/Logs/CrashReporter/MobileDevice/`) — may contain memory snippets.
- iTunes/Finder backups include app sandbox unless excluded.
- Auto-generated UI snapshots in `Library/Caches/Snapshots/`.

### Test
```bash
idevicesyslog | grep -i MyApp
# or via Console.app while interacting with the app
```

### Fixes
- Strip all logging in release builds (Swift: `#if DEBUG`; Obj-C: macro to no-op `NSLog`).
- `NSFileProtectionComplete` on sensitive files.
- Cover sensitive screens with a blur view on `applicationWillResignActive`.
- Mark sensitive files as `isExcludedFromBackupKey = true`.
- Don't log tokens, PII, request/response bodies in production.

---

## 14. Reporting Quick Reference

### Severity rule-of-thumb

| Finding | Typical severity |
|---|---|
| Hardcoded prod API key / cloud credentials | Critical |
| Auth bypass via Frida hook of client check | High (if no server enforcement) |
| Tokens in NSUserDefaults / plist | High |
| Missing SSL pinning | Medium-High (depends on data) |
| ATS disabled globally | Medium |
| Weak crypto (DES, ECB, MD5) | Medium-High |
| Jailbreak detection bypass | Low-Medium (defense-in-depth) |
| Verbose logging of PII | Medium |
| Missing snapshot protection | Low |
| Insecure URL scheme handler | High if it triggers sensitive actions |

### One-shot recon checklist
```
[ ] Decrypted IPA obtained
[ ] Binary protections checked (PIE, canary, ARC, stripped)
[ ] Info.plist & entitlements reviewed
[ ] Strings searched for secrets / endpoints
[ ] Third-party SDK versions enumerated
[ ] App sandbox dumped (Documents, Library, tmp)
[ ] Keychain dumped & access classes reviewed
[ ] Proxy + pinning bypass — full traffic captured
[ ] URL schemes & universal links enumerated and fuzzed
[ ] Runtime: ObjC/Swift methods hooked for auth / JB / debug checks
[ ] Logs captured during normal usage
[ ] Backup contents reviewed
```

---

## Useful References

- OWASP MASVS & MSTG — https://mas.owasp.org
- Frida CodeShare — https://codeshare.frida.re
- Apple Platform Security Guide
- r2 book — https://book.rada.re

---

*Use responsibly. Test only systems you own or are explicitly authorized to assess.*
