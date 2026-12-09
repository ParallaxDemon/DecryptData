# DecryptData

One-tap decryptor for ParallaxBox tamper-lock vaults. No key entry: the app
reads a local claim file, asks the panel for the private key, then restores
every encrypted file.

## Flow

1. SDK locks the device, writes `/sdcard/.pxguard/claim.json` (random claim id
   + one-time token, no key material), and POSTs the device report to
   `https://parallaxbox.parallaxserver.online/api/lock/report`.
2. PARALLAX uploads the matching PKCS#8 private key once to the panel via
   `POST /api/admin/lock/key` (admin Bearer token). The panel stores it in
   `lock_recovery_keys`; only the panel holds it.
3. User opens this app and taps **DECRYPT ALL FILES**. `E5` reads the claim,
   posts it to `/api/public/lock/recover`, receives the private key over TLS,
   and `B2` restores all files with four threads.

A wrong device id or token hash is rejected server-side. The key never lives
in the APK or on the device.

## Manual fallback

If the panel is unreachable, a private key can still be placed at
`/sdcard/Download/private_key.pem`, but the current UI is intentionally
one-tap only — the panel is the sole key source by design.

## Native API vault

`app/src/main/cpp/ddcore.cpp` holds the panel endpoint, TLS pin and HMAC proof
as XOR-masked byte arrays. `F6.nBase()`, `F6.nPin()` and `F6.nHmac()` are
registered in `JNI_OnLoad`; the Java class contains no URL or API string. The
native layer returns empty values under debugger/instrumentation, so recovery
fails closed instead of leaking constants.

Every device has its own rows on the panel: `lock_devices`, `lock_events` and
`lock_messages`. The app reads only its own claim file and signed conversation.

## Build

```
./gradlew :app:assembleDebug :app:assembleRelease
```

CI builds both and publishes them under `v-latest`.

## Full restore (v2)

- Restores **every entry in the vault manifest**, not a fixed subset. Four workers
  decrypt each entry with its own AES-256/GCM key and IV, then atomically replace
  the original path (temp file + rename).
- Root writes now use `cat > file; mv` — the previous `cat -- file` only read the
  file and never wrote it, so on rooted devices "encrypted" files stayed plaintext.
- Claim lookup checks all `.pxguard` locations; `token` is optional in older claims
  and supplied by newer SDK builds. HMAC proof includes `install_secret`.
- If the panel key is unreachable, a PKCS#8 PEM at `/sdcard/Download/private_key.pem`
  is used automatically.
- UI: dark Parallax console with live claim/key/root/storage status, progress bar,
  restore counts, permission and refresh actions, plus a generated launcher icon
  (adaptive on Android 8+, PNG densities on older devices).

Builds run in GitHub Actions on every push to `main` (`DecryptData CI`).
