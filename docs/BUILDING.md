# Building from source

## Prerequisites

- Rust and Cargo via rustup. `rust-toolchain.toml` pins the toolchain used by this source tree.
- Node.js 24 LTS (recommended, also used by CI) or Node.js 26+ and npm. Keep the supplied `package-lock.json` and `Cargo.lock`.
- The native build dependencies required by Tauri for your platform. On macOS install Xcode and its command-line tools; on Windows use the MSVC toolchain and WebView2; on Linux install the WebKitGTK 4.1 development packages and the other Tauri system dependencies.
- Mobile builds additionally need Xcode with an iOS SDK (macOS only), or an Android SDK/NDK and JDK. Install the appropriate Rust targets for your simulator/device. Xcode 27 iOS builds with `mobile-push` also require rustup's `llvm-tools` component (`rustup component add llvm-tools`) so the build can export the Swift package bridge symbols.

Install frontend dependencies from `apps/desktop`:

```sh
npm ci
```

## Encryption dependency pin

The current age pin is 0.11.5, which includes the same July 2026 parsing fixes
as 0.12.1. elo uses X25519 and scrypt; it does not use the tag recipient types
added in 0.12. That release pulls in crypto-bigint 0.5 through P-256/HPKE,
affected by [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html).
Using the unmodified 0.11.5 release removes that unused dependency chain without
an advisory exception or a custom cryptographic patch. Revisit this pin when a
fixed upstream release is available. A synthetic age 0.12.1 ciphertext fixture
in `crates/elo-core/tests/fixtures/age-0.12.1.json` checks compatibility with
existing X25519 records and passphrase-encrypted objects; its keys are public
test data. This library choice does not change the age v1 wire format.

## Dependency audit

CI runs `python3 tools/check_dependency_audit.py --file Cargo.lock` (Python 3.11+
and cargo-audit 0.22.2). It runs cargo-audit against the current RustSec database
and reports every finding. Warnings remain visible; vulnerabilities block the
check except for the narrowly verified, unaffected dependency path below.

The lockfiles use curve25519-dalek 5.1.0 for Ed25519, fixing
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html).
The age dependency still requires curve25519-dalek 4.1.3 through x25519-dalek
2.0.1. The advisory explicitly excludes X-only multiplication used by X25519.
The check accepts this advisory only for those exact registry packages and
checksums, and only when x25519-dalek is the sole direct dependent of the older
curve package. Another dependent, source, checksum, version, advisory, or an
invalid audit result fails the check. In particular, vulnerable 5.x versions
are not exempt. This is not a global advisory ignore or a cryptographic patch.
Remove this exception when age can use a fixed upstream dependency chain.

The pinned stable toolchain is an additional safeguard: the affected AVX-512
backend in curve25519-dalek 4.1.3 requires nightly Rust. The exception itself is
based on X25519 being unaffected, not on the host running the audit.

## Desktop development

From `apps/desktop`:

```sh
npm run tauri -- dev
```

The default source build uses the public `https://api.elo.now` service origin,
without embedding demo access credentials or private service configuration. Set
`TAURI_ELO_API_URL` for a self-hosted build. No production credentials are required
to compile it; joining a remote Space requires its operator's invitation and
infrastructure.

For a local release binary:

```sh
npm run tauri -- build
```

The Tauri configuration creates native desktop packages for the current host.
The Desktop release workflow packages macOS (`.dmg` for Apple Silicon and Intel), Windows (x64 NSIS installer) and Linux (x64 `.deb` and AppImage) builds as workflow artifacts. Only successful builds are attached to a release. Distribution signing and notarization still require the publisher's
platform credentials and must stay outside the repository.

For a test candidate, the workflow accepts paired version/build overrides and
public API, witness and storage settings. Supply the witness URL, signing public
key and key generation together; never enter storage credentials in these
fields. The workflow validates the configuration before compiling and retains
the selected public settings with its source revision. With no overrides it uses
the publisher's repository variables. Before publishing a GitHub release, the
source version must match the candidate version: the separate publication
workflow deliberately validates it against `tauri.conf.json`.

Windows and Linux candidates also install the final package and require a
visible application window that stays alive for ten seconds. This checks startup
only; it does not verify profile unlocking, messaging, notifications or calls.
A runner without a graphical session cannot pass that check.

macOS CI runs on an Intel macOS runner. The release workflow also cross-compiles
its Apple silicon build there using the explicit `aarch64-apple-darwin` target.
It checks the executable architecture and bundle signature inside each final
DMG. These checks do not substitute for running the ARM application on an
Apple silicon Mac.

The download workflow applies an ad hoc signature to the complete macOS app
bundle and verifies its resource seal from the final, read-only mounted DMG. This is an integrity
check, not Developer ID signing or notarization. A local equivalent is
`npm run tauri -- build --bundles app,dmg --config '{"bundle":{"macOS":{"signingIdentity":"-"}}}'`.
Use the appropriate distribution identity instead when preparing a signed release.

Touch ID profile unlocking on macOS requires enrolled biometrics and a valid
app signature with access to the data-protection Keychain. The app stores only a
device-local wrapping key there, protected by the current biometric enrollment.
Ad hoc builds without the required Keychain entitlement keep password unlocking
available and do not offer Touch ID enrollment. Do not add a restricted
application-identifier entitlement to an ad hoc bundle: use an authorized signing
identity and the matching entitlements and provisioning profile where required.

Future runs of the Desktop release workflow stage only final installers, generate
SHA256SUMS, and attest their provenance in a separate job with no build scripts.
To verify a downloaded installer, use `gh attestation verify PATH --repo OWNER/REPO`
with the actual publisher repository, then check its release checksum. This binds
the file to the GitHub workflow and source revision; it does not replace Apple
notarization or Windows Authenticode. Previously published packages have no
retroactive attestation. The workflow must complete successfully before publishing
its resulting installers.

## iOS and Android projects

Native source customizations are retained under `src-tauri/gen`. Machine-specific dependency paths, Xcode projects, SDK paths, generated bindings, compiled libraries and signing files are excluded. Initialize the matching native project using the Tauri CLI and regenerate its platform-specific files on your machine:

```sh
npm run tauri -- ios init
# or
npm run tauri -- android init
```

The Android project uses Gradle 9.8.0, AGP 9.4.1 and Kotlin 2.4.20 with JDK 17
and Android SDK Platform 37.0 (`platforms;android-37.0`).
Use the released API 37 baseline; do not adopt QPR preview SDKs for production builds.
The application target remains API 36; the minimum is API 27 (Android 8.1).
Target API 37 is a separate behavior migration: it changes background audio and
local-network permissions and removes the large-screen orientation opt-out.
Do not raise it solely to hide the `OldTargetApi` suggestion while preserving
the current behavior is a release requirement.
The iOS minimum is 16.0. Android uses a self-managed Telecom connection and a
CallStyle notification for explicit incoming invitations. Its call-only lock-screen
surface is separate from the locked profile. Microphone capture starts only after
Answer and verification of the signed invitation using a limited call delegation;
ordinary chat-session notifications cannot start capture. Telecom owns audio routes
and the existing phone-call service for these calls. Sessions joined inside the app
use the ongoing microphone/camera service. No boot receiver starts either service.
The existing portrait layout is preserved.
Android-only copies of Tauri modules under [vendor/android](../vendor/android/README.md)
migrate the removed `kotlinOptions.jvmTarget` DSL to `compilerOptions`. Java and
Kotlin target JVM 11 for current AndroidX.
All ten Android modules, including the application, use AGP's built-in Kotlin and public
Android DSL. The root buildscript pins Kotlin 2.4.20; JVM 11 remains explicit.
The local [Wry patch](../vendor/wry/ELO_PATCH.md) updates generated WebView APIs.
Release builds enable both R8 and resource shrinking. Runtime-selected notification icons have explicit resource keep rules. Android 27+
uses adaptive vector launcher icons; PNG store-art sources are not APK resources.
`settings.gradle` normalizes Tauri's generated dependency script before evaluation
to avoid Gradle's deprecated configuration property delegates.

FCM registration uses Firebase Installation IDs on both mobile platforms:
`register`/`unregister`, the registration callback, and HTTP v1 `message.fid`.
The Android manifest and iOS Info.plist explicitly enable installation-ID mode.
Obtaining an FID alone is insufficient: Messaging registration must succeed first.
Update the notification server and mobile builds together; the sender
does not fall back to deprecated FCM registration-token addressing.

Do not restore the deprecated `android.builtInKotlin=false`, `android.newDsl=false`
or `android.nonFinalResIds=false` compatibility settings. Keep Firebase resource generation enabled (`buildFeatures.resValues`)
and apply the generated Tauri script through `file("tauri.build.gradle.kts")` to
avoid the Android Lint Kotlin-script resolver crash. The vendored share plugin
also includes its declared consumer ProGuard file. Keep `settings.gradle` and
the `ExecOperations` build task when regenerating: the settings overrides check their upstream versions against
`Cargo.lock` and stop the build when the copies need review.

The Android TLS verifier shim is versioned from `Cargo.lock`. Its Maven repository
is pinned to a reviewed upstream commit in `app/build.gradle.kts`; update that
commit together with the Rust verifier when a new shim version is needed.

The Android call adapter pins these media dependencies:

| Artifact | Version | Purpose |
| --- | --- | --- |
| `io.github.webrtc-sdk:android` | `150.7871.01` | Native direct-call media |
| `io.livekit:livekit-android` | `2.29.0` | Native group media with frame E2EE |
| `io.github.webrtc-sdk:android-prefixed` | `144.7559.14` | LiveKit's isolated WebRTC runtime |
| `io.livekit:livekit-uniffi-android` | `0.1.12` | LiveKit's native support library |
| `com.google.protobuf:protobuf-javalite` | `3.25.9` | LiveKit protocol types exposed to the adapter |
| `com.github.davidliu:audioswitch` | `039a35aefab7747c557242fa216c9ea11743b604` | LiveKit's transitive Android audio helper |

The plugin and root Android Gradle repositories restrict JitPack to the exact
AudioSwitch module; retain both repository declarations when regenerating the
project. All other artifacts above come from Maven Central. Direct and group
WebRTC use separate Java packages and native library names. Their ARM64 and x86_64
ELF load segments, including LiveKit UniFFI, have 16 KB alignment; the final APK's
ZIP alignment still needs the normal release check. Runtime JNI classes have
explicit consumer R8 keep rules, including `org.jni_zero` and
`livekit.org.jni_zero`: native library initialization looks these classes up by
name even when no Java code references them. Before delivery, inspect each final
minified APK and AAB with `python3 tools/check_android_jni.py PATH_TO_ARTIFACT`.
The check fails if R8 removes or renames required runtime classes or their static
entry points. It does not replace a direct/group call check on a physical device.
License notices are included in
[Call media](../apps/desktop/public/licenses/calls.txt).

Review the resulting diff before building: retain the checked-in camera/biometry permissions, notification integration, TLS verifier integration, launch resources and native source customizations. The iOS `project.yml` is the source for the Xcode project. Its app target uses `TARGETED_DEVICE_FAMILY: "1"` (iPhone only); preserve this setting when regenerating the Xcode project. Set your own Apple development team locally; use your own identifiers if distributing a fork. Android release signing is supplied separately.

Run `python3 tools/sync_mobile_brand.py` from the repository root after both native projects are initialized to refresh the checked-in application icons. Then, from `apps/desktop`:

```sh
npm run tauri -- ios dev
# or
npm run tauri -- android dev
```

A simulator build is not a device-signed or app-store-ready package. Mobile initialization and signing must be validated on the contributor's toolchain.

### iOS startup and delivery checks

Keep the nonempty `UIApplicationSceneManifest` in both `project.yml` and the
generated `Info.plist`. This app uses one `TaoScene` with `TaoSceneDelegate` and
`UIApplicationSupportsMultipleScenes = false`. iPhone-only targeting does not
remove the scene-lifecycle requirement. The local Tao patch is documented in
[vendor/tao/ELO_PATCH.md](../vendor/tao/ELO_PATCH.md); keep its Cargo override.

Before delivery, check the actual archive **and exported IPA**:

```sh
python3 tools/check_ios_startup.py /path/to/elo.xcarchive
python3 tools/check_ios_startup.py /path/to/elo.ipa
python3 tools/check_ios_privacy.py /path/to/elo.xcarchive --push
```

Launch the release build on iOS/iPadOS 27, including iPhone compatibility mode
on an iPad, before resubmitting the startup-crash rejection. Check cold launch,
background/foreground transitions and cold/warm `elo:` links. Static checks and
an iOS 26 launch are not evidence of successful operation on iOS 27. Preserve
the matching archive/dSYM UUID for each delivered build.

## Optional services and mobile push

The workspace also builds the service executables:

```sh
cargo build --locked -p elo-cli -p elo-team -p elo-wake -p elo-call-service -p elo-witness -p elo-storage
cargo run --locked -p elo-cli -- --help
```

Provision your own Replica, Space enrollment service and optional wake service. Live service configuration, infrastructure addresses and private access capabilities are deliberately not supplied in this repository. Use HTTPS and keep private configuration outside the checkout.

Current clients support witnessed General and the independent attachment broker.
Building their executables does not enable or validate a deployment. Follow
[witness deployment](../deploy/witness/README.md) and the
[attachment broker instructions](../crates/elo-storage/README.md), including the
separate host, trust-pin provisioning, sealed startup and acceptance requirements.
Build settings configure these services for the built-in hosting. When absent,
they are unavailable for that hosting. An explicitly approved, signed
[imported hosting profile](SELF_HOSTING.md#imported-hosting-profiles) can instead
provide its own witness pin and broker endpoint at runtime; it does not replace
the built-in pins or move existing Spaces. Keep service listeners on loopback
behind their documented HTTPS routes and validate each deployment before use.

Set `TAURI_ELO_API_URL` when building a private mobile application, for example `https://chat.example.test`. One HTTPS origin supplies hosted creation at `/spaces/v1/create` and the optional wake service. An explicit private origin has no fallback to the official service. Without an override this source tree builds the official client for `https://api.elo.now`; DNS and services must be provisioned before that client is distributed.

New hosted Replica descriptors use a stable `/spaces/{reservationId}/replica/` base under the service origin. Clients retain the complete path and signing-key pin; changing the physical backend must preserve that logical identity. Existing standalone root Replica descriptors remain readable. No unsigned discovery document or automatic trust-key replacement is used. If both a plain Cargo name and its `TAURI_` alias are set, they must match; conflicting values stop the build. Use the `TAURI_` names with the mobile CLI, which filters variables forwarded to Xcode/Gradle.

The optional Tauri `mobile-push` feature enables the native push plugin. Its build integration accepts these environment variables:

| Variable | Purpose |
| --- | --- |
| `TAURI_ELO_API_URL` | Single HTTPS origin; forwarded by Tauri to Xcode/Gradle. Plain `ELO_API_URL` also works with direct Cargo builds. |
| `TAURI_ELO_SPACE_HOST_URL`, `TAURI_ELO_WAKE_URL` | Explicit separate overrides; the host value must include `/spaces/v1/create`, while wake is an HTTPS origin. Cannot be combined with the API-origin setting. `ELO_SPACE_HOST_URL` is the direct Cargo alias. |
| `TAURI_ELO_WITNESS_URL`, `TAURI_ELO_WITNESS_PUBLIC_KEY`, `TAURI_ELO_WITNESS_KEY_GENERATION` | Witness pin for the built-in hosting; configure all three together. The HTTPS URL must end in `/witness/v1`, with the independently verified 64-character lowercase Ed25519 public key and positive key generation. Matching plain `ELO_` aliases are available for direct Cargo builds. Imported hostings supply their own approved pins. |
| `TAURI_ELO_STORAGE_URL` | Independent broker endpoint for the built-in hosting, ending in `/storage/v1`; plain `ELO_STORAGE_URL` is the direct Cargo alias. Never inferred from the API origin. An imported hosting can supply its own approved broker endpoint. |
| `TAURI_ELO_FIREBASE_IOS` | Absolute path to your Firebase iOS client plist |
| `TAURI_ELO_FIREBASE_ANDROID` | Path to your Firebase Android client JSON |
| `TAURI_ELO_ANDROID_SIGNING` | Absolute path to a private Android signing configuration |
| `TAURI_ELO_TEAM_REPLICA_DESCRIPTOR` | Private descriptor for explicitly enabled `team-test-replica` builds |

The `team-test-replica` feature embeds the selected client access capabilities into the binary; only supply a descriptor explicitly intended for that build's audience. Never supply an administrator's configuration.

A Firebase service-account key belongs only on the wake-service host. APNs keys belong in your notification-provider configuration. Neither belongs in the application, repository or release resources. Do not commit environment files, `.p8`, `.p12`, keystores, provisioning profiles or personal test profiles.

iOS uses the Push Notifications entitlement for ordinary messages, PushKit and
CallKit for incoming direct calls, and the audio background mode for a joined
session. The wake service needs the matching APNs environment and VoIP topic.
See [wake setup](SELF_HOSTING.md#6-firebase-apns-and-the-wake-service).

### Optional beta diagnostics

The standard desktop release workflow does not enable this optional feature
or bundle the publisher’s Firebase configuration. Locally distributed beta
builds can enable it explicitly as described below.

Build with `beta-diagnostics` to enable the diagnostic controls on iOS, Android
and macOS. Mobile builds also need `mobile-push` and the Firebase client
configuration above. Windows and Linux do not send these reports. Collection
is off by default; the existing **Settings → Debug** switch enables it and
**Queue test report** queues a non-fatal test event. Restart with Debug still
enabled to send pending reports, then verify the platform and build number in
your Firebase project's Crashlytics console.

For live beta errors without restarting, also set these compile-time values:

```sh
export TAURI_ELO_LIVE_DIAGNOSTICS_URL=https://your-api.example/diagnostics/v1/errors
export TAURI_ELO_DIAGNOSTICS_BUILD=1180
```

Use the [live diagnostics receiver](../deploy/diagnostics/README.md) and its
VPN-protected admin **Logs** view. This is a separate channel, not a way to
force Crashlytics to flush its current session. With Debug enabled, errors
retry while the app runs; the local queue holds at most 64 reports for seven
days. Turning Debug off clears it. Builds without an endpoint retain the
Crashlytics-only behavior. Do not configure an endpoint you do not operate or
silently point a self-hosted build at the publisher's diagnostic service.

On macOS, bundle your app's `GoogleService-Info.plist` as a resource and include
the privacy bundles staged in `apps/desktop/src-tauri/macos/DiagnosticsResources`
by the matching SDK build. Use a signing profile and Keychain access group for
your own application identifier. The publisher's profiles and Firebase client
files are not included in this repository.

Keep symbols from each exact build: Apple dSYM UUIDs must match the installed
binary; Android native symbols must match its ELF build IDs and R8 mapping.
Check Android artifacts with `tools/check_android_symbols.py`. Generate the
macOS dSYM from the unstripped Cargo executable before discarding build output;
the bundled executable may no longer retain all debug information. Upload
symbols only to the Firebase project configured in that build. Successful
upload alone does not prove symbolication of a real native crash.

Custom events use bounded error codes, stages and timing, without request
payloads, message text, credentials or invitation links. Native crash reports
are produced by the SDK. See the [privacy policy](../landingpage/privacy/index.html)
for the distinction between diagnostics and Space data processing.

## Single-VPS setup

See [API compatibility and required updates](API_COMPATIBILITY.md) before changing
server contracts or setting a minimum application version. Release discovery is
additive; cryptographic protocol changes need a separately verified rollout.

For a fresh baseline installation without a witness on Debian 13 or Oracle Linux 10, follow the [single-VPS self-hosting guide](SELF_HOSTING.md). It identifies each service, private configuration file, public endpoint, storage choice, TLS route and acceptance check. The witnessed path additionally requires the separate-host setup linked above. The publisher's credentials and infrastructure are not included.

## Checks

From `apps/desktop`:

```sh
npm run build
npm test
```

From the repository root, after building the frontend:

```sh
cargo check --workspace --locked
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Tests use synthetic identities and deterministic protocol fixtures. Preserve the original bytes of signed fixtures. Native push delivery, OS permissions, device linking and platform signing also require the appropriate real-device checks; passing unit tests alone does not validate those flows.
