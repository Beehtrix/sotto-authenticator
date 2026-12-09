# Sotto Authenticator

Sotto Authenticator is an open-source, project-aware authenticator for people who manage work and personal accounts across multiple projects and instances.

## Project status

This repository is at the native platform and shared-core proof stage. The Android shell calls the Rust library through generated UniFFI bindings, displays a fixed synthetic RFC 6238 vector, and hosts a disposable Android Keystore authentication experiment. The iOS shell hosts an experiment for authentication-gated Secure Enclave signing with a disposable key; it does not display the TOTP vector. The apps do not accept user-provided seeds or store accounts, synchronize data, or connect to a service. See the [TOTP core note](docs/engineering/totp-core.md), [native integration evidence](docs/engineering/native-totp-integration.md), [Android key-access findings](docs/engineering/android-device-bound-key-access.md), [iOS key-access findings](docs/engineering/ios-device-bound-key-access.md), and [snapshot interoperability findings](docs/engineering/cross-platform-encrypted-snapshot.md).

The agreed product direction is mobile first, native on iOS and Android, with a shared Rust domain core. The current spike exists to validate that platform boundary before account, cryptography, storage, and user experience decisions are implemented. See [architecture decisions](docs/decisions/0001-native-clients-and-shared-rust-core.md), the [Step 1 threat model and architecture gate](docs/engineering/step-1-threat-model-and-architecture-gate.md), the [native vault-key protection findings](docs/engineering/native-vault-key-protection.md), the [local vault key hierarchy decision](docs/decisions/0003-local-vault-key-hierarchy.md), and the [proposed portable recovery journey](docs/decisions/0004-recovery-factor-and-portable-vault-journey.md).

Reviewers of the portable encrypted vault export should start with
[ADR 0005](docs/decisions/0005-portable-encrypted-vault-export.md). That ADR
describes a candidate export format exercised with synthetic data in Rust tests.
Counter reservation is independent of completion order: if two snapshots reserve
counters 11 and 12, snapshot 11 can finish sealing later, and previewing it on a
device that has already recorded 12 still triggers the older-or-equal warning
([#26](https://github.com/getsotto/sotto-authenticator/pull/26)). SQLite
interruption coverage from
[#27](https://github.com/getsotto/sotto-authenticator/pull/27) lives with the
other portable-vault tests. From the repository root:

```sh
cargo test -p authenticator-bridge --locked portable_vault
```

Production use still needs ADR 0005’s
[review and interoperability gates](docs/decisions/0005-portable-encrypted-vault-export.md#decisions-requested).

## Local development

### Host Rust tests

From the repository root, run the shared-core suite with the pinned toolchain in
[`rust-toolchain.toml`](rust-toolchain.toml) (Rust 1.99.0). rustup installs that
toolchain automatically when you run Cargo here. The pin does not preinstall
iOS or Android targets; the native build scripts add those when you need them.

```sh
cargo test --locked -p authenticator-bridge
```

Host prerequisites for this command: rustup and a working C/C++ toolchain for
native crates (for example MSVC Build Tools on Windows, or a system linker on
Unix). Xcode, Android SDK/NDK, Java, Gradle, and the mobile build scripts are
not required for host tests.

For the portable vault counter tests and reviewer path, see issue
[#28](https://github.com/getsotto/sotto-authenticator/issues/28).

### Public Node.js vector checks

From the repository root, run the four public vector checks with Node.js 24.
Node.js and the committed fixtures are the only requirements.

```sh
node --test "scripts/check-*.mjs"
```

The test runner lists each script and exits with status 0 when all four pass.
If a check fails, it reports the failing script and exits with a nonzero status.
CI runs the same scripts in the [Verify workflow](.github/workflows/verify.yml).

### Native and mobile builds

The build scripts below require macOS with Xcode 26.6 command line tools, Rust
1.99.0, Android SDK platform 37, Android NDK 27.1, `cargo-ndk` 4.1.2, XcodeGen
2.46.0, Java 17 or later, and the Gradle wrapper included here.

```sh
./scripts/generate-bindings.sh
./scripts/smoke-swift-bridge.sh
./scripts/build-rust-ios.sh
xcodegen generate --spec apps/ios/project.yml --project apps/ios
# Build-only for the arm64 simulator slice. Uses a generic destination so the
# step does not depend on a particular simulator device name or runtime.
xcodebuild -project apps/ios/AuthenticatorSpike.xcodeproj \
  -scheme AuthenticatorSpike \
  -destination 'generic/platform=iOS Simulator' \
  ARCHS=arm64 build
./scripts/build-rust-android.sh
./apps/android/gradlew -p apps/android assembleDebug
```

From the repository root, with a connected emulator or device (`adb devices` shows it as
`device`), install and launch the debug APK that `assembleDebug` writes under
`apps/android/`:

```sh
adb install -r apps/android/app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n dev.getsotto.authenticator/.MainActivity
```

To try document saving on Android or iOS, tap **Save synthetic test document**
and choose a destination in the system picker. The app exports a fixed test
string and reopens the saved document. It reports success once the length and SHA-256
digest match. This checks the bytes available from the provider at that moment.
Cloud upload and recovery on another device require separate verification.

Open **Preview recovery phrase protection** on either platform to reveal and
hide sample words. Android blocks capture of the preview and hides the words
when the window loses focus. iOS hides the words when the scene becomes inactive
or reports active capture, and warns after a screenshot. Both previews let
you practise entering the sample words using buttons. Android clears a partial
entry when the window loses focus. iOS clears it when the scene becomes
inactive, capture starts or iOS reports a screenshot.

The Android app opts out of system backup. On Android 12 and later it also
excludes its app storage from cloud backup and Android-to-Android transfer.
A device-bound Keystore key stays on the original device. Documents saved
through the system picker are managed by the chosen provider.

On iOS, tap **Check private vault backup setting** to create or reopen
`Library/Application Support/LocalVault`. The app sets the directory’s backup
exclusion and reads it back before reporting success. The setting advises iOS
which data it can omit. A physical backup and restore still needs verification.
[Apple’s backup guidance](https://developer.apple.com/documentation/foundation/optimizing-your-app-s-data-for-icloud-backup)

Run `./scripts/check-bindings-custom-target.sh` to smoke-test the Swift bridge
with a fresh Cargo target directory outside the checkout.

Generated bindings are committed for review and reproducible native builds. Regenerate them only through the script. Native libraries and build outputs are generated locally and are not committed.

The Verify workflow runs the Rust suite, formatting and lint checks, and the
public Node.js vectors on pull requests and pushes to `main`. Its macOS job
also checks that bindings regenerate without a diff and inspects both iOS
slices and both Android ABIs for fixture code and unexpected bridge symbols.

The Android job also runs `./scripts/check-android-maven-mirror.sh`, which reads
the resolved repository URLs and fails if an empty or blank
`SOTTO_MAVEN_CENTRAL_MIRROR` does not fall back to Maven Central.

The Rust dependency audit checks `Cargo.lock` against RustSec on pull requests,
pushes to `main` and once a week. Known vulnerabilities fail the check.
Maintenance warnings appear in the job log. To repeat the scan locally, run
`cargo audit --file Cargo.lock` with cargo-audit 0.23.0.

After regenerating bindings and running both Rust mobile build scripts, run
`./scripts/check-portable-vault-release.sh` to check that the provisional
portable vault stays in Rust test builds. See the
[release boundary findings](docs/engineering/portable-vault-release-boundary.md).

## License

Licensed under Apache License 2.0. See [LICENSE](LICENSE).
