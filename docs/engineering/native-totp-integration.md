# Native TOTP integration spike

The Android shell and Swift smoke test call the same Rust implementation
through generated UniFFI bindings. They exercise the RFC 6238 Appendix B
SHA-1 example for timestamp 59, a 30-second period and eight digits. The
expected code is `94287082`.

Both callers pass the public fixture as bytes. The Android shell also checks
rejection of a single invalid Base32 byte, `0xff`, and the Swift smoke
checks rejection of a malformed suffix after a valid Base32 block.
The Android shell shows the synthetic code and a generic rejection message.

## Native packaging

- iOS uses `./scripts/build-rust-ios.sh` to build the Rust library for arm64
  device and simulator targets and package them into
  `build/ios/AuthenticatorCore.xcframework`.
- Android uses `./scripts/build-rust-android.sh` and `cargo-ndk` to package
  arm64-v8a and x86_64 shared libraries under `apps/android/app/src/main/jniLibs`.
  The APK ABI filters remain restricted to those two architectures.
- UniFFI generated bindings live in the iOS and Android source trees and are
  regenerated with `./scripts/generate-bindings.sh`.

## Reproduce

From the repository root on macOS with the documented toolchains installed:

```sh
cargo test --locked --workspace
./scripts/smoke-swift-bridge.sh
./scripts/build-rust-ios.sh
xcodegen generate --spec apps/ios/project.yml --project apps/ios
# Build the iOS app for the arm64 simulator slice without picking a named
# device. Launching or UI-testing on a particular simulator is a separate step.
xcodebuild -project apps/ios/AuthenticatorSpike.xcodeproj \
  -scheme AuthenticatorSpike \
  -destination 'generic/platform=iOS Simulator' \
  ARCHS=arm64 build
./scripts/build-rust-android.sh
cd apps/android && ./gradlew assembleDebug
```

Earlier reproduction used a named destination such as
`platform=iOS Simulator,name=iPhone 17 Pro,OS=26.3.1`. That still records the
runtime used for historical device checks; the quick-start command above is
build-only and works when available simulator names differ.

The Swift smoke test checks the code and the typed error for the malformed
suffix. Install and launch the Android APK on a supported emulator and check
for `94287082` and the generic rejection message. Inspect the APK with
`unzip -l` to confirm the bridge library is present at
`lib/arm64-v8a/libauthenticator_bridge.so` and
`lib/x86_64/libauthenticator_bridge.so`. Other dependencies, including JNA,
package their own native libraries in those ABI directories.

## Evidence and limits

The original integration spike verified both native builds, app launches and
the configured Android ABIs. The current bridge test checks Swift on macOS.
Android exercises the equivalent input through the app on an emulator.
Physical-device behaviour remains unverified.

This spike has no enrollment, editable seed, account list, real-time countdown,
credential storage, backup, clipboard, or online verification. It demonstrates
native-to-Rust wiring and result parity; it is not production UX or a security
assessment.
