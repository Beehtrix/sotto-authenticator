# Portable vault release boundary

The provisional portable vault in [ADR 0005](../decisions/0005-portable-encrypted-vault-export.md)
includes recovery phrases, deterministic test inputs and a host SQLite
transaction fixture. The mobile builds exclude these Rust test modules.
The earlier [SOT1 snapshot experiment](cross-platform-encrypted-snapshot.md)
also lives in Rust test builds. The native bridge exposes TOTP generation
and the bridge smoke function.

## Reproduce the boundary check

```sh
./scripts/generate-bindings.sh
./scripts/build-rust-ios.sh
./scripts/build-rust-android.sh
./scripts/check-portable-vault-release.sh
```

The check reads Cargo's recorded source inputs and normal dependency graph for
each mobile target. The bridge's direct `tempfile` dependency is test-only.
UniFFI also depends on `tempfile` transitively. The check also rejects
AES-GCM and other fixture dependencies in the normal graph. It rejects
fixture features on shared crates, including `zeroize` on AES, `rc` on
Serde and `serde` on Zeroize. It requires `zeroize` on SHA-1 and SHA-2
for the hash cores that TOTP uses.

The check compares the UniFFI entry points in each packaged iOS static
archive and Android shared library with those in the generated Swift, C and
Kotlin bindings. Update the expected entry points when the bridge interface
changes deliberately.

## Buffer ownership at the current boundary

The TOTP input uses Swift `Data` and Kotlin `ByteArray`. Swift serialises
the data through a temporary byte array before copying it into a Rust
buffer. Kotlin writes the byte array directly to a Rust buffer. The bindings
and the native library must be built from the same interface version.

Rust wraps the lifted Base32 bytes before timestamp and parameter validation.
It also wraps the output before the decoder can write any bytes, so partial
output from a rejected seed clears on drop. Caller buffers, generated
binding copies, decoder temporaries and HMAC's temporary key block and
inner digest sit outside those wrappers. The SHA cores retained by HMAC
clear on drop. A future portable vault interface needs an ownership and
clearing strategy across the full native call.
