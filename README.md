# Kodium

[![Maven Central](https://img.shields.io/maven-central/v/eu.livotov.labs/kodium)](https://search.maven.org/artifact/eu.livotov.labs/kodium)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Kotlin](https://img.shields.io/badge/kotlin-2.3-blue.svg?logo=kotlin)](http://kotlinlang.org)
[![Platform](https://img.shields.io/badge/platform-android%20|%20ios%20|%20jvm%20|%20js%20|%20linux%20|%20macos%20|%20mingw-7f52ff.svg)](http://kotlinlang.org)

<p align="center">
  <img src="logo.svg" width="256" alt="Kodium Logo">
</p>

**Secure. Portable. Pure Kotlin.**

**Kodium** is a comprehensive, pure Kotlin Multiplatform (KMP) cryptography library. It acts as a faithful port of the renowned **TweetNaCl** C library, providing high-speed, high-security cryptographic primitives, advanced **Double Ratchet** session management, and **Post-Quantum Cryptography (PQC)** protocols without *any* native dependencies. 

Write once, encrypt everywhere. Even in a post-quantum world.

---

## 📑 Table of Contents
1. [Kodium Highlights](#-kodium-highlights)
2. [Release Notes](#-release-notes)
3. [Supported Platforms](#-supported-platforms)
4. [Features](#-features)
5. [Installation](#-installation)
6. [Quick Start Guide](#-quick-start)
7. [Documentation](#-documentation)
8. [Examples and Deep Dives](#-examples--deep-dives)
9. [Contributing](#-contributing)
10. [License & Disclaimer](#-license)

---

## ⚡️ Kodium Highlights

*   **Pure Kotlin:** No JNI, no C interop headaches, no complex build scripts for native binaries. Just pure Kotlin code running everywhere.
*   **TweetNaCl Core:** Built on the solid foundation of the TweetNaCl crypto suite, known for its security and simplicity.
*   **Post-Quantum Ready:** Hybrid cryptographic primitives combining classical X25519 with FIPS 203 (ML-KEM) to protect against future quantum computers: X-Wing, and a Double Ratchet whose every step mixes in a fresh ML-KEM-768 secret (ratchet v2). Note that symmetric encryption (SecretBox) is naturally quantum-resistant.
*   **Double Ratchet:** Includes a full implementation of the Double Ratchet Algorithm and X3DH for secure End-to-End Encryption (E2EE), featuring a built-in LRU policy for skipped message keys to prevent memory exhaustion.
*   **Multiplatform Native:** First-class support for Android, iOS, JVM, JavaScript (Browser/Node), Wasm, Linux, macOS, and Windows.
*   **Developer Friendly:** Simple, opinionated APIs for common tasks (Box, SecretBox, Signatures).

---

## 📝 Release Notes

### v1.2.0
*   **Post-Quantum Ratchet v2:** `PQDoubleRatchetSession` gains an ephemeral-KEM ratchet. Every DH step carries a fresh FIPS 203 ML-KEM-768 key, the peer encapsulates to it (never to a long-term key), and the KEM secret, key and ciphertext are bound into the root-key KDF. A session becomes post-quantum from its first completed KEM step on (`isPostQuantumProtected`), even when both long-term keys are LEGACY 1.0.0 keys. Existing v1 sessions move to v2 in place, keeping their root-key chain and needing no new identity keys: call `enableV2()` once the peer is known to run 1.2.0+, or start new sessions with `version = PQRatchetVersion.V2`. v2 is sticky: once the peer has sent v2, v1 can no longer start a chain. Without `enableV2()` a session speaks v1 exactly as before. See [Ratchet v1 and v2](docs/pqc/post-quantum-cryptography.md#ratchet-v1-and-v2).
*   **X-Wing:** `Kodium.xwing` implements the X-Wing hybrid KEM (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-11, verified against the draft's vectors). It also offers `seal` / `open`, a one-shot public-key encryption with a mandatory context string, bound to the recipient key, the ciphertext and optional associated data.
*   **Transactional decryption:** Both ratchets now decrypt on a copy of the session state and commit only after the message authenticates. A forged, replayed or corrupted message no longer desynchronises an in-memory session.
*   **Large gaps no longer wedge a session:** More than 1,000 lost messages in a peer's previous chain used to block every later message. The session now keeps the first 1,000 keys and moves on.
*   **Strict Ed25519 verification:** Verification now rejects non-canonical `S` (malleable signatures), non-canonical or small-order public keys, and small-order `R`, like libsodium. Imports of public keys and PQXDH bundles reject such keys. Honest keys and signatures are unaffected.
*   **X25519 low-order points:** An all-zero X25519 result now fails, checked in constant time, in `Kodium.encrypt`/`decrypt`, `Kodium.pqc` and the ratchets. X-Wing runs X25519 exactly as the draft's pseudocode does, which has no such check; its shared secret does not rest on X25519 alone.
*   **Constant-time ML-KEM compression:** The division by q on secret coefficients (KyberSlash) is replaced by a multiply-and-shift. It is exhaustively tested against the division over every reachable input.
*   **Hardening:** Result-returning APIs no longer throw on malformed input. Key constructors copy the caller's arrays. Hybrid public keys are validated on construction (exact sizes, FIPS 203 modulus check), so `mlKemVariant` never throws, and `requireVariant(MlKemVariant.FIPS_203)` lets protocols insist on real ML-KEM keys. `PQSharedSecret` and private keys no longer print secrets. Base64 errors no longer echo their input. PQXDH zeroes its intermediate DH outputs, ML-KEM shared secrets and key material, and the initiator's ephemeral secret, before it returns.
*   **Session state format:** A versioned layout is used from this release on. It still begins with the own long-term key, so applications that store the state without that block keep working. A v1 responder's state no longer contains its long-term classical secret outside that block. States written by 1.0.x and 1.1.x import unchanged; 1.1 and older cannot read states written by 1.2.
*   **BREAKING (source):** `PQRatchetMessage.header` is now a `PQRatchetMessageHeader` (`PQRatchetHeader` for v1, `PQRatchetHeaderV2` for v2). `KodiumPublicKey` and `KodiumPqcPublicKey` are no longer data classes, so they have no `copy()` or destructuring. Their constructors reject wrong sizes, and the hybrid constructor also rejects an ML-KEM key that fails the FIPS 203 modulus check. `KodiumPqcPrivateKey.importFromArray` requires exactly 2,432 bytes.
*   **Docs:** Corrected the "Signed PreKey" wording (Kodium never signs or verifies prekeys), the claim that associated data prevents replays, the PQ header sizes and the public-key sizes (64 bytes classical, 1,248 bytes hybrid).


**Upgrading from 1.1.0 or 1.0.0:** no new keys are needed. Existing keys, stored ciphertexts, PQXDH bundles and persisted sessions keep working, and until you call `enableV2()` nothing changes on the wire. Check these points before you roll out:

*   **Enable v2 only when the peer runs 1.2.0 or later.** Kodium 1.1.0 and older cannot read v2 messages. Once a peer has sent v2, the session cannot go back to v1.
*   **Saved sessions cannot be rolled back.** Kodium 1.1.0 and older cannot read a session state saved by 1.2.0. Keep the old states if you might downgrade the library.
*   **Stored peer keys must match byte for byte.** v2 binds a hash of both sides' complete long-term hybrid public keys. v1 never used the peer key's Ed25519 half, so a stored peer key that differs there works in v1 but makes v2 fail in one direction once the session upgrades. Before you call `enableV2()`, check that each stored peer key equals the key the peer actually uses.
*   **Stricter checks on input.** Ed25519 verification and key imports reject non-canonical signatures and small-order keys, and an all-zero X25519 result fails. Honest keys and signatures are unaffected, but signatures from lenient third-party signers may now fail. `KodiumPqcPrivateKey.importFromArray` takes exactly 2,432 bytes. Result-returning APIs now report malformed input as a failure instead of throwing.
*   **Source changes.** Recompile against the breaking changes listed above: the type of `PQRatchetMessage.header`, and public keys that are no longer data classes.
*   **Peers still on 1.0.0.** The 1.1.0 caveat still applies: 1.0.0 peers cannot encrypt to FIPS 203 keys, so keys they must reach need `MlKemVariant.LEGACY`.
*   **X-Wing is new and separate.** It refuses LEGACY ML-KEM keys, and it does not interoperate with BouncyCastle 1.80, which implements an older draft.

### v1.1.0
*   **ML-KEM Conformance Fix ([#11](https://github.com/LivotovLabs/kodium/issues/11)):** ML-KEM's matrix and noise sampling read the fixed-length SHAKE digest instead of the XOF output, so most of the sampled coefficients were zero. Keys were weak and did not interoperate with other ML-KEM implementations. New keys now follow NIST FIPS 203 exactly, verified against the NIST ACVP known answers and against BouncyCastle.
*   **Full Backward Compatibility:** Every key generated by 1.0.0 keeps working unchanged, and so does every stored ciphertext, PQXDH bundle and persisted `PQDoubleRatchetSession`. It works with both 1.0.0 and 1.1.0 peers. The ML-KEM variant of a key (`MlKemVariant.FIPS_203` or `MlKemVariant.LEGACY`) is recognised from the key material and followed automatically. Nothing changes on the wire or in any storage format.
*   **BREAKING CHANGE: New keys default to FIPS 203:** `Kodium.pqc.generateKeyPair()` and `MLKEM.keyPair()` now produce FIPS 203 keys, which Kodium 1.0.0 peers cannot encrypt to. Existing keys are not affected. During a rolling upgrade, use `Kodium.pqc.generateKeyPair(MlKemVariant.LEGACY)` for keys that 1.0.0 peers must reach. `KodiumPqcPublicKey.mlKemVariant` helps you find legacy keys to rotate later. See [ML-KEM Variants](docs/pqc/post-quantum-cryptography.md#3-ml-kem-variants-and-kodium-100-compatibility).
*   **Seeded Hybrid Keys ([#12](https://github.com/LivotovLabs/kodium/issues/12)):** `Kodium.pqc.generateKeyPair(seed)` derives a hybrid key pair deterministically from 32 bytes. The same seed gives a byte-identical key on every platform and in every release. It uses derivation version 1 (HKDF-SHA-256, salt `kodium-seeded-hybrid-v1`), pinned by golden vectors in `seeded-hybrid-vectors.json`. `Kodium.generateKeyPair(seed)` does the same for classical keys (salt `kodium-seeded-ed25519-v1`).
*   **BIP-39 Mnemonics ([#12](https://github.com/LivotovLabs/kodium/issues/12)):** New `io.kodium.mnemonic.Bip39` encodes 16 to 32 bytes of entropy as 12 to 24 English words with a checksum. It also offers per-word validation and autocomplete, and identical Unicode (NFKD) normalisation on every platform. There is deliberately no mnemonic-to-seed PBKDF2 step.

### v1.0.0
*   **First Stable Release:** Kodium is now officially stable and ready for production use.
*   **Stable API:** All cryptographic primitives, Double Ratchet, and Hybrid Post-Quantum (PQC) protocols are finalized.
*   Includes all improvements from the beta series, including the high-performance Base64 migration.

### v1.0.0-beta-3
*   **BREAKING CHANGE: Base58 to Base64 Migration:** Completely replaced the slow, custom Base58 encoding implementation with the high-performance, native Kotlin `kotlin.io.encoding.Base64`.
*   **Performance Boost:** Significant reduction in encoding/decoding overhead across all platforms.
*   **API Updates:** All `...ToEncodedString` and `...FromEncodedString` methods now use Base64 with a 4-byte checksum for integrity. Method parameters previously named `...B58` have been renamed to `...Base64` for clarity.
*   **Native Compatibility:** Leverages platform-optimized Base64 implementations where available via Kotlin's standard library.

### v1.0.0-beta-2
*   **Signature Bug Fix:** Resolved a critical issue where both classical and hybrid PQC signatures failed verification when using the default public key.
*   **Unified Public Keys:** Updated both `KodiumPublicKey` and `KodiumPqcPublicKey` to include encryption and signing keys, simplifying key management and ensuring consistent behavior.
*   **Raw Cryptographic API:** Restored and expanded raw `ByteArray` methods for signing and verification (`signDetached`, `verifyDetached`) across all namespaces.
*   **Improved Serialization:** Enhanced serialization for all keys and sessions to maintain cross-platform consistency and support the unified public key structure.

### v1.0.0-beta-1
*   **Security & Compatibility Fix:** Fixed a critical bug in the internal SHA-512 implementation that caused Ed25519 detached signatures to fail verification against external systems (e.g., standard JWT validators). Kodium signatures are now fully standard and cross-compatible.
*   **Optimization:** Replaced manual SHA-512 and secure random byte generation logic with optimized calls to the `kotlincrypto` library for improved performance and stability.
*   **Testing & Reliability:** Added comprehensive tests for large payload signatures (~37KB) to ensure robust block padding and boundary handling.
*   **Documentation:** Corrected API documentation to accurately reflect the use of PBKDF2 with HMAC-SHA256 (instead of HMAC-SHA512) for symmetric key derivation.

### v1.0.0-alpha-3
*   **Advanced Key Management:** Added support for raw, unprotected `ByteArray` exports and imports (`exportToArray()`, `importFromArray()`) across all private keys (`KodiumPrivateKey`, `KodiumPqcPrivateKey`) and E2EE sessions (`DoubleRatchetSession`, `PQDoubleRatchetSession`) to support apps managing their own secure storage.
*   **High-Performance Persistence:** Introduced `ByteArray` precomputed key support for symmetric encryption and state persistence, allowing developers to bypass PBKDF2 overhead when importing/exporting keys and ratchet sessions.
*   **Convenience API Additions:** Added `Kodium.generateHighEntropyKey()`, `Kodium.generateRandomSalt()`, and `Kodium.deriveKeyFromPassword()` to simplify symmetric key lifecycle management.

### v1.0.0-alpha-2
*   Ed25519 detached signature support

### v1.0.0-alpha-1  
*   **Post-Quantum Cryptography:** Added `Kodium.pqc` namespace with support for Hybrid ML-KEM-768 + X25519 encryption.
*   **FIPS 203 Compliance:** Integrated a pure Kotlin implementation of the ML-KEM (Kyber) standard.
*   **Double Ratchet Algorithm:** Full implementation of the Signal-style Double Ratchet and X3DH protocols for secure End-to-End Encrypted messaging.
*   **Expanded HKDF:** Updated secret mixing to support high-entropy hybrid keys.
*   Upgraded to **Kotlin 2.3.10**.
*   Full KDoc documentation for all public APIs.
*   Improved test coverage across JVM and JS targets.

### v0.0.1
*   Initial implementation of the library.
*   Port of TweetNaCl (Box, SecretBox, Signatures).
*   Base58Check encoding/decoding.

---

## 🌍 Supported Platforms

| Platform | Support |
| :--- | :---: |
| **Android** | ✅ |
| **iOS** (Arm64, X64, Sim) | ✅ |
| **JVM** (Java 17+) | ✅ |
| **JavaScript** (Browser/Node) | ✅ |
| **Wasm** (WebAssembly) | ✅ |
| **macOS** (Arm64, X64) | ✅ |
| **Linux** (X64) | ✅ |
| **Windows** (MinGW X64) | ✅ |

---

## 🛠 Features

*   **End-to-End Encryption:** Double Ratchet Algorithm & X3DH (Extended Triple Diffie-Hellman).
*   **Post-Quantum Hybrid Encryption:** FIPS 203 (ML-KEM-768) + Curve25519 authenticated encryption.
*   **Post-Quantum Double Ratchet:** A ratchet whose every DH step mixes in a fresh ML-KEM-768 secret (v2), with in-place upgrade of existing v1 sessions.
*   **X-Wing:** The X-Wing hybrid KEM (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-11) and a one-shot `seal` / `open` built on it.
*   **Public-Key Cryptography (Box):** Authenticated encryption using Curve25519, XSalsa20, and Poly1305.
*   **Secret-Key Cryptography (SecretBox):** Authenticated encryption using XSalsa20 and Poly1305.
*   **Digital Signatures:** Ed25519 high-speed, high-security signatures.
*   **Key Management:** Secure generation, import, and export of keys (Raw & Base64Check).
*   **Utils:** Robust Base64Check encoding/decoding and HKDF (RFC 5869).

---

## 📦 Installation

Add Kodium to your common module's dependencies.

**Gradle (Kotlin DSL)**
```kotlin
implementation("eu.livotov.labs:kodium:1.2.0")
```

**Gradle (Groovy)**
```groovy
implementation 'eu.livotov.labs:kodium:1.2.0'
```

**Maven**
```xml
<dependency>
    <groupId>eu.livotov.labs</groupId>
    <artifactId>kodium</artifactId>
    <version>1.2.0</version>
</dependency>
```

---

## 🚀 Quick Start

### 1. Secure Messaging (Double Ratchet)
Kodium provides a complete implementation of the Double Ratchet algorithm for secure E2EE messaging.

```kotlin
// Alice initializes her session as the initiator
val aliceSession = DoubleRatchetSession.initializeAsInitiator(sharedSecret, responderRatchetKey)

// Encrypt a message to a Base58 string
val encrypted = aliceSession.encryptToEncodedString("Hello Bob!".encodeToByteArray()).getOrThrow()

// Bob decrypts it back
val bobSession = DoubleRatchetSession.initializeAsResponder(sharedSecret, responderRatchetKeyPair)
val decrypted = bobSession.decryptFromEncodedString(encrypted).getOrThrow()
```

### 2. Post-Quantum Secure Messaging (PQ Double Ratchet)
Upgrade your E2EE sessions to be resistant to quantum computer attacks using the `PQDoubleRatchetSession`.

```kotlin
// Alice initializes her PQ session using the secrets from PQXDH
val aliceSession = PQDoubleRatchetSession.initializeAsInitiator(
    sharedSecret = aliceSharedSecret.masterSecret,
    responderPqcPublicKey = fetchedBobBundle.pqcKey,
    ourPqcPrivateKey = aliceHybridKeys
)

val encrypted = aliceSession.encryptToEncodedString("Post-Quantum Hello!".encodeToByteArray()).getOrThrow()

// Bob initializes his session using his keys and Alice's provided payload
val bobSession = PQDoubleRatchetSession.initializeAsResponder(
    sharedSecret = bobSharedSecret,
    ourPqcPrivateKey = bobHybridKeys,
    initiatorPqcPublicKey = fetchedAlicePayload.pqcPublicKey!!
)
val decrypted = bobSession.decryptFromEncodedString(encrypted).getOrThrow()
```

### 2. Post-Quantum Encryption (Hybrid PQC)
Protect your data against future quantum computer attacks using the hybrid `Kodium.pqc` suite.

```kotlin
// 1. Generate Hybrid Keys (X25519 + ML-KEM-768)
val myKeys = Kodium.pqc.generateKeyPair()
val theirPublicKey = ... // Received from peer

// 2. Encrypt
val encrypted = Kodium.pqc.encryptToEncodedString(
    mySecretKey = myKeys,
    theirPublicKey = theirPublicKey,
    data = "Secret message".encodeToByteArray()
).getOrThrow()

// 3. Decrypt
val decrypted = Kodium.pqc.decryptFromEncodedString(
    mySecretKey = myKeys,
    theirPublicKey = theirPublicKey,
    data = encrypted
).getOrThrow()
```

### 3. Asymmetric Encryption (Box)
Securely exchange messages between Alice and Bob without session management.

```kotlin
// 1. Generate keys
val alice = Kodium.generateKeyPair()
val bob = Kodium.generateKeyPair()

// 2. Alice encrypts a message for Bob
val message = "The eagle flies at midnight.".encodeToByteArray()

val encryptedResult = Kodium.encryptToEncodedString(
    mySecretKey = alice,
    theirPublicKey = bob.getPublicKey(),
    data = message
)

// 3. Bob decrypts the message
encryptedResult.onSuccess { cipherText ->
    Kodium.decryptFromEncodedString(
        mySecretKey = bob,
        theirPublicKey = alice.getPublicKey(),
        data = cipherText
    ).onSuccess { decryptedBytes ->
        println("Decrypted: ${decryptedBytes.decodeToString()}")
    }
}
```

### 4. Symmetric Encryption (SecretBox)
Protect data with a shared password/secret.

```kotlin
val password = "CorrectHorseBatteryStaple"
val secretData = "Launch codes: 12345".encodeToByteArray()

// Encrypt
val encryptedResult = Kodium.encryptSymmetricToEncodedString(password, secretData)

// Decrypt
encryptedResult.onSuccess { cipherText ->
    val decryptedResult = Kodium.decryptSymmetricFromEncodedString(password, cipherText)
    println("Restored: ${decryptedResult.getOrThrow().decodeToString()}")
}
```

### 5. Digital Signatures
Prove authenticity and integrity using detached Ed25519 digital signatures.

```kotlin
val myPrivateKey = Kodium.generateKeyPair()
val message = "This message is authentic".encodeToByteArray()

// Sign
val signatureB58 = Kodium.signDetachedToEncodedString(myPrivateKey, message).getOrThrow()

// Verify using the signer's Public Key
val isValid = Kodium.verifyDetachedFromEncodedString(
    theirPublicKey = myPrivateKey.getPublicKey(), 
    data = message, 
    signatureB58 = signatureB58
)
```

### 6. Key Export & Import
Easily store keys using Base58Check encoding.

```kotlin
val keyPair = Kodium.generateKeyPair()

// Export Public Key (Safe to share, contains both encryption and signing keys)
val pubKeyString = keyPair.getPublicKey().exportToEncodedString()

// Export Private Key (Encrypted with a password)
val privKeyString = keyPair.exportToEncryptedString("StrongPassword")

// Import later
val restoredKeyPair = KodiumPrivateKey.importFromEncryptedString(
    data = privKeyString.getOrThrow(), 
    password = "StrongPassword"
)
```

### 7. Seeded Keys and Mnemonics
A hybrid key can be derived from 32 bytes of entropy, which can be written down as 24 BIP-39 words. For example, Keylane prints such a "paper key" so that a user who loses every device can type the words into a fresh install and get back exactly the same key pair.

```kotlin
// Create: 32 random bytes -> key pair + 24 words to write down
val entropy = Kodium.generateHighEntropyKey()
val paperKey = Kodium.pqc.generateKeyPair(entropy)   // deterministic
val words = Bip39.encode(entropy)                    // 24 words

// Restore on a new device: words -> the very same key pair
val restored = Bip39.decode(typedWords) ?: error("A word is misspelled or out of order")
val sameKey = Kodium.pqc.generateKeyPair(restored)
```

`Bip39.isWord` and `Bip39.complete` validate and autocomplete each word while the user types. The entropy is as sensitive as the private key, so zero it once you are done. See [Seeded Keys & Mnemonics](docs/core-crypto/seeded-keys-and-mnemonics.md).

---

## 📖 Documentation

The complete documentation for Kodium is available online and within the repository.

👉 **[Online Documentation (Manual & API Reference)](https://livotovlabs.gitbook.io/kodium/)**

The `docs/` directory is structured for GitBook and contains:
*   [**Manual**](docs/README.md): High-level guides, architectural overviews, and usage examples.
*   [**API Reference**](docs/api/index.md): Detailed documentation for every package, class, and function, generated from KDocs.

---

## 📚 Examples & Deep Dives

For advanced usage and detailed technical explanations, refer to our deep-dive standalone guides.

### 1. End-to-End Encrypted Chat (Double Ratchet)
Learn how to build a fully secure, asynchronous peer-to-peer chat application using the classical Double Ratchet protocol. This guide covers the complete lifecycle:
*   Account creation and public key publishing.
*   Asynchronous X3DH handshake.
*   Session initialization and secure message exchange.
*   Advanced topics like Context Binding and Session State Persistence.

👉 **[Read the full Double Ratchet & X3DH Guide](docs/e2ee/double-ratchet.md)**

### 2. Post-Quantum Cryptography (PQC)
Future-proof your application against "Harvest Now, Decrypt Later" attacks by upgrading to Kodium's Hybrid PQC suite. This guide covers:
*   The theory behind mixing X25519 with FIPS 203 (ML-KEM-768).
*   Managing and persisting large Hybrid Keys.
*   Establishing a Post-Quantum Double Ratchet session for next-generation E2EE security.

👉 **[Read the full PQC Reference Guide](docs/pqc/post-quantum-cryptography.md)**

---

## 🤝 Contributing

We welcome contributions! If you're interested in building Kodium from source, running tests, or updating the documentation, please refer to our [Developer Guide](DEVELOPER.md).

---

## ⚖️ License

Kodium is licensed under the [Apache 2.0 License](LICENSE).

The Post-Quantum ML-KEM math implementation in this project is based on the excellent [KyberKotlin](https://github.com/ronhombre/KyberKotlin) project by Ron Lauren Hombre.

The BIP-39 English wordlist embedded in `io.kodium.mnemonic` comes from [BIP 39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) by Marek Palatinus, Pavol Rusnak, Aaron Voisine and Sean Bowe. It is used under the MIT License; the full notice is in [`Bip39EnglishWordlist.kt`](kodium/src/commonMain/kotlin/io/kodium/mnemonic/Bip39EnglishWordlist.kt).

```text
Copyright 2026 Livotov Labs Ltd.
```

---
*Disclaimer: While this library implements standard cryptographic primitives based on TweetNaCl, it has **not been audited** by a security expert. Users should always review security requirements for their specific use case and use at their own risk.*
