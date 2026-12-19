# Post-Quantum Cryptography (PQC) in Kodium

Kodium provides high-performance, pure Kotlin support for Post-Quantum Cryptography (PQC). Our implementation follows the **Hybrid Approach**, which is currently recommended by global cybersecurity agencies (such as NIST and ANSSI) for transitioning to a quantum-resistant future.

## 🛡 The Hybrid Approach

Quantum computers, while not yet powerful enough to break modern encryption, pose a future threat to classical asymmetric algorithms like RSA and Elliptic Curve Cryptography (including X25519).

To mitigate this risk without sacrificing the proven security of classical methods, Kodium's PQC suite uses a hybrid model:
1.  **Classical Layer:** Uses **X25519** (Curve25519) Diffie-Hellman.
2.  **Quantum Layer:** Uses **ML-KEM-768** (FIPS 203), formerly known as Kyber.

The secrets from both layers are mixed using **HKDF-SHA256**. This ensures that the resulting encryption is:
*   **At least as secure as X25519** (if ML-KEM is ever found to have a flaw).
*   **Secure against Quantum Computers** (if X25519 is ever broken by a large-scale quantum machine).

---

## 🔑 Key Management

PQC keys are significantly larger than classical keys. Kodium uses dedicated classes to ensure type safety and prevent accidental misuse.

### 1. Generating Keys
```kotlin
// Generates a hybrid key pair
val myKeys: KodiumPqcPrivateKey = Kodium.pqc.generateKeyPair()

// Extract the public part to share with others
val myPublicKey: KodiumPqcPublicKey = myKeys.getPublicKey()
```

### 2. Exporting and Importing
Keys are exported as Base64-encoded strings with checksums for easy storage.

```kotlin
// Export Public Key (Safe to share)
val base64Pk: String = myPublicKey.exportToEncodedString()

// Export Private Key (Encrypted with a string password)
val base64Sk: String = myKeys.exportToEncryptedString("your-secure-password").getOrThrow()

// Export Private Key (Encrypted with a fast, precomputed ByteArray key)
val storageKey: ByteArray = Kodium.generateHighEntropyKey()
val base64FastSk: String = myKeys.exportToEncryptedString(storageKey).getOrThrow()

// Export Raw Private Key (Unprotected - Use only if your app manages secure storage encryption!)
val rawPrivKey: ByteArray = myKeys.exportToArray()

// Import back
val importedPk = KodiumPqcPublicKey.importFromEncodedString(base64Pk).getOrThrow()
val importedSk = KodiumPqcPrivateKey.importFromEncryptedString(base64Sk, "your-secure-password").getOrThrow()
val importedFastSk = KodiumPqcPrivateKey.importFromEncryptedString(base64FastSk, storageKey).getOrThrow()
val importedRawSk = KodiumPqcPrivateKey.importFromArray(rawPrivKey).getOrThrow()
```

**Key Size Reference:**
| Key Type | Raw Size (approx) | Base64 Encoded Size |
| :--- | :--- | :--- |
| **Classical PK** | 64 Bytes (X25519 + Ed25519) | ~92 chars |
| **Hybrid PQC PK** | 1,248 Bytes (X25519 + Ed25519 + ML-KEM-768) | ~1,672 chars |

### 3. ML-KEM Variants and Kodium 1.0.0 Compatibility

Kodium 1.0.0 and earlier expanded ML-KEM's matrix and noise from truncated SHAKE output
([issue #11](https://github.com/LivotovLabs/kodium/issues/11)). Those keys work between Kodium peers but are
not FIPS 203 keys: other ML-KEM implementations cannot talk to them, and their ML-KEM half does not have
ML-KEM's post-quantum security. The classical X25519/Ed25519 half was never affected.

Since 1.1.0, every hybrid key has an `MlKemVariant`:

| Variant | Produced by | Interoperates with |
| :--- | :--- | :--- |
| `FIPS_203` | `Kodium.pqc.generateKeyPair()` (default since 1.1.0) | Kodium 1.1.0+, BouncyCastle, any FIPS 203 implementation |
| `LEGACY` | Kodium 1.0.0, or `Kodium.pqc.generateKeyPair(MlKemVariant.LEGACY)` | Kodium 1.0.0 and 1.1.0+ |

The variant is recognised from the key material, so nothing is stored or sent with it. Encryption follows
the recipient's key and decryption follows your own key. **Existing keys, stored ciphertexts, PQXDH bundles
and persisted `PQDoubleRatchetSession`s from 1.0.0 keep working without any migration**, and what 1.1.0
sends to a 1.0.0 key is exactly what 1.0.0 would have sent.

The one thing 1.0.0 cannot do is encrypt to a `FIPS_203` key: the recipient ends up with a different
ML-KEM secret, and decryption fails. In a PQ ratchet this surfaces on the *first reply* from a 1.0.0 peer,
because each reply encapsulates to the other side's hybrid key. While any peer that must reach your keys
may still run Kodium 1.0.0, generate those keys as `LEGACY`:

```kotlin
// During a rolling upgrade: keys that Kodium 1.0.0 peers must be able to encrypt to
val identityKey = Kodium.pqc.generateKeyPair(MlKemVariant.LEGACY)

// Once every peer runs 1.1.0 or later: find legacy keys and replace them
if (publishedKey.mlKemVariant == MlKemVariant.LEGACY) { /* rotate */ }
val newKey = Kodium.pqc.generateKeyPair() // FIPS_203
```

| Sender → Recipient's key | `LEGACY` key | `FIPS_203` key |
| :--- | :---: | :---: |
| Kodium 1.0.0 | ✅ | ❌ |
| Kodium 1.1.0+ | ✅ | ✅ |

---

## 📦 Basic Encryption & Decryption

The `Kodium.pqc` namespace mirrors the standard `Kodium` API but requires PQC-specific key types.

```kotlin
val aliceKeys = Kodium.pqc.generateKeyPair()
val bobPublicKey = ... // Received from Bob

val data = "Quantum-resistant secret".encodeToByteArray()

// Alice encrypts for Bob
val encrypted: ByteArray = Kodium.pqc.encrypt(
    mySecretKey = aliceKeys,
    theirPublicKey = bobPublicKey,
    data = data
).getOrThrow()

// Bob decrypts
val decrypted: ByteArray = Kodium.pqc.decrypt(
    mySecretKey = bobKeys,
    theirPublicKey = alicePublicKey,
    cipher = encrypted
).getOrThrow()
```

---

## 🔄 Double Ratchet & PQXDH Integration

The Double Ratchet algorithm in Kodium has been fully upgraded to support a **Post-Quantum Cryptographic Suite**. This allows you to establish end-to-end encrypted sessions that are resistant to "Harvest Now, Decrypt Later" attacks.

### Example: P2P Secure Chat (Post-Quantum)

This example demonstrates how Alice and Bob can securely exchange messages using the `PQDoubleRatchetSession` across the typical phases of an E2EE chat application.

#### Phase 1: Account Creation & Key Publishing

Users Alice and Bob create their accounts. During registration, their devices generate the necessary cryptographic keys, including the new Hybrid PQC Keys, and publish them to a central server.

```kotlin
import io.kodium.Kodium
import io.kodium.ratchet.PQXDH

// Bob creates an account and generates his standard Identity Keys
val bobIdentityKey = Kodium.generateKeyPair()

// Bob generates his long-term Hybrid Post-Quantum Keys for the KEM encapsulation
val bobHybridKeys = Kodium.pqc.generateKeyPair()

// Bob publishes his "PQC Public Bundle" to the chat server
val bobBundle = PQXDH.PublicBundle(
    identityKey = bobIdentityKey.getPublicKey(),
    pqcKey = bobHybridKeys.getPublicKey()
)

// Bob encodes the bundle to a Base64 string to easily send it over the network
val bobBundleString = bobBundle.exportToEncodedString().getOrThrow()

// --- Meanwhile, on Alice's device ---
val aliceIdentityKey = Kodium.generateKeyPair()
val aliceHybridKeys = Kodium.pqc.generateKeyPair() 
```

#### Phase 2: Alice Initiates Contact

Alice starts a chat with Bob. Her device fetches Bob's public bundle from the server and computes the quantum-resistant shared secret.

```kotlin
// Alice fetches Bob's Base64 encoded bundle string from the server
val fetchedBobBundleString = "..." // Fetched from server
// Authenticate the bundle before you use it: see "Authenticating Bundles" below.
val fetchedBobBundle = PQXDH.PublicBundle.importFromEncodedString(fetchedBobBundleString).getOrThrow()

// Alice computes the shared secret using PQXDH.
// Under the hood, this performs an X25519 DH exchange AND an ML-KEM encapsulation,
// mixing the results via HKDF.
val aliceSharedSecret = PQXDH.calculateSecretAsInitiator(
    initiatorIdentityKey = aliceIdentityKey,
    initiatorPqcKey = aliceHybridKeys,
    responderBundle = fetchedBobBundle
)

import io.kodium.ratchet.PQDoubleRatchetSession

// Alice initializes her PQC-enabled Double Ratchet session.
// Note: She provides Bob's KodiumPqcPublicKey and her own Private Key.
val aliceSession = PQDoubleRatchetSession.initializeAsInitiator(
    sharedSecret = aliceSharedSecret.masterSecret,
    responderPqcPublicKey = fetchedBobBundle.pqcKey,
    ourPqcPrivateKey = aliceHybridKeys
)

// Alice encrypts her first message.
// The session automatically handles the KEM encapsulation and attaches the 
// hybrid ciphertext (~1KB) to the message header.
val messageFromAlice = "Hello Bob, securely in the Post-Quantum era!".encodeToByteArray()
val firstEncodedMessage = aliceSession.encryptToEncodedString(messageFromAlice).getOrThrow()

// Alice sends `firstEncodedMessage` to the server, along with her `aliceSharedSecret.encapsulationPayload`
// (which is exported to a string) so Bob can decapsulate and compute the shared secret.
val alicePayloadString = aliceSharedSecret.encapsulationPayload.exportToEncodedString().getOrThrow()
```

#### Phase 3: Bob Responds & Secure Chat Continues

Bob receives Alice's request. His device uses his private keys and Alice's provided payload to compute the identical shared secret and initialize his session.

```kotlin
import io.kodium.ratchet.PQXDH.PQInitiatorPayload

// Bob parses Alice's payload from the server
val fetchedAlicePayload = PQInitiatorPayload.importFromEncodedString(alicePayloadString).getOrThrow()

// Bob computes the shared secret using Alice's provided payload
val bobSharedSecret = PQXDH.calculateSecretAsResponder(
    responderIdentityKey = bobIdentityKey,
    responderPqcKey = bobHybridKeys,
    initiatorPayload = fetchedAlicePayload // Received from Alice
)

// Bob initializes his session using his Hybrid Private Key and Alice's Public Key from the payload
val bobSession = PQDoubleRatchetSession.initializeAsResponder(
    sharedSecret = bobSharedSecret,
    ourPqcPrivateKey = bobHybridKeys,
    initiatorPqcPublicKey = fetchedAlicePayload.pqcPublicKey!!
)

// Bob decrypts Alice's first message.
// The session detects the PQC header, decapsulates the ML-KEM secret,
// mixes it with the X25519 secret, and steps the ratchet.
val decryptedByBob = bobSession.decryptFromEncodedString(firstEncodedMessage).getOrThrow()
println("Bob reads: ${decryptedByBob.decodeToString()}") 
// Output: "Hello Bob, securely in the Post-Quantum era!"

// ---------------------------------------------------------
// BOB REPLIES
// ---------------------------------------------------------

// When Bob replies, his session encapsulates a new ML-KEM secret for Alice's next turn.
// Note: The DH Ratchet step is triggered automatically when the direction of messages changes!
val encryptedReplyFromBob = bobSession.encryptToEncodedString(
    "Loud and clear, Alice!".encodeToByteArray()
).getOrThrow()

// --- Back on Alice's device ---
// Alice receives and decrypts Bob's reply
val decryptedByAlice = aliceSession.decryptFromEncodedString(encryptedReplyFromBob).getOrThrow()
println("Alice reads: ${decryptedByAlice.decodeToString()}") 
// Output: "Loud and clear, Alice!"
```


### Authenticating Bundles

Kodium does not sign or verify a `PQXDH.PublicBundle`, and PQXDH puts no identities into its key derivation. A bundle used exactly as the server returns it can be swapped by the server, or by anyone who can change what it serves. Alice then shares a session with the attacker instead of Bob (key substitution), or messages can be made to look addressed to someone else (unknown-key share). Your application must authenticate the bundle before it calls `calculateSecretAsInitiator`:

1. **The owner signs the bundle.** Bob signs the exported bundle string with his identity key and publishes the signature with it.
2. **The peer checks the signature against a key it already trusts.** That is Bob's identity key as Alice knows it from elsewhere: compared out of band (a safety number or QR code), or pinned at first contact (trust on first use). It must never be the identity key inside the fetched bundle, which the attacker would replace along with everything else. Treat a changed identity key as an alert, not as a routine update.

```kotlin
// Bob, when publishing: sign the exact bytes he uploads
val bobBundleString = bobBundle.exportToEncodedString().getOrThrow()
val bobBundleSignature = Kodium.signDetached(bobIdentityKey, bobBundleString.encodeToByteArray()).getOrThrow()
// Upload bobBundleString together with bobBundleSignature

// Alice, before PQXDH. trustedBobIdentity is the KodiumPublicKey she already trusts for Bob.
require(Kodium.verifyDetached(trustedBobIdentity, fetchedBobBundleString.encodeToByteArray(), fetchedBobBundleSignature)) {
    "Bob's bundle is not signed by the identity key we trust"
}
val fetchedBobBundle = PQXDH.PublicBundle.importFromEncodedString(fetchedBobBundleString).getOrThrow()
require(fetchedBobBundle.identityKey == trustedBobIdentity) { "The bundle names a different identity key" }
```

Kodium also leaves these to the application:

*   **No signed prekeys:** the X25519 half of `pqcKey` plays the role of Signal's signed prekey, but Kodium signs nothing.
*   **No identity binding:** the initiator's identity travels in `PQInitiatorPayload`. Bob must check it against the identity he expects before he trusts the session.
*   **No handshake freshness:** PQXDH has no prekey identifiers or timestamps, so Kodium cannot tell a replayed `PQInitiatorPayload` from a new one. Track handshakes you have accepted, or add your own freshness check.

### Protocol Changes
When PQC is enabled in a Double Ratchet session via `PQDoubleRatchetSession`:
*   **Handshake:** The initial key exchange (`PQXDH`) includes an ML-KEM encapsulation alongside the standard X25519 prekeys. Nothing in a PQXDH bundle is signed; authenticate bundles in your application.
*   **Ratchet steps:** Every asymmetric ratchet step performs both an X25519 DH exchange and an ML-KEM step, and HKDF combines the two secrets into the new root key. Which ML-KEM key that step uses depends on the ratchet version (below).
*   **Header size:** A classical Double Ratchet header is 72 bytes. A v1 `PQRatchetHeader` is 1,160 bytes (64-byte ratchet key, 1,088-byte ML-KEM ciphertext, two counters). A v2 `PQRatchetHeaderV2` is 2,317 bytes, or 1,229 bytes on the one chain that carries no ciphertext.

### Ratchet v1 and v2

**v1** (every Kodium release) encapsulates every ratchet step to the peer's *long-term* ML-KEM key. A session is therefore only as post-quantum as those long-term keys. Keys generated by Kodium 1.0.0 are `MlKemVariant.LEGACY` and give no post-quantum protection at all, so a v1 session between such keys rests on X25519 alone.

**v2** (Kodium 1.2.0+) uses ephemeral KEM keys:
*   At every DH step, each side generates a fresh FIPS 203 ML-KEM-768 key pair and puts the public key in every header of its new sending chain.
*   At its own next DH step, the other side encapsulates to the newest such key, never to a long-term key.
*   The KEM secret, the KEM public key, the ciphertext and both DH public keys all go into the root-key KDF.
*   A spent KEM secret is erased as soon as its step completes.

From the first completed KEM step on, every later root key depends on a real ML-KEM-768 secret, so traffic recorded from then on stays protected even if X25519 falls. `isPostQuantumProtected` tells you when that has happened. A KEM key in a v2 header must pass the FIPS 203 modulus check and classify as `FIPS_203`, or the message is rejected before the session changes.

v2 needs no new identity keys: sessions between LEGACY long-term keys get full v2 protection.

```kotlin
// New session with a peer known to run Kodium 1.2.0 or later:
val session = PQDoubleRatchetSession.initializeAsInitiator(
    sharedSecret, bobPqcPublicKey, aliceHybridKeys, version = PQRatchetVersion.V2
)

// Existing v1 session, once the peer has told you (authenticated, in-band) that it runs 1.2.0+:
session.enableV2()   // the next DH step starts a v2 chain; the root-key chain carries over
```

Rules to keep in mind:
*   **Only enable v2 towards peers that can read it.** Kodium 1.1 and older cannot parse v2 messages. How a peer announces support is up to your application; Kodium only provides `enableV2()`.
*   **A session upgrades by itself on receipt.** An authenticated v2 message from the peer enables v2 locally, and the reply chain is already v2 and encapsulates to the peer's ephemeral key.
*   **No way back.** Once the peer has sent v2 (`hasPeerSentV2`), a v1 message that would start a new chain is rejected. Late messages of earlier v1 chains still decrypt from their stored keys.
*   **Starting versions must match.** A session started in v2 cannot talk to one started in v1.
*   **v2 responders hold no long-term key as their ratchet key.** A v1 responder's first ratchet key is its long-term classical key. Since 1.2.0 its exported state stores a flag in its place, so the key itself appears only in the leading own-key block of the export.
*   **Persisted state is versioned.** `exportToArray()` still starts with the own long-term private key (32 + 2,400 bytes), followed by a format marker and the state. `importFromArray()` reads this format and the unversioned format of 1.0.x and 1.1.x.

---

## 🛩 X-Wing (Hybrid KEM) and Sealing

`Kodium.xwing` implements X-Wing as specified in [draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/): ML-KEM-768 and X25519 combined with SHA3-256. Use it for new designs rather than `Kodium.pqc.encrypt`, whose combiner binds neither the public key nor a label.

*   32-byte private key (a seed), 1,216-byte public key, 1,120-byte ciphertext, 32-byte shared secret.
*   The shared secret stays secure while either ML-KEM-768 or X25519 holds.
*   Public keys are validated on import: exact size, FIPS 203 modulus check, and an ML-KEM half that is not a LEGACY key.
*   The draft's Appendix C vectors are part of the test suite.
*   BouncyCastle 1.80 implements an older draft, whose combiner puts the label first. It derives *different* shared secrets from the same keys and ciphertexts, so it does not interoperate with Kodium or with draft-05 and later.

`seal` / `open` is a one-shot public-key encryption on top of X-Wing:

```kotlin
val bob = Kodium.xwing.generateKeyPair()             // store bob.exportToArray() (the 32-byte seed) securely
val bobPublic = bob.publicKey.exportToEncodedString() // publish this

val context = "MyApp sealed header v2".encodeToByteArray() // mandatory, names the purpose
val sealed = Kodium.xwing.seal(
    XWingPublicKey.importFromEncodedString(bobPublic).getOrThrow(), context, plaintext, associatedData
).getOrThrow()

val opened = Kodium.xwing.open(bob, context, sealed, associatedData).getOrThrow()
```

The key and nonce come from HKDF-SHA-256 over the X-Wing secret, the context, and hashes of the recipient key, the ciphertext and the associated data. A sealed blob therefore cannot be re-addressed, moved to another context, or paired with other associated data.

---

## ⚡️ Technical Specifications

*   **Standard:** NIST FIPS 203 (ML-KEM).
*   **Security Level:** ML-KEM-768 (equivalent to AES-192/RSA-4096 quantum security).
*   **KDF:** HKDF-SHA256 for secret mixing; SHA3-256 for the X-Wing combiner.
*   **Cipher:** XSalsa20-Poly1305 (via NaCl SecretBox).

---
*Note: PQC is a rapidly evolving field. This implementation is based on the finalized FIPS 203 standard. As with all cryptography, ensure your library is kept up to date.*
