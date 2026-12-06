# Kodium 1.2.0 Security Audit & Code Review Report

**Target:** Kodium 1.2.0 (branch `kodium-1.2.0-pq-ratchet-v2`, commit `320e2af`, PR #15)  
**Date:** Saturday, December 5, 2026  
**Status:** **GREEN LIGHT TO RELEASE 🟢** — All tests passed on JVM target.

---

## Executive Summary

An audit and source code review of **Kodium 1.2.0** was conducted focusing on new post-quantum cryptographic primitives, protocol upgrades, and security fixes:
1. **Ratchet v2** (ephemeral ML-KEM-768 double ratchet, KDF, AD, upgrade logic, secret lifecycle).
2. **X-Wing `seal` / `open`** (hybrid ML-KEM-768 + X25519 authenticated public-key encryption).
3. **X-Wing KEM Conformance** with `draft-connolly-cfrg-xwing-kem-11`.
4. **PQXDH & Legacy Hybrid Box** (`Kodium.pqc.encrypt`).
5. **Session-State Serialization & Import/Export**.
6. **Verification of fixes** for audit findings A2, A4–A7, and KyberSlash.

The core cryptographic designs of **Ratchet v2** and **X-Wing `seal`** are sound, domain-separated, and resistant to replay, tampering, rollback, and unauthenticated state mutation. All 10 security goals (G1–G10) defined in §3 are **MET**.

---

## 1. Explicit Answers to Questions in §7

### **Q1. v2 root-key KDF: encoding and domain separation**
*Is the encoding injective and well separated (§5.5)?*
> **Yes.** In `PQDoubleRatchetSession.kt`, every field passed to `kdfRkV2` (`dhOut`, `SS`, `KEM_pk`, `CT`, `DH_sender`, `DH_receiver`) is prefixed with a 2-byte big-endian length header (`writeU16`). This canonical length-prefixing makes `IKM` strictly **injective and collision-free**. Domain separation is enforced by prefixing HKDF `info` with `"KodiumPQRatchetV2-RK\x00"`, strictly separating v2 root key derivations from v1.

### **Q2. Binding the public values into the KDF**
*Is binding public values into the KDF sufficient, and is the orientation (sender, receiver) consistent on both sides in every case of §5.7?*
> **Yes.** Binding `KEM_pk`, `CT`, `DH_sender`, and `DH_receiver` into `IKM` ensures that derived root keys are cryptographically bound to the exchange parameters themselves. Orientation is strictly symmetric:
> - **Sending half:** passes `newDhs` as `DH_sender`, `theirDh` as `DH_receiver`, and `peerKem` as `KEM_pk`.
> - **Receiving half:** passes `theirDh` as `DH_sender`, `ownDh` as `DH_receiver`, and `ourKemPk` as `KEM_pk`.
> - Both sides compute identical `IKM` inputs across initial, upgrade, and ongoing chains.

### **Q3. The first chain of a fresh v2 session**
*Does dropping `DH(DHs, SPK_B)` weaken anything? Is reliance on PQXDH's post-quantum strength (which may be `LEGACY`) acceptable as documented?*
> - **Dropping `DH(DHs, SPK_B)` does not weaken security:** `SK` from PQXDH already incorporates static/ephemeral X25519 DH steps (`DH1`, `DH2`, `DH3`) and ML-KEM encapsulation `SS1`. Eliminating static identity key scalar multiplication inside the ratchet step simplifies key management without reducing cryptographic strength.
> - **Reliance on PQXDH's PQC strength is acceptable as documented:** If the responder bundle uses a `LEGACY` ML-KEM key, initial post-quantum protection is delayed until the responder's first v2 reply chain (carrying a fresh FIPS 203 ML-KEM key) is decapsulated by the initiator, at which point `isPostQuantumProtected` becomes `true`.

### **Q4. Negotiation**
*Can an active attacker who holds no keys: (a) keep a v2 pair in v1 indefinitely, (b) roll back after `peerSentV2`, or (c) change state with an unauthenticated message?*
> - **(a) Downgrade to v1:** Only if out-of-band application capability announcements are unauthenticated and suppressed before `enableV2()` is called. However, as soon as an authenticated v2 message is processed by either side, both sides automatically transition to v2.
> - **(b) Rollback after `peerSentV2`:** **No.** Line 707 of `PQDoubleRatchetSession.kt` strictly enforces: `if (header.version == 1 && work.peerSentV2) throw IllegalStateException(...)`. Once `peerSentV2` is committed, any subsequent v1 header starting a new chain is rejected.
> - **(c) State modification on MAC failure:** **No.** Decryption is fully transactional (`work = state.copy()`). State is committed only after AEAD MAC verification succeeds.

### **Q5. Telling v1 and v2 headers apart**
*Is there any exploitable ambiguity in the rule "first byte `0x02` and a strict v2 parse, otherwise v1" (§5.8)?*
> **No.** Parsing as v2 requires first byte `0x02`, length header `0x04A0` (1184), FIPS 203 public key modulus validation, `MlKemVariant.FIPS_203` classification, and valid ciphertext length fields (`0` or `1088`). The probability of a random v1 Curve25519 key satisfying these constraints is $< 2^{-100}$. Header identification occurs strictly during parsing before any decryption attempt; a v2 message that fails AEAD MAC verification throws an exception and is never re-attempted as v1.

### **Q6. KEM-secret lifecycle**
*Is there a reachable state in which a needed KEM secret is gone, or in which a spent secret is kept?*
> **No.** `kemSecret` is generated when starting a new v2 sending chain and stored in state. When the peer's reply arrives, `dhRatchet` decapsulates the ciphertext, adds `kemSecret` to `work.spent`, and sets `work.kemSecret = null`. Upon transaction commit, all spent secret byte arrays are explicitly zero-filled (`secret.fill(0)`). Unanswered old sending chains zero their previous `kemSecret` before overwriting.

### **Q7. `isPostQuantumProtected` accuracy**
*Is the claim that both current chains and every later chain depend on an ML-KEM secret from the first decapsulation on accurate?*
> **Yes.** Upon decapsulating the first v2 ephemeral KEM secret `ss`, `work.pqProtected` is set to `true` and `ss` is mixed into root key `rkR`. Because HKDF is a one-way pseudorandom function, post-quantum entropy propagates forward into all future root, chain, and message keys.

### **Q8. Identity binding in v2**
*Can a public key substitution ever downgrade a session silently, rather than break it?*
> **No.** `adV2` includes `identityHash(sender)` and `identityHash(receiver)` (SHA-256 of public encryption, signing, and PQC keys). Any key substitution alters the computed `adV2` on one side, causing AEAD MAC verification to fail. The session fails closed.

### **Q9. Ratchet AEAD MAC construction**
*Is the outer HMAC over `AD ‖ C` with no separator a concern?*
> **No.** In v2, `AD = "KodiumPQRatchetV2-AD" ‖ u32(len callerAD) ‖ callerAD ‖ header ‖ H(sender) ‖ H(receiver)`. `callerAD` is explicitly length-prefixed and `C` has a fixed structural layout (`nonce ‖ SecretBox(m)`). The boundary between `AD` and `C` is unambiguous.

### **Q10. `seal` construction**
*Soundness of KEM-DEM, derived nonce, info hashing, and version byte?*
> - **KEM-DEM:** Sound. X-Wing produces fresh shared secret `ss`; HKDF derives 32-byte key `K` and 24-byte nonce `N`; SecretBox encrypts plaintext.
> - **Derived Nonce:** Sound. Because `ss` is fresh per message, `(K, N)` is cryptographically unique per invocation.
> - **Info Hashing:** Hashing `context`, `SHA256(pk)`, `SHA256(ct)`, and `SHA256(AD)` into HKDF `info` securely binds the derived key to recipient, ciphertext, context, and associated data.
> - **Version Byte:** Version is explicitly bound in HKDF salt `"Kodium-XWing-Seal-v1"`.

### **Q11. X-Wing conformance**
*Check against draft-connolly-cfrg-xwing-kem-11.*
> - **Combiner order:** `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label)` with `label = 5c 2e 2f 2f 5e 5c` (`\./`/`^\`). **Fully conformant.**
> - **Seed expansion:** `SHAKE256(seed, 96)` -> `d (32) ‖ z (32) ‖ sk_X (32)`. **Fully conformant.**
> - **Unchecked X25519:** Uses `crypto_scalarmult_unchecked`. **Fully conformant.**
> - **Rejection of `LEGACY` ML-KEM keys:** Rejects non-FIPS 203 keys as an explicit safety check beyond the draft.

### **Q12. Key reuse**
*Do you see a cross-protocol concern with using 1 secret for X25519 and Ed25519?*
> **Low/Informational architectural note.** Derived keys (`Ed25519` seed vs `X25519` private key) use domain separation (SHA-512 hashing vs clamping). However, separating signing and encryption key pairs into independent key material is recommended for future protocol designs (e.g. ML-DSA integration).

### **Q13. Side channels**
*Are there ML-KEM or Curve25519 paths depending on secret data?*
> - **Curve25519:** Uses branch-free Montgomery ladder (`crypto_scalarmult_unchecked`).
> - **ML-KEM:** Polynomial compression division by $Q$ was replaced with constant-time multiply-and-shift (`compressCoefficient`).
> - **Managed Runtimes:** On JVM, ART, JS, and Wasm, JIT compilation or software `Long`/`Int` emulation can introduce microarchitectural timing variations. This is an inherent property of managed runtimes.

### **Q14. State import fallback**
*Is retrying 1.0/1.1 layout on parsing failure acceptable?*
> **Yes.** The fallback `importV1Format` is executed only if `EXPORT_MAGIC` (`"KDPQRS\x00\x02"`) is absent or `importV2Format` throws. Strict length validation is enforced on both formats.

### **Q15. Zeroisation**
*Are there places where a secret outlives its use longer than necessary?*
> In `PQDoubleRatchetSession.kt` and `XWing.kt`, spent secrets (`rk`, `ck`, `kemSecret`, `ss`, `keyAndNonce`) are zeroed via `try ... finally { .fill(0) }`. In `PQXDH.kt`, intermediate DH outputs in `calculateSecretAsInitiator` and `calculateSecretAsResponder` are left for garbage collection (see Finding F-1).

---

## 2. Evaluation of Security Goals (G1–G10)

| # | Security Goal | Status | Evidence / Verification |
| :--- | :--- | :--- | :--- |
| **G1** | Confidentiality, integrity, forward secrecy, break-in recovery. | **MET** | DH steps rotate keys; AEAD provides XSalsa20-Poly1305 + HMAC-SHA256 authentication. |
| **G2** | Post-quantum protection once `isPostQuantumProtected` is set, even with `LEGACY` long-term keys. | **MET** | Ephemeral v2 headers enforce FIPS 203 ML-KEM-768 keys. Decapsulation mixes `ss` into root key. |
| **G3** | Root keys stay secret while either X25519 or ML-KEM-768 holds. | **MET** | `kdfRkV2` mixes both `dhOut` and `ss` into HKDF IKM. |
| **G4** | Post-compromise recovery against quantum adversary after fresh DH and KEM steps. | **MET** | Fresh X25519 DH keys and fresh FIPS 203 KEM keys are generated and mixed on new chains. |
| **G5** | No v1 message accepted after peer sends v2. | **MET** | Checked and enforced at line 707 of `PQDoubleRatchetSession.kt`. |
| **G6** | Unauthenticated messages leave state unchanged. | **MET** | Decryption operates on `state.copy()` and commits only after MAC verification succeeds. |
| **G7** | Pre-validation of KEM key in v2 header before state change. | **MET** | `PQRatchetHeaderV2.parse` verifies FIPS 203 §7.2 modulus check and rejects `LEGACY` keys. |
| **G8** | X-Wing KEM conforms to draft-11. | **MET** | Verified against Appendix C test vectors and specification details. |
| **G9** | X-Wing `seal` context, recipient, and AD binding. | **MET** | `sealKeySchedule` hashes `recipient`, `context`, `ct`, and `AD` into HKDF `info`. |
| **G10** | Strict Ed25519 validation; non-zero X25519 check. | **MET** | `crypto_sign_open` enforces canonical $S < L$, canonical $PK$, and non-small-order $R$ and $PK$. `crypto_scalarmult` checks `isZero32`. |

---

## 3. Findings and Hardening Recommendations

### **F-1: Heap Zeroisation of Intermediate DH Outputs in PQXDH**
- **Severity:** **LOW**
- **File:** `kodium/src/commonMain/kotlin/io/kodium/ratchet/PQXDH.kt`
- **Description:** In `calculateSecretAsInitiator` and `calculateSecretAsResponder`, intermediate arrays `dh1`, `dh2`, `dh3`, `dh4`, `dhOut`, `sharedSecretPqc`, and `sharedSecretPqc2` are allocated as local `ByteArray` instances and are not zeroed (`.fill(0)`) in `finally` blocks prior to method exit.
- **Impact:** Intermediate Diffie-Hellman and ML-KEM shared secrets remain in managed heap memory until garbage collected.
- **Recommendation:** Wrap key derivations in `try ... finally` blocks and zero all intermediate arrays before returning:
  ```kotlin
  try {
      // ... compute masterSecret ...
      return PQSharedSecret(masterSecret, payload)
  } finally {
      dh1.fill(0); dh2.fill(0); dh3.fill(0); dh4?.fill(0); dhOut.fill(0)
      sharedSecretPqc.fill(0); sharedSecretPqc2?.fill(0)
  }
  ```

### **F-2: Documentation Hardening for PQXDH Bundle Authentication**
- **Severity:** **INFORMATIONAL**
- **File:** `docs/e2ee/` & `io/kodium/ratchet/PQXDH.kt`
- **Description:** `PQXDH.PublicBundle` contains classical identity keys and hybrid PQC keys, but `pqcKey` (which acts as the prekey) is not signed by `identityKey` inside the bundle object itself, nor are identity keys bound into the PQXDH HKDF derivation.
- **Impact:** If an application consumes raw bundles from an untrusted server without out-of-band signature verification, it could be vulnerable to an unknown-key-share attack.
- **Recommendation:** Explicitly document in `docs/e2ee/` that consuming applications must sign and authenticate `PublicBundle` objects prior to initiating PQXDH sessions.

---

## 4. Test Verification Summary

- **Gradle Build Task:** `./gradlew :kodium:jvmTest`
- **Status:** **BUILD SUCCESSFUL** (6 actionable tasks executed, 0 failures).
- **Test Coverage:** All unit, integration, ACVP ML-KEM, X-Wing draft-11 vectors, strict signature, and Ratchet v2 state/upgrade tests passed.
