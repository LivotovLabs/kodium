# Kodium 1.2.0 — Security Review Package

| | |
| :--- | :--- |
| **Target** | Kodium 1.2.0, branch `kodium-1.2.0-pq-ratchet-v2`, commit `320e2af` ([PR #15](https://github.com/LivotovLabs/kodium/pull/15)) |
| **Status** | Reviewed on 2026-12-05; the result is in [REVIEW_RESULT.md](REVIEW_RESULT.md). Its finding F-1 (PQXDH left intermediate secrets unzeroed) is fixed in the 1.2.0 release. |
| **Baseline** | Kodium 1.1.0 (`03aecfe`), the last published release |
| **Written** | 2026-12-05 |

This document is meant to be read without the Kotlin source open. Every construction is given at byte level,
with a `file:line` reference at `320e2af`. Unless a path says otherwise, it is relative to
`kodium/src/commonMain/kotlin/io/kodium/`.

---

## 1. What we ask

Kodium is a pure Kotlin Multiplatform cryptography library. It contains:

- a port of TweetNaCl;
- FIPS 203 ML-KEM;
- X3DH and a post-quantum variant of it (PQXDH);
- a classical Double Ratchet and a post-quantum Double Ratchet;
- X-Wing.

Release 1.2.0 adds two constructions of our own that no published specification covers: **ratchet v2** and
**X-Wing `seal`**. They are the core of this review.

**In scope, in priority order:**

1. **Ratchet v2** (§5.4–§5.8, §6):
   - the root-key KDF and the associated data;
   - the first chain of a fresh v2 session;
   - the v1 → v2 upgrade and the negotiation rules;
   - the lifecycle of the KEM secrets.
2. **X-Wing `seal` / `open`** (§5.11).
3. **X-Wing KEM conformance** with draft-connolly-cfrg-xwing-kem-11, including the order of the combiner's
   inputs (§5.10).
4. **PQXDH and the legacy hybrid box `Kodium.pqc.encrypt`** (§5.1, §5.12). In the previous assessment this
   area got only a spec-conformance pass (§9).
5. **The fixes in this release** for the earlier findings A2 and A4–A7, and for KyberSlash (§9).
6. **Session-state export and import** (§5.9).

**Secondary.** These areas were differentially tested before (§9):

- the TweetNaCl primitives;
- the ML-KEM core;
- the classical Double Ratchet and X3DH;
- seeded keys and BIP-39.

**Out of scope:**

- Protocols that applications build on top of Kodium. A consuming application's envelope format is provided
  separately, where it is part of the engagement.
- The platform CSPRNG, which Kodium reaches through kotlincrypto `CryptoRand`.
- BouncyCastle, which appears in tests only.

**What we would like back:**

- findings with a severity;
- explicit answers to the questions in §7;
- any of the security goals in §3 that you consider not met, or not well defined.

---

## 2. System overview

### 2.1 Build and dependencies

- **Implementation.** Pure Kotlin, no native code. Kotlin 2.3.10.
- **Targets:**
  - JVM, Android;
  - iOS (arm64, x64, simulator arm64), macOS (arm64, x64), Linux x64, Windows (mingw x64);
  - JS (browser, Node), Wasm/JS.
- **Runtime dependencies.** kotlincrypto (version catalog 0.8.0):
  - SHA-2, SHA-3 and SHAKE;
  - HMAC-SHA-256;
  - `CryptoRand`, a wrapper over each platform's CSPRNG.

### 2.2 Primitives

| Primitive | Where |
| :--- | :--- |
| X25519, Ed25519, XSalsa20, HSalsa20, Poly1305 | In-house TweetNaCl port, `core/NaClLowLevel.kt` |
| ML-KEM-768 (FIPS 203), plus the `LEGACY` variant (§2.3) | In-house, `core/fips203/`; wrapper `core/MLKEM.kt` |
| HKDF-SHA-256 (RFC 5869) | `ratchet/HKDF.kt` |
| PBKDF2-HMAC-SHA-256 | `core/kdf.kt` |
| SHA-256, SHA-512, SHA3-256, SHAKE256, HMAC-SHA-256 | kotlincrypto |

### 2.3 Keys

**Classical key** (`KodiumPrivateKey`, `Kodium.kt:878`):

- One 32-byte secret `s`. `s` is the X25519 secret key (clamped when used) **and** the Ed25519 seed.
- The public key is `X25519(s) ‖ Ed25519pk(s)`, 64 bytes.

**Hybrid key** (`KodiumPqcPrivateKey`, `Kodium.kt:1079`):

- Secret: a classical secret (32 bytes) followed by an ML-KEM-768 decapsulation key (2,400 bytes), 2,432
  bytes in all.
- Public (`KodiumPqcPublicKey`, `Kodium.kt:997`): `x25519 (32) ‖ ed25519 (32) ‖ ML-KEM ek (1,184)`, 1,248
  bytes.
- The constructor checks the sizes and the FIPS 203 §7.2 modulus check on `ek`.
- `importFromEncodedString` also requires a valid Ed25519 key (§5.13).

**ML-KEM variant.** Every ML-KEM key is of one of two variants:

- `FIPS_203`: the conformant ML-KEM, generated since 1.1.0.
- `LEGACY`: the non-conformant ML-KEM of Kodium 1.0.0. It expanded `Â` from 32 bytes of SHAKE128 output and
  the noise from 64 bytes of SHAKE256 output, the rest being zero. Keys of this variant have no post-quantum
  security.

How the variant is recognised and used:

- It is recognised from the public key alone (`core/fips203/KyberVariantDetector.kt:30`).
- The older paths follow the key's variant: `MLKEM.encapsulate`/`decapsulate`, PQXDH, `pqc.encrypt` and
  ratchet v1.
- Ratchet v2 and X-Wing call only the `*Fips203` functions (`core/MLKEM.kt:126–192`), which reject `LEGACY`.

**X-Wing key.** A 32-byte seed (`XWing.kt:55`).

**One secret, several roles.** The 32-byte classical secret of a hybrid key is used as:

- the Ed25519 seed;
- the X25519 static key of `Kodium.encrypt` and `pqc.encrypt`;
- the "signed prekey" of PQXDH (§5.1), though nothing signs it;
- the v1 responder's first ratchet key (§5.3).

See Q12.

---

## 3. Security goals and threat model

**Adversary.** The adversary controls the network: it can read, drop, delay, replay, reorder and inject
messages. It may later gain a cryptographically relevant quantum computer and decrypt what it recorded
("harvest now, decrypt later"). It may also compromise a device's session state at one point in time, which
matters for forward secrecy and post-compromise security.

**Not in the model:**

- malware on a device while it is in use;
- the platform RNG;
- physical side channels, except as asked in Q13.

**Goals.** Each is stated as a claim for you to test. "Docs" marks claims Kodium already makes in its public
documentation. "Owner to confirm" marks goals implied by the design but not yet stated publicly.

| # | Claim | Source |
| :--- | :--- | :--- |
| G1 | The ratchets give message confidentiality and integrity with forward secrecy and post-compromise ("break-in") recovery. | Docs |
| G2 | Ratchet v2: once a session has decapsulated its first ephemeral KEM secret (`isPostQuantumProtected`), traffic recorded from then on stays confidential against an adversary who later breaks X25519, provided ML-KEM-768 holds. This applies even when the long-term keys are `LEGACY`. | Docs |
| G3 | Ratchet v2 root keys stay secret while either X25519 or ML-KEM-768 holds. | Owner to confirm |
| G4 | Ratchet v2 recovers after a compromise of the session state even against a quantum adversary, once both sides have completed fresh DH and KEM steps. | Owner to confirm |
| G5 | Once the peer has sent an authenticated v2 message, the session never again accepts a v1 message that starts a new chain. | Docs |
| G6 | A message that fails to authenticate leaves the session state unchanged. | Docs |
| G7 | A KEM key in a v2 header is validated before any state changes. A `LEGACY` key, or one that fails the §7.2 check, is rejected. | Docs |
| G8 | X-Wing KEM conforms to draft-11 and passes its Appendix C vectors. | Docs |
| G9 | A `seal` output can be opened only with the recipient's key, the same context and the same associated data. It cannot be re-addressed, moved to another context or paired with other associated data. | Docs |
| G10 | Ed25519 verification follows libsodium's strict rules. An all-zero X25519 result is rejected everywhere except inside X-Wing. | Docs (README, v1.2.0) |

**Non-goals** (not claimed):

- **Post-quantum authentication.** All authentication is classical: the X25519 DHs of PQXDH and Ed25519. An
  adversary with a quantum computer at session set-up can impersonate. ML-DSA is planned for a later release.
- **Identity binding, unknown-key-share resistance and handshake freshness in PQXDH.** Nothing in a bundle is
  signed. The docs tell applications to authenticate bundles themselves (§8, §9 A1/A3).
- **Metadata protection** and a deniability analysis (owner to confirm).
- **Confidentiality of exported session state.** The raw export contains the long-term private key (§5.9);
  the application encrypts and stores it.
- **Thread safety and persistence discipline.** One session per conversation. If an application restores an
  older state, messages that were already decrypted become decryptable again.

---

## 4. Notation and shared building blocks

**Notation:**

- `‖` is concatenation.
- `u16(x)` and `u32(x)` are big-endian.
- `lp16(x) = u16(len x) ‖ x`; an absent value is `u16(0)` with no bytes.
- `"abc"` stands for its UTF-8 bytes, without a terminator.
- `HKDF(salt, ikm, info, L)` is RFC 5869 HKDF-SHA-256 (`ratchet/HKDF.kt:92`). An empty or null salt becomes
  32 zero bytes.
- `HMAC` is HMAC-SHA-256.

**4.1 X25519.** `DH(a, B)` (`ratchet/RatchetUtils.kt:27`) calls `crypto_scalarmult`
(`core/NaClLowLevel.kt:406`):

- It returns failure when the result is all zero, which happens exactly when `B` is a low-order point. The
  test runs in constant time.
- Callers throw on failure, as does `Box.beforenm`.
- X-Wing alone uses `crypto_scalarmult_unchecked` (`:415`), as its draft specifies.

**4.2 Chain-key KDF** (both ratchets, `ratchet/PQDoubleRatchetSession.kt:440`):

```
CK' = HMAC(CK, 0x01)        next chain key
MK  = HMAC(CK, 0x02)        message key
```

Kodium's constants are the reverse of the ones the Signal specification suggests. Both outputs are
independent PRF outputs.

**4.3 Ratchet AEAD** (`ratchet/RatchetUtils.kt:53`, decryption at `:92`):

```
EK ‖ AK = HKDF(salt = 0^32, ikm = MK, info = "KodiumRatchetAEAD", L = 64)
nonce   = 24 random bytes
C       = nonce ‖ XSalsa20-Poly1305(EK, nonce, plaintext)
T       = HMAC(AK, AD ‖ C)                  no separator between AD and C
output  = C ‖ T                             72 bytes of overhead
```

Decryption compares `T` in constant time before it opens the SecretBox.

**4.4 Base64 with a checksum.** Every encoded key and blob carries the first 4 bytes of
`SHA-256(SHA-256(data))`. The checksum catches typing errors only; it gives no integrity against an attacker.

---

## 5. Specification

### 5.1 PQXDH (`ratchet/PQXDH.kt`, unchanged in 1.2.0)

**Responder B's bundle:**

- `IK_B`, a classical key;
- `HK_B`, a hybrid key, whose X25519 half `X_B` plays Signal's SPK role, unsigned;
- optionally `OPK_B`, a classical one-time prekey;
- optionally `PQOPK_B`, a hybrid one-time prekey, of which only the ML-KEM half is used.

**Initiator A** holds a classical identity `IK_A` and a hybrid key `HK_A` (`:276`):

```
EK_A  = fresh classical key
DH1 = DH(IK_A, X_B)    DH2 = DH(EK_A, IK_B.x25519)    DH3 = DH(EK_A, X_B)    [DH4 = DH(EK_A, OPK_B.x25519)]
(SS1, CT1) = ML-KEM.Encaps(HK_B.ek)             follows HK_B's variant (LEGACY accepted)
[(SS2, CT2) = ML-KEM.Encaps(PQOPK_B.ek)]
SK = HKDF(salt = 0^32, ikm = DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS1 [‖ SS2], info = "KodiumPQXDH" or the caller's info, L = 32)
```

**Payload sent to B** (encoding at `:144`):

```
IK_A.pub (64) ‖ EK_A.pub (64) ‖ u32(len CT1) ‖ CT1 ‖ flag ‖ [HK_A.pub (1,248)] ‖ flag ‖ [u32(len CT2) ‖ CT2]
```

**The responder** mirrors this (`:338`):

- It includes `DH4` only when it passes an OPK private key.
- It includes `SS2` only when it has both a PQ OPK private key and `CT2`.

**Differences from Signal's PQXDH, revision 3:**

- There is no `0xFF × 32` prefix, and `info` is not a suite identifier.
- Neither SPK nor PQSPK is signed, and there are no prekey identifiers.
- There is no associated-data output (`IK_A ‖ IK_B`).
- `HK_A` in the payload is not an input to `SK`. Ratchet v2 binds it (§5.6).
- There are two encapsulations: to the long-term key and, optionally, to a one-time key.
- The parser is lenient:
  - missing trailing flags are read as "absent";
  - ciphertext lengths come from the wire (`u32`), and a wrong size fails at decapsulation.

### 5.2 PQ Double Ratchet: session and state (`ratchet/PQDoubleRatchetSession.kt`)

In §5.2–§5.9, a bare `:NNN` is a line in `ratchet/PQDoubleRatchetSession.kt`.

**Fixed for the life of a session:**

- our hybrid key and the peer's hybrid public key, both bound into the v2 associated data;
- `applicationInfo`, default `"KodiumKdfRk"` (`:101`), also used by the classical ratchet;
- `maxSkippedMessages`, default 2,000 (`:106`).

**State** (`:63`):

- `DHs`, and a flag that says `DHs` is our long-term key;
- `sendVersion` and `recvVersion`;
- `CTs`, the KEM ciphertext of our current sending chain;
- `kemSecret`, our ephemeral KEM secret, v2 only;
- `DHr`, the peer's ratchet key. It is 64 bytes in v1 (X25519 ‖ Ed25519) and 32 in v2.
- `kemPeer`, the peer's newest ephemeral KEM public key;
- `RK`, `CKs`, `CKr`, `Ns`, `Nr`, `PN`;
- the skipped message keys;
- the flags `v2Enabled`, `peerSentV2` and `pqProtected`.

`MAX_SKIP = 1000` (`:105`).

### 5.3 Ratchet v1 (wire format unchanged since 1.0)

**Header** (1,160 bytes, `ratchet/PQRatchetHeader.kt:48`):

```
DH.x25519 (32) ‖ DH.ed25519 (32) ‖ CT (1,088) ‖ u32(PN) ‖ u32(N)
```

The Ed25519 half of `DH` is not used cryptographically. It is authenticated as part of the header and is
part of the chain identifier.

**KDF and associated data:**

```
KDF_v1(RK, ikm) = HKDF(salt = RK, ikm, info = applicationInfo, L = 64) → (RK' = [0..32), CK = [32..64))   (:405)
AD_v1           = callerAD ‖ header                                                                      no length prefix
```

**Initialisation:**

- **Initiator** (`:184–201`):
  - `DHs` is fresh.
  - `(SS, CT) = Encaps(peer.ek)`, following the peer key's variant.
  - `(RK, CKs) = KDF_v1(SK, DH(DHs, peer.x25519) ‖ SS)`.
  - `DHr = peer.x25519 ‖ peer.ed25519`.
- **Responder** (`:237`): `DHs` is our long-term classical key, and `RK = SK`.

**DH step on a new chain** (`:746`):

- **Receiving half:**
  - `SS = Decaps(CT, own long-term dk)`;
  - `(RK_r, CKr) = KDF_v1(RK, DH(DHs, DH_peer) ‖ SS)`.
- **Sending half,** unless it is v2 (§5.7):
  - `DHs'` is fresh;
  - `(SS', CT') = Encaps(peer long-term ek)`;
  - `(RK, CKs) = KDF_v1(RK_r, DH(DHs', DH_peer) ‖ SS')`.

Every message of a chain carries the same `CT`.

### 5.4 Ratchet v2 header (`ratchet/PQRatchetHeader.kt:209`)

```
0x02 ‖ DH (32) ‖ u16(1184) ‖ KEM_pk (1,184) ‖ u16(L) ‖ CT (L ∈ {0, 1,088}) ‖ u32(PN) ‖ u32(N)
```

The header is 1,229 bytes without a ciphertext and 2,317 bytes with one.

- `DH` is the sender's X25519 ratchet key for this chain.
- `KEM_pk` is a fresh FIPS 203 ML-KEM-768 key made with this chain.
- `CT` encapsulates to the newest `KEM_pk` the sender has received from the recipient. It is absent only on
  one chain per session (§5.7).
- Every message of a chain repeats the same `DH`, `KEM_pk` and `CT`, because any of them may be the first to
  arrive.

**Parsing** (`:289`) rejects, before any state is touched:

- a wrong version byte;
- a KEM key length other than 1,184;
- a ciphertext length other than 0 or 1,088;
- a short input;
- a `KEM_pk` that fails the §7.2 modulus check or classifies as `LEGACY` (`core/MLKEM.kt:126`).

### 5.5 v2 root-key KDF (`:416`)

```
IKM  = lp16(DH_out) ‖ lp16(SS) ‖ lp16(KEM_pk) ‖ lp16(CT) ‖ lp16(DH_sender) ‖ lp16(DH_receiver)
info = "KodiumPQRatchetV2-RK" ‖ 0x00 ‖ applicationInfo
(RK', CK) = HKDF(salt = RK, IKM, info, L = 64) split 32 / 32
```

Absent values are encoded with length 0. The inputs are oriented by the chain being derived:

- `DH_sender` is the X25519 ratchet key of the party that **sends** on that chain, and `DH_receiver` the
  other party's.
- `KEM_pk` is the key that `CT` was encapsulated to. It belongs to the chain's receiver.
- `SS` is the KEM shared secret.

### 5.6 v2 associated data (`:882`)

```
AD_v2 = "KodiumPQRatchetV2-AD" ‖ u32(len callerAD) ‖ callerAD ‖ header ‖ H(sender) ‖ H(receiver)
H(K)  = SHA-256(K.x25519 ‖ K.ed25519 ‖ K.ek)        over the long-term hybrid public keys given at session creation
```

### 5.7 v2 initialisation and DH steps

**Fresh v2 initiator** (`:165–182`). No DH and no encapsulation to a long-term key:

```
DHs fresh; (pk0, sk0) = fresh FIPS 203 KEM pair
(RK, CKs) = KDF_v2(SK, DH_out = ∅, SS = ∅, KEM_pk = ∅, CT = ∅, DH_sender = DHs.pub, DH_receiver = ∅)
first chain: headers carry KEM_pk = pk0, no CT
```

**Fresh v2 responder** (`:237`): `DHs` is absent and `RK = SK`.

**Receiving half of a DH step for a v2 header** (`:768–795`):

| Our state | Header must have | Derivation |
| :--- | :--- | :--- |
| No `DHs` (fresh v2 responder) | No `CT` | `KDF_v2(RK, ∅, ∅, ∅, ∅, DH_peer, ∅)` |
| Our current chain carried a KEM key (`kemSecret` set) | `CT` | `SS = Decaps_FIPS203(CT, kemSecret)`; `KDF_v2(RK, DH(DHs, DH_peer), SS, our KEM_pk, CT, DH_peer, DHs.pub)`; then `pqProtected := true` and `kemSecret` is erased on commit |
| Our current chain is v1 (no KEM key) | No `CT` | `KDF_v2(RK, DH(DHs, DH_peer), ∅, ∅, ∅, DH_peer, DHs.pub)` |

The rule "a ciphertext exactly when our current chain carried a KEM key" is enforced at `:778`.

**Sending half** (`:801–829`). The new chain is v2 when `v2Enabled` is set **or** the header that triggered
the step is v2. Then:

```
kemPeer := header.KEM_pk (v2 header)
DHs' fresh; (pk', sk') fresh FIPS 203 KEM pair; kemSecret := sk'
if kemPeer present:  (SS, CT) = Encaps_FIPS203(kemPeer)
                     (RK, CKs) = KDF_v2(RK_r, DH(DHs', DH_peer), SS, kemPeer, CT, DHs'.pub, DH_peer)
else (v1 header, v2 enabled locally — the upgrade):
                     (RK, CKs) = KDF_v2(RK_r, DH(DHs', DH_peer), ∅, ∅, ∅, DHs'.pub, DH_peer);  CT absent
```

`pqProtected` is **not** set when we encapsulate. The receiving chain derived just before may carry no KEM
secret, so the flag waits for a decapsulation.

**KEM secrets.** At most one is held at a time. It is erased when the step that consumes it commits. No
previous KEM secret is kept for reordering. Messages of older chains decrypt from skipped message keys, which
are derived at the DH step.

### 5.8 Decryption and negotiation (`decryptOn`, `:688`)

Decryption works on a copy of the state (`:665`). The copy replaces the session state only when the message
authenticates, and the secrets it no longer holds are zeroed at that commit. The steps:

1. **Skipped keys.** Look up a stored key. The identifier is:
   - v1: `hex(DH_peer.x25519) ‖ decimal(N)`, the format of every earlier release;
   - v2: `"v2:" ‖ hex(DH_peer) ‖ ":" ‖ decimal(N)`.

   If a key is found, decrypt with it and stop.
2. **Version rules for a v1 header.** Reject it when:
   - `peerSentV2` is set; or
   - it starts a new chain while our current sending chain is v2; or
   - the session has no `DHs` (a fresh v2 responder).
3. **New chain** (the header's `DH` differs from `DHr`):
   - store the skipped keys of the current chain up to `min(PN, Nr + MAX_SKIP)` (the A4 fix);
   - run the DH step (§5.3, §5.7).
4. **Current chain:**
   - reject `N > Nr + MAX_SKIP`;
   - store the skipped keys up to `N`;
   - reject `N < Nr`;
   - derive `MK` and decrypt (§4.3).
5. **Commit.** On success with a v2 header, set `peerSentV2 := true` and `v2Enabled := true`.

**Skipped-key store.** It is kept in insertion order. Beyond `maxSkippedMessages`, the oldest key is evicted.

**The classical ratchet** (`DoubleRatchetSession`, `ratchet/DoubleRatchet.kt:462`) has the same A2 and A4
fixes, built differently:

- It snapshots its fields and skipped keys before decrypting, and restores them on any failure.
- At a DH step it skips up to `min(PN, Nr + MAX_SKIP)`.

**`enableV2()`** (`:474`) sets `v2Enabled`. The next DH step then produces a v2 sending chain. Kodium does not
say how the peer announces support; the application decides.

**Telling v1 and v2 apart** (`ratchet/PQRatchetHeader.kt:176`):

- A message is read as v2 only when its first byte is `0x02` **and** the strict v2 parse succeeds. Anything
  else is read as v1.
- A v1 message starts with a random X25519 key, so about 1 in 256 v1 chains starts with `0x02`.
- For such a message to parse as v2, it would also need `u16 = 0x04A0` at offset 33, and the 1,184 bytes
  after it would have to pass the modulus check and classify as `FIPS_203`.
- The fallback to v1 happens on a parse failure only, never on a decryption failure.

### 5.9 Session-state export (`:535`, import `:293`)

The format is versioned and unencrypted:

| Field | Size |
| :--- | :--- |
| Own classical secret ‖ own ML-KEM dk | 32 + 2,400 |
| Magic `"KDPQRS" 0x00 0x02` | 8 |
| Peer x25519 ‖ ed25519 ‖ ek | 32 + 32 + 1,184 |
| Flags: bit 0 `v2Enabled`, bit 1 `peerSentV2`, bit 2 `pqProtected`. The upper nibble must be 0. | 1 |
| `sendVersion`, `recvVersion` | 1 + 1 |
| `DHs` tag: 0 none, 1 own long-term key (no bytes follow), 2 explicit key, then 32 bytes | 1 (+32) |
| `lp16(CTs)`, `lp16(kemSecret)`, `lp16(DHr)`, `lp16(kemPeer)` | Lengths restricted to {0, 1,088}, {0, 2,400}, {0, 32, 64} and {0, 1,184} |
| `RK` | 32 |
| `lp16(CKs)`, `lp16(CKr)` | {0, 32} each |
| `u32` `Ns`, `Nr`, `PN` | 12 |
| `u32` count, then per entry: `lp16(id)` ‖ key (32) | variable |
| `u32(len)` ‖ `applicationInfo`, then `u32 maxSkippedMessages` | variable |

**Import.** If the magic is present and the strict parse succeeds (trailing bytes rejected), the new format
is used. Otherwise the bytes are parsed as the unversioned 1.0 / 1.1 layout.

**The leading own-key block.** It is kept so that applications can store the state without the long-term key
and put the key back at import.

**Encrypted export:**

- With a password: PBKDF2-HMAC-SHA-256 (600,000 iterations by default, 16-byte random salt), then
  XSalsa20-Poly1305. The output is `salt ‖ nonce ‖ box`.
- With a 32-byte key: `nonce ‖ box`.

### 5.10 X-Wing KEM (`XWing.kt:137`, draft-connolly-cfrg-xwing-kem-11)

```
expand:  SHAKE256(seed, 96) = d ‖ z ‖ sk_X
         (pk_M, sk_M) = ML-KEM-768.KeyGen_internal(d, z);   pk_X = X25519(sk_X, 9);   pk = pk_M ‖ pk_X  (1,216)
encaps:  ek_X random (32);  ct_X = X25519(ek_X, 9);  ss_X = X25519_unchecked(ek_X, pk_X)
         (ss_M, ct_M) = ML-KEM.Encaps_FIPS203(pk_M)
         ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ 5c 2e 2f 2f 5e 5c)          label "\.//^\" last
         ct = ct_M ‖ ct_X  (1,120)
decaps:  mirror; ML-KEM implicit rejection, so a wrong ciphertext gives a wrong secret, never an error
```

**Beyond the draft.** A public key whose ML-KEM half classifies as `LEGACY` is refused at construction and at
encapsulation.

**BouncyCastle 1.80.** It implements a draft older than -05, in which the label comes first in the combiner,
so its shared secrets differ. `XWingBouncyCastleInteropTest` checks that BouncyCastle agrees on every
component below the combiner.

### 5.11 X-Wing `seal` / `open` (`XWing.kt:213`, Kodium's own construction)

```
(ss, ct) = XWing.Encaps(pk_R)
info     = u16(len ctx) ‖ ctx ‖ SHA-256(pk_R) ‖ SHA-256(ct) ‖ SHA-256(AD)        1 ≤ len ctx ≤ 65,535
K ‖ N    = HKDF(salt = "Kodium-XWing-Seal-v1", ikm = ss, info, L = 56)       K = [0..32), N = [32..56)
output   = 0x01 ‖ ct ‖ XSalsa20-Poly1305(K, N, plaintext)                       1,137 bytes + plaintext
```

**`open`** (`:225`):

- It checks the version byte and that the input is at least `1 + 1,120 + 16` bytes.
- It decapsulates, runs the same key schedule and opens the box.

**Design notes:**

- Each encapsulation yields a fresh key, so a derived nonce is used only once.
- The sender is anonymous.
- The context is mandatory.

### 5.12 Legacy hybrid box, `Kodium.pqc.encrypt` (`Kodium.kt:135`)

```
(SS, CT) = ML-KEM.Encaps(pk_R.ek)                         follows the key's variant
K_c      = HSalsa20(X25519(sk_S, pk_R.x25519), 0^16)      NaCl box beforenm
K        = HKDF-Extract(salt = CT, ikm = K_c ‖ SS)          = HMAC(CT, K_c ‖ SS)
output   = nonce (24, random) ‖ CT ‖ XSalsa20-Poly1305(K, nonce, m)
```

- The X25519 part is static-static, so there is no forward secrecy.
- The combiner binds neither public key and uses no label.
- The function is kept for existing data. The docs point new designs to X-Wing.

### 5.13 Signature verification and X25519 checks

**Ed25519 verification** (`core/NaClLowLevel.kt:693`). It is TweetNaCl's cofactorless verification, plus
libsodium's checks:

- `S < L`;
- `A` is a canonical encoding (`y < p`) and not of small order;
- `R` is not of small order, tested as `[8]P = O`.

**Keys at import.** The same key check runs in:

- `KodiumPublicKey.importFromEncodedString`;
- `KodiumPqcPublicKey.importFromEncodedString`;
- PQXDH bundle import.

The plain constructors check sizes only, so that they stay cheap enough for every ratchet header.
Verification rejects an unusable key either way.

**X25519.** An all-zero result fails (§4.1) in:

- `Kodium.encrypt` / `decrypt`;
- `pqc.encrypt` / `decrypt`;
- PQXDH and X3DH;
- both ratchets.

X-Wing is the exception (§5.10).

### 5.14 Seeded keys (1.1.0, `SeededKeyDerivation.kt:20`)

```
PRK = HKDF-Extract("kodium-seeded-hybrid-v1", seed32)
classical = Expand(PRK, "ed25519-seed", 32);  d = Expand(PRK, "mlkem-d", 32);  z = Expand(PRK, "mlkem-z", 32)
ML-KEM dk = KeyGen_internal(d, z)
```

Classical-only keys use the salt `"kodium-seeded-ed25519-v1"` and the info `"ed25519-seed"`. Golden vectors
are in `commonTest/resources/seeded-hybrid-vectors.json`.

---

## 6. Walkthroughs

### 6.1 A fresh v2 session

A is the initiator and B the responder. `SK` comes from PQXDH. `KDF_v2` arguments are in the order
(RK, DH_out, SS, KEM_pk, CT, DH_sender, DH_receiver).

| # | Who | What happens | Root key |
| :--- | :--- | :--- | :--- |
| 1 | A | Generates `DH_A0` and `KEM_A0`. Its first chain carries `KEM_A0.pk` and no CT. | `RK1 = KDF_v2(SK, ∅, ∅, ∅, ∅, DH_A0, ∅)` |
| 2 | B | Receives chain A0. With no `DHs`, the header must have no CT. Derives the same chain. | `RK1` |
| 2′ | B | Sending half: `DH_B1`, `KEM_B1`; `(ss1, ct1) = Encaps(KEM_A0.pk)` | `RK2 = KDF_v2(RK1, DH(B1,A0), ss1, KEM_A0.pk, ct1, DH_B1, DH_A0)` |
| 3 | A | Receives chain B1 and decapsulates `ct1` with `KEM_A0`, which is then erased. **A: `pqProtected`.** | `RK2` |
| 3′ | A | Sending half: `DH_A1`, `KEM_A1`; `(ss2, ct2) = Encaps(KEM_B1.pk)` | `RK3 = KDF_v2(RK2, DH(A1,B1), ss2, KEM_B1.pk, ct2, DH_A1, DH_B1)` |
| 4 | B | Receives chain A1 and decapsulates `ct2` with `KEM_B1`. **B: `pqProtected`.** | `RK3` |

In this session, only chain A0 has no ciphertext and no KEM secret, and its strength is PQXDH's (Q3).

### 6.2 In-place upgrade of a v1 session

Both sides announce that they run Kodium 1.2 (application level), and A calls `enableV2()`.

1. A receives B's next v1 chain.
   - The receiving half is v1: A decapsulates with its long-term key.
   - The sending half is v2: A makes `DH_A`, `KEM_A`. No `kemPeer` is known yet, so no CT and no KEM secret
     go into the root key.
   - A sends 1,229-byte headers.
2. B receives the v2 chain.
   - B's current chain is v1, so the header must have no CT.
   - Because the header is v2, B's reply chain is v2 even if B never called `enableV2()`. B encapsulates to
     `KEM_A`.
   - After the MAC check, B commits `peerSentV2` and `v2Enabled`.
3. A receives B's chain, decapsulates and becomes `pqProtected`.
   - From A's point of view, B has sent v2, so A rejects any later v1 message that would start a new chain.
4. The root-key chain carries over unchanged, and no identity keys change. Keys of the `LEGACY` variant keep
   working.

---

## 7. Questions for the reviewer

**Q1. v2 root-key KDF: encoding and domain separation.** Is the encoding injective and well separated (§5.5)?

- The six fields are `lp16`-encoded in a fixed order.
- v2's `info` is `label ‖ 0x00 ‖ applicationInfo`; v1 uses `applicationInfo` alone.
- `applicationInfo` is chosen by the application.

**Q2. Binding the public values into the KDF.** The KEM key and ciphertext and both DH public keys go into the
KDF input, not only into the AEAD's associated data. Is that sufficient, and is the orientation (sender,
receiver) consistent on both sides in every case of §5.7?

**Q3. The first chain of a fresh v2 session.** That chain comes from `SK` alone, with the initiator's DH key
bound but no DH computed. Signal's first step computes `DH(DHs, SPK_B)`, and v1 computes a DH against the
responder's long-term key; v2 dropped it so that no long-term key serves as a ratchet key.

- Does dropping it weaken anything?
- The chain's post-quantum strength is PQXDH's, whose ML-KEM key may be `LEGACY`. Is that acceptable as
  documented?

**Q4. Negotiation.** Can an active attacker who holds no keys:

- (a) keep a v2-capable pair in v1 indefinitely;
- (b) roll a session back after `peerSentV2`;
- (c) change state with a message that fails to authenticate?

Note that `enableV2()` is driven by announcements at the application level, which Kodium does not
authenticate.

**Q5. Telling v1 and v2 apart.** Is there any exploitable ambiguity in the rule "first byte `0x02` and a strict
v2 parse, otherwise v1" (§5.8)?

**Q6. KEM-secret lifecycle.** The design keeps at most one KEM secret and no previous one. It relies on the
alternation: each new chain from the peer answers our current chain. Is there a reachable state in which a
needed KEM secret is gone, or in which a spent secret is kept?

**Q7. `isPostQuantumProtected`.** Its documentation claims that both current chains and every later chain
depend on an ML-KEM secret from the first decapsulation on. Is that claim accurate?

**Q8. Identity binding in v2.** v2's associated data binds SHA-256 of both long-term hybrid keys, as each side
stored them. PQXDH does not authenticate `HK_A` in the payload.

- v1 uses only parts of the stored peer key:
  - the ML-KEM half, for encapsulation;
  - the X25519 half, on the initiator's side only, for the first DH.
- A substituted ML-KEM half breaks v1 through a decapsulation mismatch. A substituted Ed25519 half, or (on
  the responder's side) X25519 half, goes unnoticed in v1.
- After the upgrade, such a mismatch makes v2 fail in one direction, because the two sides hash different
  keys (§8).

Is this the right behaviour? Can a substitution ever downgrade a session silently, rather than break it?

**Q9. Ratchet AEAD.** The AEAD uses two MACs: Poly1305 inside, HMAC outside, the HMAC taken over
`AD ‖ C` with no separator (§4.3). Is that a concern given how each version builds AD? In v1, the caller's
data is unprefixed and the header has a fixed size; in v2 everything is length-prefixed or of fixed size.

**Q10. `seal` construction.** Questions on §5.11:

- Is the KEM-DEM composition sound?
- Is it sound to derive the nonce rather than send it?
- Is it enough to hash `pk`, `ct` and `AD` into `info`?
- Should the version byte also enter the KDF? The salt names v1.

**Q11. X-Wing conformance.** Check against draft-11:

- the order of the combiner's inputs;
- the expansion of the seed;
- the unchecked X25519.

The refusal of `LEGACY` ML-KEM keys goes beyond the draft.

**Q12. Key reuse.** One 32-byte secret serves as the Ed25519 seed and as an X25519 key in several roles (§2.3).
Do you see a cross-protocol concern? New key types could separate the roles.

**Q13. Side channels.** The code is pure Kotlin running on the JVM, ART, Kotlin/Native, JS (where `Long` is
emulated in software) and Wasm. The code has branch-free selects and constant-time comparisons, and the
division in ML-KEM's compression was removed (KyberSlash). Constant-time behaviour on each platform has not
been assessed. Are there ML-KEM or Curve25519 paths that depend on secret data in other ways?

**Q14. State import.** A state in the versioned format that fails the strict parse is retried as the
1.0 / 1.1 layout (§5.9). Is that acceptable, given that state comes from local, application-controlled
storage?

**Q15. Zeroisation.** Secrets are zeroed on a best-effort basis; managed runtimes may keep copies. Are there
places where a secret outlives its use for longer than it needs to?

---

## 8. Known issues and limitations in 1.2.0

| Topic | State |
| :--- | :--- |
| PQXDH | **Unchanged in 1.2.0:**<br>• no signatures, identifiers or identity binding;<br>• no handshake freshness;<br>• lenient parser;<br>• follows `LEGACY` keys.<br>A revised PQXDH is planned. |
| Authentication | Classical only (X25519, Ed25519). No ML-DSA. |
| First v2 chain | As strong as PQXDH (§6.1, Q3). |
| Peer keys must match | v2's AD hashes the whole long-term peer key. Each side's stored peer key must equal the other side's own key byte for byte. v1 never used the Ed25519 half, so a mismatch there passes in v1 and makes v2 fail in one direction after the upgrade (Q8). |
| Message gaps | **At a chain change:** a gap of more than 1,000 messages loses those messages but no longer blocks the session (A4).<br>**Within one chain:** a gap of more than 1,000 fails until the peer starts a new chain. Documented in `docs/e2ee/double-ratchet.md`. |
| `pqc.encrypt` | Kept for existing data:<br>• static-static, so no forward secrecy;<br>• the combiner binds no public key and has no label.<br>Use X-Wing for new designs. |
| X-Wing and BouncyCastle 1.80 | No interop: BouncyCastle implements an older draft (§5.10). |
| Session export | Begins with the long-term private key (§5.9). The application must encrypt or strip it. |
| Platforms not tested | JS (browser) and Wasm. Two more gaps:<br>• the full JS suite: the classical fuzz tests exceeded Mocha's time limit before this release;<br>• iOS: one classical fuzz test exceeds `runTest`'s 10-minute limit on Kotlin/Native (§10). |
| Side channels | Not assessed per platform (Q13). |
| Disclosure policy | There is no `SECURITY.md` yet (§11). |

---

## 9. Prior assessment

**What it was.** On 2026-12-03 the maintainer ran an **automated, AI-agent-driven audit** of Kodium 1.1.0 at
`03aecfe`. It was not an independent human audit.

**Method:**

- reconnaissance, then attack-class hunters;
- adversarial validation of every candidate finding, then independent re-verification;
- harnesses on the JVM.

**What it established:**

- Differential tests matched BouncyCastle and the RFC vectors in about 350,000 cases: the TweetNaCl
  primitives, PBKDF2 and HKDF.
- Differential tests matched BouncyCastle in 30,000 ML-KEM cases at all three parameter sets.
- These harnesses are not part of this repository.

**Coverage gaps it reports itself:**

- PQXDH, the hybrid box and header sealing never got an attack-hunting pass, only a spec-conformance review.
- Finding A1 was traced in the code but not run end to end.
- The audit recommended that a human review concentrate on these areas.

**Findings, at library level, and their state at `320e2af`:**

| ID | Severity (audit) | Finding | State in 1.2.0 |
| :--- | :--- | :--- | :--- |
| A1 | Medium | PQXDH and the PQ ratchet bind no identities or recipient. An application that does not bind them itself is open to unknown-key-share. | **Open.** PQXDH is unchanged. v2's AD binds hashes of both long-term keys, which does not help when one key is used under two identities. Binding the recipient is left to the application. |
| A2 | Medium | Decryption changed state before the MAC check, and kept the change on failure. | **Fixed.** Decryption is transactional in both ratchets (`DoubleRatchetTransactionTest`, `PQRatchetV2Test`). |
| A3 | Low | No handshake freshness: PQXDH has no prekey identifiers and no freshness input, so an application that does not track handshakes can be made to accept a replayed one. | **Application's responsibility.** Unchanged in Kodium. |
| A4 | Low | More than 1,000 lost messages block a session permanently. | **Fixed at the DH step.** The within-chain limit remains (§8). |
| A5 | Low | Lax Ed25519 verification: small-order or non-canonical keys, malleable signatures. | **Fixed** (§5.13; `StrictSignatureTest`, `StrictSignatureJvmTest`). |
| A6 | Low | X25519 never rejects an all-zero result. | **Fixed,** except in X-Wing, as its draft specifies (§4.1). |
| A7 | Info | A fresh v1 responder's export holds the long-term classical secret outside the own-key block. | **Fixed.** A flag is stored instead (§5.9). |
| — | Hardening | ML-KEM compression divides secret values by q (KyberSlash). | **Fixed.** Multiply-and-shift, tested exhaustively (`KyberMathCompressTest`). |
| — | Hardening | API hygiene:<br>• `Result` APIs that throw;<br>• secrets printed by `toString`;<br>• key objects sharing the caller's arrays;<br>• Base64 errors echoing their input;<br>• unvalidated key import. | **Fixed** (`ApiHygieneTest`). |
| — | Hardening | PQXDH deviates from revision 3, and its parser is lenient. | **Open** (§8). |
| — | Hardening | `pqc.encrypt` combiner. | **Open,** kept for existing data only. |
| — | Hardening | One secret serves as both the X25519 key and the Ed25519 seed. | **Open,** by design (Q12). |

The full report also discusses a consuming application. The reviewer can have it on request.

---

## 10. Tests and evidence

The results below are taken from PR #15. They were not re-run while this document was written.

| Target | Result |
| :--- | :--- |
| JVM | 165 / 165 (`86e0855`) |
| Android ART, API 36 emulator, instrumented `commonTest` | 153 / 153 including the ML-KEM ACVP vectors (`d4b8a36`) |
| iOS simulator arm64 | 151 / 152 in the full run (`3806cc8`). The failure is `DoubleRatchetPropertyTest.testFuzzingAlternatingMessaging`, which exceeds `runTest`'s 10-minute limit on Kotlin/Native and already did so before this branch. New and changed classes: 60 / 60 (`86e0855`). |
| JS (Node) | New and changed classes, ACVP vectors and compatibility tests pass (`d4b8a36`, `86e0855`). |
| JS (browser), Wasm | Not run |

**Vectors:**

- ML-KEM: NIST ACVP (`MlKemAcvpVectors.kt`);
- X-Wing: draft-11 Appendix C (`XWingVectors.kt`);
- Ed25519: RFC 8032, plus small-order and malleability cases (`StrictSignatureTest`);
- BIP-39 reference vectors;
- seeded-key golden vectors.

**Interoperability:**

- ML-KEM against BouncyCastle 1.80 (`BouncyCastleInteropTest`, JVM);
- the X-Wing components against BouncyCastle (`XWingBouncyCastleInteropTest`, JVM);
- with Kodium 1.0.0, in both directions (`KodiumV100CompatTest`, `KodiumV100UpgradeTest`,
  `KodiumV12InteropTest`). The v1 messages of this branch were decrypted by the code at tag `v1.0.0`, and its
  reply is pinned as a fixture.

**Ratchet v2** is covered by `PQRatchetV2Test` (18 tests):

- fresh v2 sessions;
- the in-place upgrade, including when only one side calls `enableV2()`;
- the sticky rule, while late v1 messages still decrypt;
- tampered, replayed and old-epoch messages, each leaving the exported state byte-identical;
- out-of-order delivery across KEM steps;
- v1 messages whose first byte is `0x02`;
- `LEGACY` and malformed KEM keys, rejected before any state change;
- both A4 gaps;
- export and import, including the 1.0.x layout.

**How to run them:**

- `./gradlew :kodium:jvmTest` (JVM);
- `./gradlew :kodium:iosSimulatorArm64Test` (iOS simulator);
- `./gradlew :kodium:connectedDebugAndroidTest` (Android, on an unlocked emulator or device);
- `./gradlew check` (all targets).

See `DEVELOPER.md`.

---

## 11. Contact

*To be filled in by the maintainer: contact and disclosure channel for this engagement.* Kodium has no
`SECURITY.md` yet.
