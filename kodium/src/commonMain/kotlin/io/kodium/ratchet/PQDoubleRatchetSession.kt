package io.kodium.ratchet

import io.kodium.KodiumPqcPrivateKey
import io.kodium.KodiumPqcPublicKey
import io.kodium.KodiumPrivateKey
import io.kodium.core.MLKEM
import io.kodium.core.decodeBase64WithChecksum
import io.kodium.core.encodeToBase64WithChecksum
import org.kotlincrypto.hash.sha2.SHA256
import org.kotlincrypto.macs.hmac.sha2.HmacSHA256

/** The ratchet protocol a [PQDoubleRatchetSession] starts with. */
enum class PQRatchetVersion {
    /**
     * Ratchet v1, the only protocol of Kodium 1.0.x and 1.1.x: every KEM step encapsulates to the peer's
     * long-term ML-KEM key. Use it whenever the peer may still run Kodium 1.1 or older.
     */
    V1,

    /**
     * Ratchet v2 (Kodium 1.2.0+): every DH step carries a fresh FIPS 203 ML-KEM-768 key, and the peer
     * encapsulates to that key, never to a long-term one. Only for peers known to run Kodium 1.2.0 or later.
     */
    V2,
}

/**
 * The Post-Quantum Double Ratchet: a Double Ratchet whose DH steps also mix an ML-KEM-768 shared
 * secret into the root key.
 *
 * Two protocol versions share this class:
 * - **v1** (all Kodium releases): each step encapsulates to the peer's *long-term* ML-KEM key. A session
 *   is only as post-quantum as that key, and keys made by Kodium 1.0.0 are [io.kodium.MlKemVariant.LEGACY],
 *   with no post-quantum security at all.
 * - **v2** (Kodium 1.2.0+): each side puts a fresh FIPS 203 ML-KEM-768 key in the headers of every new
 *   sending chain, and the other side encapsulates to the newest such key at its next DH step. The KEM
 *   secret, the KEM key and ciphertext, and both DH keys all go into the root-key KDF. From the first
 *   completed KEM step on, every later root key depends on a real ML-KEM secret ([isPostQuantumProtected]).
 *
 * A v1 session moves to v2 in place, keeping its root-key chain: after [enableV2], or as soon as an
 * authenticated v2 message arrives, the session's *next DH step* produces a v2 sending chain. Once the peer
 * has sent v2, the session rejects any v1 message that would start a new chain ([hasPeerSentV2]); late
 * messages of earlier v1 chains still decrypt from their stored keys. Never enable v2 towards a peer that
 * cannot read it: Kodium 1.1 and older read a v2 message as garbage.
 *
 * Decryption is transactional: it works on a copy of the whole state and commits only once the
 * message authenticates, so a forged, replayed or corrupted message changes nothing.
 *
 * Instances are not thread-safe; use one per conversation and persist it with [exportToArray] or
 * [exportToEncryptedString] after every successful call.
 */
class PQDoubleRatchetSession private constructor(
    private val ourPqcKey: KodiumPqcPrivateKey,
    private val theirPqcPublicKey: KodiumPqcPublicKey,
    private var state: State,
    private val applicationInfo: ByteArray,
    val maxSkippedMessages: Int
) {
    /**
     * Everything that changes as messages go back and forth. Decryption works on a [copy] and replaces
     * the session's state with it only after the message authenticates.
     */
    private class State(
        /** Our current ratchet key; null only in a fresh v2 responder before its first message. */
        var dhs: KodiumPrivateKey?,
        /** [dhs] is our long-term classical key (v1 responder before its first step); exported as a flag. */
        var dhsIsOwnKey: Boolean,
        /** Protocol of our current sending chain. */
        var sendVersion: Int,
        /** The KEM ciphertext in every header of our current sending chain; null in a v2 chain without one. */
        var cts: ByteArray?,
        /** Secret half of the ephemeral KEM key in our current v2 sending chain; null in v1 chains. */
        var kemSecret: ByteArray?,
        /** The peer's current ratchet key as it appears in headers: 64 bytes (v1) or 32 bytes (v2). */
        var dhr: ByteArray?,
        /** Protocol of the peer's current sending chain. */
        var recvVersion: Int,
        /** The newest ephemeral KEM key the peer sent (v2); we encapsulate to it at our next DH step. */
        var kemPeer: ByteArray?,
        var rk: ByteArray,
        var cks: ByteArray?,
        var ckr: ByteArray?,
        var ns: Int,
        var nr: Int,
        var pn: Int,
        val skipped: LinkedHashMap<String, ByteArray>,
        var v2Enabled: Boolean,
        var peerSentV2: Boolean,
        var pqProtected: Boolean
    ) {
        /** Secrets that this state no longer holds but the state it replaces still did; zeroed on commit. */
        val spent = ArrayList<ByteArray>()

        fun copy() = State(
            dhs, dhsIsOwnKey, sendVersion, cts, kemSecret, dhr, recvVersion, kemPeer, rk, cks, ckr,
            ns, nr, pn, LinkedHashMap(skipped), v2Enabled, peerSentV2, pqProtected
        )
    }

    companion object {
        private val DEFAULT_INFO_KDF_RK = "KodiumKdfRk".encodeToByteArray()
        private val V2_RK_LABEL = "KodiumPQRatchetV2-RK".encodeToByteArray()
        private val V2_AD_LABEL = "KodiumPQRatchetV2-AD".encodeToByteArray()

        private const val MAX_SKIP = 1000
        const val DEFAULT_MAX_SKIPPED_MESSAGES = 2000

        private const val OWN_KEY_SIZE = 32 + MLKEM.SecretKeySize

        /**
         * Follows the own long-term key at the start of a Kodium 1.2 export. A Kodium 1.0/1.1 export has the
         * peer's X25519 key there instead, which matches these 8 bytes with probability 2^-64; even then the
         * strict parse of the new format fails and the old one is used.
         */
        private val EXPORT_MAGIC = byteArrayOf(0x4B, 0x44, 0x50, 0x51, 0x52, 0x53, 0x00, 0x02) // "KDPQRS" 0 2

        /**
         * Initializes a new PQ Double Ratchet session for the Initiator.
         *
         * @param sharedSecret The 32-byte master shared secret, derived from PQXDH.
         * @param responderPqcPublicKey The Responder's long-term PQC public key.
         * @param ourPqcPrivateKey The Initiator's long-term PQC private key.
         * @param applicationInfo Optional context-binding string.
         * @param maxSkippedMessages The maximum number of skipped message keys to store in memory (default 2000).
         *                           When exceeded, the oldest keys are evicted first (LRU behavior) preventing unbounded memory growth.
         * @param version [PQRatchetVersion.V1] (default) unless the responder is known to run Kodium 1.2.0+.
         *                In v2 the first sending chain is derived from [sharedSecret] alone and carries this
         *                side's first ephemeral KEM key; nothing is encapsulated to a long-term key.
         */
        fun initializeAsInitiator(
            sharedSecret: ByteArray,
            responderPqcPublicKey: KodiumPqcPublicKey,
            ourPqcPrivateKey: KodiumPqcPrivateKey,
            applicationInfo: ByteArray = DEFAULT_INFO_KDF_RK,
            maxSkippedMessages: Int = DEFAULT_MAX_SKIPPED_MESSAGES,
            version: PQRatchetVersion = PQRatchetVersion.V1
        ): PQDoubleRatchetSession = initiator(
            sharedSecret, responderPqcPublicKey, ourPqcPrivateKey, applicationInfo, maxSkippedMessages, version,
            KodiumPrivateKey.generate()
        )

        /** [initializeAsInitiator] with a chosen first ratchet key; for deterministic tests only. */
        internal fun initializeAsInitiatorWithRatchetKeyForTesting(
            sharedSecret: ByteArray,
            responderPqcPublicKey: KodiumPqcPublicKey,
            ourPqcPrivateKey: KodiumPqcPrivateKey,
            ratchetKey: KodiumPrivateKey
        ): PQDoubleRatchetSession = initiator(
            sharedSecret, responderPqcPublicKey, ourPqcPrivateKey, DEFAULT_INFO_KDF_RK,
            DEFAULT_MAX_SKIPPED_MESSAGES, PQRatchetVersion.V1, ratchetKey
        )

        private fun initiator(
            sharedSecret: ByteArray,
            responderPqcPublicKey: KodiumPqcPublicKey,
            ourPqcPrivateKey: KodiumPqcPrivateKey,
            applicationInfo: ByteArray,
            maxSkippedMessages: Int,
            version: PQRatchetVersion,
            dhs: KodiumPrivateKey
        ): PQDoubleRatchetSession {
            require(sharedSecret.size == 32) { "Shared secret must be 32 bytes" }
            val info = applicationInfo.copyOf()

            if (version == PQRatchetVersion.V2) {
                val (kemPk, kemSk) = MLKEM.fips203KeyPair()
                kemPk.fill(0)
                val (rk, cks) = kdfRkV2(
                    info, sharedSecret, dhOut = ByteArray(0), kemSecret = null, kemPublicKey = null,
                    kemCiphertext = null, senderDh = dhs.getPublicKey().encryptionKey, receiverDh = ByteArray(0)
                )
                return PQDoubleRatchetSession(
                    ourPqcPrivateKey, responderPqcPublicKey,
                    State(
                        dhs = dhs, dhsIsOwnKey = false, sendVersion = 2, cts = null, kemSecret = kemSk,
                        dhr = null, recvVersion = 2, kemPeer = null, rk = rk, cks = cks, ckr = null,
                        ns = 0, nr = 0, pn = 0, skipped = LinkedHashMap(),
                        v2Enabled = true, peerSentV2 = false, pqProtected = false
                    ),
                    info, maxSkippedMessages
                )
            }

            // v1: PQC encapsulation to the responder's long-term key for the first ratchet step.
            val (sharedSecretPqc, kemCiphertext) = MLKEM.encapsulate(responderPqcPublicKey.pqcPublicKey)
            val dhOut = RatchetUtils.dh(dhs.secretKey, responderPqcPublicKey.classicalPublicKey)
            val (rk, cks) = kdfRkV1(info, sharedSecret, dhOut + sharedSecretPqc)
            sharedSecretPqc.fill(0)
            dhOut.fill(0)

            return PQDoubleRatchetSession(
                ourPqcPrivateKey, responderPqcPublicKey,
                State(
                    dhs = dhs, dhsIsOwnKey = false, sendVersion = 1, cts = kemCiphertext, kemSecret = null,
                    dhr = responderPqcPublicKey.classicalPublicKey + responderPqcPublicKey.classicalSignPublicKey,
                    recvVersion = 1, kemPeer = null, rk = rk, cks = cks, ckr = null,
                    ns = 0, nr = 0, pn = 0, skipped = LinkedHashMap(),
                    v2Enabled = false, peerSentV2 = false, pqProtected = false
                ),
                info, maxSkippedMessages
            )
        }

        /** A v1 initiator from precomputed parts; for deterministic tests only. */
        internal fun v1InitiatorFromParts(
            ourPqcKey: KodiumPqcPrivateKey,
            theirPqcPublicKey: KodiumPqcPublicKey,
            dhs: KodiumPrivateKey,
            cts: ByteArray,
            rk: ByteArray,
            cks: ByteArray,
            applicationInfo: ByteArray
        ) = PQDoubleRatchetSession(
            ourPqcKey, theirPqcPublicKey,
            State(
                dhs = dhs, dhsIsOwnKey = false, sendVersion = 1, cts = cts, kemSecret = null,
                dhr = theirPqcPublicKey.classicalPublicKey + theirPqcPublicKey.classicalSignPublicKey,
                recvVersion = 1, kemPeer = null, rk = rk, cks = cks, ckr = null, ns = 0, nr = 0, pn = 0,
                skipped = LinkedHashMap(), v2Enabled = false, peerSentV2 = false, pqProtected = false
            ),
            applicationInfo, DEFAULT_MAX_SKIPPED_MESSAGES
        )

        /**
         * Initializes a new PQ Double Ratchet session for the Responder.
         *
         * @param sharedSecret The 32-byte master shared secret, derived from PQXDH.
         * @param ourPqcPrivateKey The Responder's long-term PQC private key.
         * @param initiatorPqcPublicKey The Initiator's long-term PQC public key.
         * @param applicationInfo Optional context-binding string.
         * @param maxSkippedMessages The maximum number of skipped message keys to store in memory (default 2000).
         *                           When exceeded, the oldest keys are evicted first (LRU behavior) preventing unbounded memory growth.
         * @param version Must match the initiator's. In v1 the long-term classical key is the first ratchet
         *                key, as in every earlier release (exports store a flag, not the key). In v2 there is
         *                no ratchet key until the first message arrives.
         */
        fun initializeAsResponder(
            sharedSecret: ByteArray,
            ourPqcPrivateKey: KodiumPqcPrivateKey,
            initiatorPqcPublicKey: KodiumPqcPublicKey,
            applicationInfo: ByteArray = DEFAULT_INFO_KDF_RK,
            maxSkippedMessages: Int = DEFAULT_MAX_SKIPPED_MESSAGES,
            version: PQRatchetVersion = PQRatchetVersion.V1
        ): PQDoubleRatchetSession {
            require(sharedSecret.size == 32) { "Shared secret must be 32 bytes" }
            val v2 = version == PQRatchetVersion.V2
            return PQDoubleRatchetSession(
                ourPqcPrivateKey, initiatorPqcPublicKey,
                State(
                    dhs = if (v2) null else KodiumPrivateKey.fromRaw(ourPqcPrivateKey.classicalSecretKey),
                    dhsIsOwnKey = !v2, sendVersion = if (v2) 2 else 1, cts = null, kemSecret = null,
                    dhr = null, recvVersion = if (v2) 2 else 1, kemPeer = null, rk = sharedSecret.copyOf(),
                    cks = null, ckr = null, ns = 0, nr = 0, pn = 0, skipped = LinkedHashMap(),
                    v2Enabled = v2, peerSentV2 = false, pqProtected = false
                ),
                applicationInfo.copyOf(), maxSkippedMessages
            )
        }

        /**
         * Safely imports a previously saved PQ Double Ratchet Session from an encrypted, Base64-encoded string.
         *
         * @param data The encrypted, Base64-encoded session state string.
         * @param password The secret password used to encrypt the session state during export.
         * @return A `Result` containing the restored [PQDoubleRatchetSession], or an error if decryption/parsing fails.
         */
        fun importFromEncryptedString(data: String, password: String, keyDerivationIterations: Int = io.kodium.Kodium.PBKDF2_ITERATIONS): Result<PQDoubleRatchetSession> {
            return io.kodium.Kodium.decryptSymmetricFromEncodedString(password, data, keyDerivationIterations).mapCatching { bytes ->
                try { importFromArray(bytes).getOrThrow() } finally { bytes.fill(0) }
            }
        }

        /**
         * Safely imports a previously saved PQ Double Ratchet Session from an encrypted, Base64-encoded string.
         *
         * @param data The encrypted, Base64-encoded session state string.
         * @param key A precomputed 32-byte symmetric key used to encrypt the session state during export.
         * @return A `Result` containing the restored [PQDoubleRatchetSession], or an error if decryption/parsing fails.
         */
        fun importFromEncryptedString(data: String, key: ByteArray): Result<PQDoubleRatchetSession> {
            return io.kodium.Kodium.decryptSymmetricFromEncodedString(key, data).mapCatching { bytes ->
                try { importFromArray(bytes).getOrThrow() } finally { bytes.fill(0) }
            }
        }

        /**
         * Imports a PQ Double Ratchet Session from a raw, unprotected ByteArray: the format of
         * [exportToArray] in Kodium 1.2.0+, or the unversioned format of Kodium 1.0.x and 1.1.x.
         *
         * @param bytes The unencrypted serialized state of the session.
         * @return A `Result` containing the restored [PQDoubleRatchetSession], or an error if parsing fails.
         */
        fun importFromArray(bytes: ByteArray): Result<PQDoubleRatchetSession> {
            return runCatching {
                val reader = ByteReader(bytes)
                val ourPqcKey = KodiumPqcPrivateKey.fromRaw(reader.readBytes(32), reader.readBytes(MLKEM.SecretKeySize))
                val rest = reader.readBytes(reader.remaining)
                val versioned = rest.size >= EXPORT_MAGIC.size &&
                    rest.copyOfRange(0, EXPORT_MAGIC.size).contentEquals(EXPORT_MAGIC)
                if (versioned) {
                    runCatching { importV2Format(ourPqcKey, ByteReader(rest.copyOfRange(EXPORT_MAGIC.size, rest.size))) }
                        .getOrNull()?.let { return@runCatching it }
                }
                importV1Format(ourPqcKey, ByteReader(rest))
            }
        }

        /** The unversioned layout written by Kodium 1.0.x and 1.1.x, after the own key. */
        private fun importV1Format(ourPqcKey: KodiumPqcPrivateKey, reader: ByteReader): PQDoubleRatchetSession {
            val theirPqcPublicKey = KodiumPqcPublicKey(reader.readBytes(32), reader.readBytes(32), reader.readBytes(MLKEM.PublicKeySize))
            val dhs = KodiumPrivateKey.fromRaw(reader.readBytes(32))

            val cts = if (reader.readByte() == 1.toByte()) reader.readBytes(MLKEM.CiphertextSize) else null
            val dhr = if (reader.readByte() == 1.toByte()) reader.readBytes(64) else null
            val rk = reader.readBytes(32)
            val cks = if (reader.readByte() == 1.toByte()) reader.readBytes(32) else null
            val ckr = if (reader.readByte() == 1.toByte()) reader.readBytes(32) else null

            val ns = reader.readInt()
            val nr = reader.readInt()
            val pn = reader.readInt()

            val skippedSize = reader.readInt()
            require(skippedSize >= 0) { "Invalid skipped-key count" }
            val skipped = LinkedHashMap<String, ByteArray>()
            for (i in 0 until skippedSize) {
                val keyStr = reader.readBytes(reader.readInt()).decodeToString()
                skipped[keyStr] = reader.readBytes(32)
            }

            val appInfo = reader.readBytes(reader.readInt())
            // Read optional maxSkippedMessages if available in newer serializations
            val maxSkipped = if (reader.remaining >= 4) reader.readInt() else DEFAULT_MAX_SKIPPED_MESSAGES

            return PQDoubleRatchetSession(
                ourPqcKey, theirPqcPublicKey,
                State(
                    dhs = dhs, dhsIsOwnKey = dhs.secretKey.contentEquals(ourPqcKey.classicalSecretKey),
                    sendVersion = 1, cts = cts, kemSecret = null, dhr = dhr, recvVersion = 1, kemPeer = null,
                    rk = rk, cks = cks, ckr = ckr, ns = ns, nr = nr, pn = pn, skipped = skipped,
                    v2Enabled = false, peerSentV2 = false, pqProtected = false
                ),
                appInfo, maxSkipped
            )
        }

        /** The versioned layout of [exportToArray], after the own key and the magic. */
        private fun importV2Format(ourPqcKey: KodiumPqcPrivateKey, r: ByteReader): PQDoubleRatchetSession {
            fun lp(vararg allowed: Int): ByteArray? {
                val len = r.readU16()
                require(len in allowed) { "Invalid field length $len" }
                return if (len == 0) null else r.readBytes(len)
            }

            val theirPqcPublicKey = KodiumPqcPublicKey(r.readBytes(32), r.readBytes(32), r.readBytes(MLKEM.PublicKeySize))
            val flags = r.readByte().toInt() and 0xFF
            require(flags and 0xF0 == 0) { "Unknown state flags" }
            val sendVersion = r.readByte().toInt()
            val recvVersion = r.readByte().toInt()
            require(sendVersion in 1..2 && recvVersion in 1..2) { "Invalid ratchet version" }

            val dhsTag = r.readByte().toInt()
            val dhs = when (dhsTag) {
                0 -> null
                1 -> KodiumPrivateKey.fromRaw(ourPqcKey.classicalSecretKey)
                2 -> KodiumPrivateKey.fromRaw(r.readBytes(32))
                else -> throw IllegalArgumentException("Invalid ratchet key tag")
            }
            val cts = lp(0, MLKEM.CiphertextSize)
            val kemSecret = lp(0, MLKEM.SecretKeySize)
            val dhr = lp(0, PQRatchetHeaderV2.DH_SIZE, 64)
            val kemPeer = lp(0, MLKEM.PublicKeySize)
            val rk = r.readBytes(32)
            val cks = lp(0, 32)
            val ckr = lp(0, 32)
            val ns = r.readInt()
            val nr = r.readInt()
            val pn = r.readInt()

            val skippedSize = r.readInt()
            require(skippedSize >= 0) { "Invalid skipped-key count" }
            val skipped = LinkedHashMap<String, ByteArray>()
            for (i in 0 until skippedSize) {
                val key = r.readBytes(r.readU16()).decodeToString()
                skipped[key] = r.readBytes(32)
            }
            val appInfo = r.readBytes(r.readInt())
            val maxSkipped = r.readInt()
            require(r.remaining == 0) { "Trailing bytes in session state" }

            return PQDoubleRatchetSession(
                ourPqcKey, theirPqcPublicKey,
                State(
                    dhs = dhs, dhsIsOwnKey = dhsTag == 1, sendVersion = sendVersion, cts = cts,
                    kemSecret = kemSecret, dhr = dhr, recvVersion = recvVersion, kemPeer = kemPeer,
                    rk = rk, cks = cks, ckr = ckr, ns = ns, nr = nr, pn = pn, skipped = skipped,
                    v2Enabled = flags and 1 != 0, peerSentV2 = flags and 2 != 0, pqProtected = flags and 4 != 0
                ),
                appInfo, maxSkipped
            )
        }

        // --- KDFs ---

        private fun kdfRkV1(info: ByteArray, rk: ByteArray, ikm: ByteArray): Pair<ByteArray, ByteArray> {
            val result = HKDF.deriveSecrets(salt = rk, ikm = ikm, info = info, length = 64)
            return Pair(result.copyOfRange(0, 32), result.copyOfRange(32, 64)).also { result.fill(0) }
        }

        /**
         * The v2 root-key KDF: HKDF-SHA-256 with the root key as salt and, as input keying material, the DH
         * output, the KEM secret, the KEM public key it was encapsulated to, the KEM ciphertext and both
         * DH public keys, each with a 2-byte length prefix (absent values have length 0). Binding the KEM
         * key and ciphertext, not only the secret, follows X-Wing.
         */
        private fun kdfRkV2(
            info: ByteArray,
            rk: ByteArray,
            dhOut: ByteArray,
            kemSecret: ByteArray?,
            kemPublicKey: ByteArray?,
            kemCiphertext: ByteArray?,
            senderDh: ByteArray,
            receiverDh: ByteArray
        ): Pair<ByteArray, ByteArray> {
            val w = ByteWriter()
            for (part in listOf(dhOut, kemSecret, kemPublicKey, kemCiphertext, senderDh, receiverDh)) {
                val bytes = part ?: ByteArray(0)
                w.writeU16(bytes.size)
                w.write(bytes)
            }
            val ikm = w.toByteArray()
            w.wipe()
            val fullInfo = V2_RK_LABEL + byteArrayOf(0) + info
            val result = HKDF.deriveSecrets(salt = rk, ikm = ikm, info = fullInfo, length = 64)
            ikm.fill(0)
            return Pair(result.copyOfRange(0, 32), result.copyOfRange(32, 64)).also { result.fill(0) }
        }

        private fun kdfCk(ck: ByteArray): Pair<ByteArray, ByteArray> {
            val mac = HmacSHA256(ck).doFinal(byteArrayOf(0x01))
            val mac2 = HmacSHA256(ck).doFinal(byteArrayOf(0x02))
            return Pair(mac, mac2)
        }
    }

    // --- Public state ---

    /**
     * Whether this session may switch to ratchet v2: set by [enableV2], by starting in v2, or by receiving
     * an authenticated v2 message.
     */
    val isV2Enabled: Boolean get() = state.v2Enabled

    /** Whether the peer has sent an authenticated v2 message. From then on v1 can no longer start a chain. */
    val hasPeerSentV2: Boolean get() = state.peerSentV2

    /** The protocol of the current sending chain, 1 or 2. Changes only at a DH step. */
    val sendingVersion: Int get() = state.sendVersion

    /**
     * Whether this session has decapsulated a fresh FIPS 203 ML-KEM-768 secret of ratchet v2. From that step
     * on, both current chains and every later one depend on a real ML-KEM secret, so a recording of that
     * traffic cannot be decrypted by breaking X25519 alone. The side that encapsulates first gets there one
     * step after its own sending chain does, because its receiving chain at that moment has no KEM secret.
     */
    val isPostQuantumProtected: Boolean get() = state.pqProtected

    /**
     * Allows this session to move to ratchet v2 at its next DH step. Call it once the peer has announced
     * that it runs Kodium 1.2.0 or later; a peer on an older release cannot read v2 messages. Idempotent,
     * and there is no way back.
     */
    fun enableV2() {
        state.v2Enabled = true
    }

    // --- Export ---

    /**
     * Exports the entire internal state of the current session to a securely encrypted, Base64-encoded string.
     *
     * This method is intended to be used to persist the session state to local storage (e.g., a database)
     * between application restarts. The provided password is used to encrypt the blob using Kodium's
     * symmetric encryption layer (XSalsa20 + Poly1305 via PBKDF2).
     *
     * @param password A strong, secret password to encrypt the exported state.
     * @param keyDerivationIterations The number of PBKDF2 iterations to use.
     * @return A `Result` containing the Base64-encoded string on success.
     */
    fun exportToEncryptedString(password: String, keyDerivationIterations: Int = io.kodium.Kodium.PBKDF2_ITERATIONS): Result<String> {
        return try {
            val raw = exportToArray()
            try {
                io.kodium.Kodium.encryptSymmetricToEncodedString(password, raw, keyDerivationIterations)
            } finally {
                raw.fill(0)
            }
        } catch (e: Throwable) {
            Result.failure(e)
        }
    }

    /**
     * Exports the entire internal state of the current session to a securely encrypted, Base64-encoded string
     * using a precomputed symmetric key.
     *
     * @param key A precomputed 32-byte symmetric key used to encrypt the exported state.
     * @return A `Result` containing the Base64-encoded string on success.
     */
    fun exportToEncryptedString(key: ByteArray): Result<String> {
        return try {
            val raw = exportToArray()
            try {
                io.kodium.Kodium.encryptSymmetricToEncodedString(key, raw)
            } finally {
                raw.fill(0)
            }
        } catch (e: Throwable) {
            Result.failure(e)
        }
    }

    /**
     * Exports the raw, unprotected internal state of the session to a ByteArray.
     *
     * Layout (Kodium 1.2.0+): our long-term hybrid private key (32 + 2400 bytes) comes first, exactly as in
     * earlier releases, so an application may store the state without it and put it back before import.
     * An 8-byte format marker and the versioned, length-prefixed state follow. When the current ratchet key
     * is our long-term classical key (a v1 responder before its first step), only a flag is written.
     * [importFromArray] reads this format and the unversioned one of Kodium 1.0.x and 1.1.x.
     *
     * @return A ByteArray containing the serialized internal state.
     */
    fun exportToArray(): ByteArray {
        val s = state
        val w = ByteWriter()
        try {
            w.write(ourPqcKey.classicalSecretKey)
            w.write(ourPqcKey.pqcSecretKey)
            w.write(EXPORT_MAGIC)

            w.write(theirPqcPublicKey.classicalPublicKey)
            w.write(theirPqcPublicKey.classicalSignPublicKey)
            w.write(theirPqcPublicKey.pqcPublicKey)

            var flags = 0
            if (s.v2Enabled) flags = flags or 1
            if (s.peerSentV2) flags = flags or 2
            if (s.pqProtected) flags = flags or 4
            w.write(flags.toByte())
            w.write(s.sendVersion.toByte())
            w.write(s.recvVersion.toByte())

            val dhs = s.dhs
            when {
                dhs == null -> w.write(0.toByte())
                s.dhsIsOwnKey -> w.write(1.toByte())
                else -> { w.write(2.toByte()); w.write(dhs.secretKey) }
            }
            for (field in listOf(s.cts, s.kemSecret, s.dhr, s.kemPeer)) w.writeLengthPrefixed(field)
            w.write(s.rk)
            w.writeLengthPrefixed(s.cks)
            w.writeLengthPrefixed(s.ckr)
            w.writeInt(s.ns)
            w.writeInt(s.nr)
            w.writeInt(s.pn)

            w.writeInt(s.skipped.size)
            for ((key, value) in s.skipped) {
                w.writeLengthPrefixed(key.encodeToByteArray())
                w.write(value)
            }
            w.writeInt(applicationInfo.size)
            w.write(applicationInfo)
            w.writeInt(maxSkippedMessages)
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    /**
     * Writes a v1 state in the unversioned layout of Kodium 1.0.x and 1.1.x, byte for byte as they did.
     * For compatibility tests only.
     */
    internal fun exportToLegacyArrayForTesting(): ByteArray {
        val s = state
        val dhs = s.dhs
        require(s.sendVersion == 1 && s.recvVersion == 1 && dhs != null && s.cts != null) { "Not a v1 state" }
        val w = ByteWriter()
        w.write(ourPqcKey.classicalSecretKey)
        w.write(ourPqcKey.pqcSecretKey)
        w.write(theirPqcPublicKey.classicalPublicKey)
        w.write(theirPqcPublicKey.classicalSignPublicKey)
        w.write(theirPqcPublicKey.pqcPublicKey)
        w.write(dhs.secretKey)
        for (field in listOf(s.cts, s.dhr)) {
            if (field != null) { w.write(1.toByte()); w.write(field) } else w.write(0.toByte())
        }
        w.write(s.rk)
        for (field in listOf(s.cks, s.ckr)) {
            if (field != null) { w.write(1.toByte()); w.write(field) } else w.write(0.toByte())
        }
        w.writeInt(s.ns)
        w.writeInt(s.nr)
        w.writeInt(s.pn)
        w.writeInt(s.skipped.size)
        for ((key, value) in s.skipped) {
            val keyBytes = key.encodeToByteArray()
            w.writeInt(keyBytes.size)
            w.write(keyBytes)
            w.write(value)
        }
        w.writeInt(applicationInfo.size)
        w.write(applicationInfo)
        w.writeInt(maxSkippedMessages)
        return w.toByteArray()
    }

    // --- Encrypt ---

    fun encrypt(plaintext: ByteArray, associatedData: ByteArray = ByteArray(0)): Result<PQRatchetMessage> {
        return try {
            val s = state
            val cks = s.cks ?: throw IllegalStateException("Sending chain not initialized")
            val dhs = s.dhs ?: throw IllegalStateException("Sending chain not initialized")
            val (newCks, mk) = kdfCk(cks)

            val header: PQRatchetMessageHeader
            val ad: ByteArray
            if (s.sendVersion == 2) {
                val kemSecret = s.kemSecret ?: throw IllegalStateException("v2 chain without a KEM key")
                header = PQRatchetHeaderV2(
                    dhs.getPublicKey().encryptionKey, MLKEM.getPublicKeyFromSecretKey(kemSecret), s.cts, s.pn, s.ns
                )
                ad = adV2(associatedData, header, sender = ourPqcKey.getPublicKey(), receiver = theirPqcPublicKey)
            } else {
                val cts = s.cts ?: throw IllegalStateException("CTs (ML-KEM Ciphertext) not initialized")
                header = PQRatchetHeader(dhs.getPublicKey(), cts, s.pn, s.ns)
                ad = associatedData + header.serialize()
            }
            val ciphertext = RatchetUtils.aeadEncrypt(mk, plaintext, ad)
            mk.fill(0)

            s.cks = newCks
            s.ns += 1
            cks.fill(0)
            Result.success(PQRatchetMessage(header, ciphertext))
        } catch (e: Throwable) {
            Result.failure(e)
        }
    }

    fun encryptToEncodedString(plaintext: ByteArray, associatedData: ByteArray = ByteArray(0)): Result<String> {
        return encrypt(plaintext, associatedData).mapCatching { it.serialize().encodeToBase64WithChecksum() }
    }

    // --- Decrypt ---

    /**
     * Decrypts [message] and, only if it authenticates, advances the session. On any failure the session
     * is exactly as it was before the call.
     */
    fun decrypt(message: PQRatchetMessage, associatedData: ByteArray = ByteArray(0)): Result<ByteArray> {
        return try {
            val work = state.copy()
            val plaintext = decryptOn(work, message, associatedData)
            state = work
            for (secret in work.spent) secret.fill(0)
            work.spent.clear()
            Result.success(plaintext)
        } catch (e: Throwable) {
            Result.failure(e)
        }
    }

    fun decryptFromEncodedString(data: String, associatedData: ByteArray = ByteArray(0)): Result<ByteArray> {
        return try {
            val bytes = data.decodeBase64WithChecksum()
            val msg = PQRatchetMessage.deserialize(bytes)
            decrypt(msg, associatedData)
        } catch (e: Throwable) {
            Result.failure(e)
        }
    }

    private fun decryptOn(work: State, message: PQRatchetMessage, associatedData: ByteArray): ByteArray {
        val header = message.header
        val ad = when (header) {
            is PQRatchetHeader -> associatedData + header.serialize()
            is PQRatchetHeaderV2 -> adV2(associatedData, header, sender = theirPqcPublicKey, receiver = ourPqcKey.getPublicKey())
        }

        // 1. A message of an earlier chain whose key we kept.
        val skippedId = skippedKeyId(header.version, chainId(header), header.n)
        work.skipped[skippedId]?.let { mk ->
            val plaintext = RatchetUtils.aeadDecrypt(mk, message.ciphertext, ad)
                ?: throw IllegalStateException("Failed to decrypt message (MAC check failed)")
            work.skipped.remove(skippedId)
            work.spent += mk
            return plaintext
        }

        // 2. Negotiation rules, before anything is derived.
        val newChain = work.dhr?.contentEquals(chainId(header)) != true
        if (header.version == 1) {
            if (work.peerSentV2) throw IllegalStateException("v1 message on a session that has moved to v2")
            if (newChain && work.sendVersion == 2) throw IllegalStateException("v1 chain in reply to a v2 chain")
            if (work.dhs == null) throw IllegalStateException("v1 message on a v2 session")
        }

        // 3. A new chain from the peer: keep what is left of its previous chain, then step.
        if (newChain) {
            // Audit A4: a gap beyond MAX_SKIP loses those messages but must not wedge the session.
            skipMessageKeys(work, minOf(header.pn, work.nr + MAX_SKIP))
            dhRatchet(work, header)
        }

        // 4. The message itself, in the current receiving chain.
        if (header.n > work.nr + MAX_SKIP) throw IllegalArgumentException("Too many messages skipped")
        skipMessageKeys(work, header.n)
        if (header.n < work.nr) throw IllegalStateException("Message key no longer available (duplicate or evicted)")
        val ckr = work.ckr ?: throw IllegalStateException("Receiving chain not initialized")
        val (newCkr, mk) = kdfCk(ckr)
        work.ckr = newCkr
        work.spent += ckr
        work.nr += 1

        val plaintext = RatchetUtils.aeadDecrypt(mk, message.ciphertext, ad)
        mk.fill(0)
        if (plaintext == null) throw IllegalStateException("Failed to decrypt message (MAC check failed)")

        if (header.version == 2) {
            work.peerSentV2 = true
            work.v2Enabled = true
        }
        return plaintext
    }

    /**
     * One DH ratchet step on [work]: derive the peer's new receiving chain from [header], then start our
     * next sending chain. The sending half is v2 when the session has v2 enabled *or* [header] itself is
     * v2, so the reply to the peer's first v2 chain already encapsulates to the KEM key it carried.
     */
    private fun dhRatchet(work: State, header: PQRatchetMessageHeader) {
        work.pn = work.ns
        work.ns = 0
        work.nr = 0
        val theirDh = when (header) {
            is PQRatchetHeader -> header.dh.encryptionKey
            is PQRatchetHeaderV2 -> header.dhRaw
        }
        val oldRk = work.rk
        val oldCks = work.cks
        val oldCkr = work.ckr

        // 1. Receiving half.
        val ownDh = work.dhs
        val (rkR, ckr) = when (header) {
            is PQRatchetHeader -> {
                val dhs = ownDh ?: throw IllegalStateException("v1 message on a v2 session")
                val ss = MLKEM.decapsulate(header.kemCiphertext, ourPqcKey.pqcSecretKey)
                    ?: throw IllegalStateException("ML-KEM decapsulation failed")
                val dhOut = RatchetUtils.dh(dhs.secretKey, theirDh)
                kdfRkV1(applicationInfo, work.rk, dhOut + ss).also { ss.fill(0); dhOut.fill(0) }
            }
            is PQRatchetHeaderV2 -> {
                val ct = header.kemCiphertextRaw
                if (ownDh == null) {
                    // Fresh v2 responder: the initiator's first chain comes from the shared secret alone.
                    if (ct != null) throw IllegalStateException("Unexpected KEM ciphertext in the first v2 chain")
                    kdfRkV2(applicationInfo, work.rk, ByteArray(0), null, null, null, theirDh, ByteArray(0))
                } else {
                    val kemSecret = work.kemSecret
                    // The peer's new chain answers our current one, so it carries a ciphertext exactly when
                    // our current chain carried a KEM key.
                    if ((ct == null) != (kemSecret == null)) throw IllegalStateException("KEM ciphertext does not match the chain it answers")
                    val dhOut = RatchetUtils.dh(ownDh.secretKey, theirDh)
                    if (ct != null && kemSecret != null) {
                        val ss = MLKEM.decapsulateFips203(ct, kemSecret)
                            ?: throw IllegalStateException("ML-KEM decapsulation failed")
                        val ourKemPk = MLKEM.getPublicKeyFromSecretKey(kemSecret)
                        kdfRkV2(applicationInfo, work.rk, dhOut, ss, ourKemPk, ct, theirDh, ownDh.getPublicKey().encryptionKey)
                            .also {
                                ss.fill(0)
                                work.pqProtected = true
                                work.spent += kemSecret
                                work.kemSecret = null
                            }
                    } else {
                        kdfRkV2(applicationInfo, work.rk, dhOut, null, null, null, theirDh, ownDh.getPublicKey().encryptionKey)
                    }.also { dhOut.fill(0) }
                }
            }
        }
        work.dhr = chainId(header)
        work.recvVersion = header.version
        if (header is PQRatchetHeaderV2) work.kemPeer = header.kemPublicKeyRaw

        // 2. Sending half.
        ownDh?.let { work.spent += it.secretKey }
        val newDhs = KodiumPrivateKey.generate()
        work.dhs = newDhs
        work.dhsIsOwnKey = false
        val dhOut = RatchetUtils.dh(newDhs.secretKey, theirDh)
        val sendV2 = work.v2Enabled || header.version == 2
        val (rk, cks) = if (!sendV2) {
            val (ss, ct) = MLKEM.encapsulate(theirPqcPublicKey.pqcPublicKey)
            work.cts = ct
            work.sendVersion = 1
            kdfRkV1(applicationInfo, rkR, dhOut + ss).also { ss.fill(0) }
        } else {
            work.kemSecret?.let { work.spent += it } // an unanswered v2 KEM key (cannot normally happen)
            val (kemPk, kemSk) = MLKEM.fips203KeyPair()
            work.kemSecret = kemSk
            work.sendVersion = 2
            val peerKem = work.kemPeer
            if (peerKem != null) {
                val (ss, ct) = MLKEM.encapsulateFips203(peerKem)
                work.cts = ct
                // Not yet "protected": the receiving chain derived just above may carry no KEM secret.
                kdfRkV2(applicationInfo, rkR, dhOut, ss, peerKem, ct, newDhs.getPublicKey().encryptionKey, theirDh)
                    .also { ss.fill(0) }
            } else {
                work.cts = null
                kdfRkV2(applicationInfo, rkR, dhOut, null, null, null, newDhs.getPublicKey().encryptionKey, theirDh)
            }.also { kemPk.fill(0) }
        }
        dhOut.fill(0)
        work.rk = rk
        work.ckr = ckr
        work.cks = cks
        work.spent += oldRk
        work.spent += rkR
        oldCks?.let { work.spent += it }
        oldCkr?.let { work.spent += it }
    }

    private fun skipMessageKeys(work: State, until: Int) {
        val dhr = work.dhr ?: return
        var ckr = work.ckr ?: return
        if (work.nr >= until) return
        val prefix = skippedKeyPrefix(work.recvVersion, dhr)
        while (work.nr < until) {
            val (newCkr, mk) = kdfCk(ckr)
            work.spent += ckr
            ckr = newCkr
            work.skipped[prefix + work.nr] = mk
            // LinkedHashMap keeps insertion order; removing the first key evicts the oldest.
            if (work.skipped.size > maxSkippedMessages) {
                val oldestKey = work.skipped.keys.first()
                work.skipped.remove(oldestKey)?.let { work.spent += it }
            }
            work.nr += 1
        }
        work.ckr = ckr
    }

    // --- Helpers ---

    /** The peer's ratchet key as it identifies a chain: 64 bytes in v1 headers, 32 bytes in v2. */
    private fun chainId(header: PQRatchetMessageHeader): ByteArray = when (header) {
        is PQRatchetHeader -> header.dh.encryptionKey + header.dh.signingKey
        is PQRatchetHeaderV2 -> header.dhRaw
    }

    /**
     * v1 keys keep the format of every earlier release (hex of the X25519 key, then the message number),
     * so skipped keys in stored 1.0/1.1 sessions stay usable. v2 keys use the whole v2 ratchet key and
     * cannot collide with v1 keys.
     */
    private fun skippedKeyPrefix(version: Int, dhr: ByteArray): String =
        if (version == 1) RatchetUtils.toHex(dhr.copyOfRange(0, 32)) else "v2:" + RatchetUtils.toHex(dhr) + ":"

    private fun skippedKeyId(version: Int, chain: ByteArray, n: Int) = skippedKeyPrefix(version, chain) + n

    /**
     * v2 associated data: a label, the caller's data (length-prefixed), the whole header, and SHA-256 of the
     * sender's and the receiver's long-term hybrid public keys.
     */
    private fun adV2(
        associatedData: ByteArray,
        header: PQRatchetMessageHeader,
        sender: KodiumPqcPublicKey,
        receiver: KodiumPqcPublicKey
    ): ByteArray {
        val w = ByteWriter()
        w.write(V2_AD_LABEL)
        w.writeInt(associatedData.size)
        w.write(associatedData)
        w.write(header.serialize())
        w.write(identityHash(sender))
        w.write(identityHash(receiver))
        return w.toByteArray()
    }

    private fun identityHash(key: KodiumPqcPublicKey): ByteArray =
        SHA256().apply {
            update(key.classicalPublicKey)
            update(key.classicalSignPublicKey)
            update(key.pqcPublicKey)
        }.digest()
}
