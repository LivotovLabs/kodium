package io.kodium

import io.kodium.core.MLKEM
import io.kodium.core.NaClLowLevel
import io.kodium.core.decodeBase64WithChecksum
import io.kodium.core.encodeToBase64WithChecksum
import io.kodium.core.nacl
import io.kodium.ratchet.HKDF
import org.kotlincrypto.hash.sha2.SHA256
import org.kotlincrypto.hash.sha3.SHA3_256
import org.kotlincrypto.hash.sha3.SHAKE256

/**
 * An X-Wing public (encapsulation) key: an ML-KEM-768 key followed by an X25519 key, 1216 bytes.
 *
 * Construction validates the key: exact size, the FIPS 203 §7.2 modulus check on the ML-KEM half, and
 * an ML-KEM half that is a [MlKemVariant.FIPS_203] key. A key that fails any of these cannot be built.
 * The bytes are copied in and copied out.
 */
class XWingPublicKey(bytes: ByteArray) {
    private val material: ByteArray = bytes.copyOf()

    init {
        require(material.size == XWingKem.PublicKeySize) { "Invalid X-Wing public key size" }
        MLKEM.parseFips203PublicKey(material.copyOfRange(0, MLKEM.PublicKeySize))
    }

    /** The 1216 key bytes, `pk_M ‖ pk_X`. */
    fun toByteArray(): ByteArray = material.copyOf()

    fun exportToEncodedString(): String = material.encodeToBase64WithChecksum()

    internal val mlKemPart: ByteArray get() = material.copyOfRange(0, MLKEM.PublicKeySize)
    internal val x25519Part: ByteArray get() = material.copyOfRange(MLKEM.PublicKeySize, XWingKem.PublicKeySize)

    override fun equals(other: Any?): Boolean = other is XWingPublicKey && material.contentEquals(other.material)
    override fun hashCode(): Int = material.contentHashCode()
    override fun toString(): String = "XWingPublicKey(${material.size} bytes)"

    companion object {
        /** Parses and validates an encoded key; never throws. */
        fun importFromEncodedString(data: String): Result<XWingPublicKey> = runCatching {
            XWingPublicKey(data.decodeBase64WithChecksum())
        }

        /** Parses and validates raw key bytes; never throws. */
        fun importFromArray(bytes: ByteArray): Result<XWingPublicKey> = runCatching { XWingPublicKey(bytes) }
    }
}

/**
 * An X-Wing private (decapsulation) key: the 32-byte seed of the draft, from which the ML-KEM-768 and
 * X25519 keys are expanded. The expanded keys are kept in memory for speed but never exported.
 */
class XWingPrivateKey private constructor(seed: ByteArray) {
    private val seed: ByteArray = seed.copyOf()
    private val mlKemSecret: ByteArray
    private val x25519Secret: ByteArray

    /** The matching public key. */
    val publicKey: XWingPublicKey

    init {
        require(this.seed.size == XWingKem.SeedSize) { "Invalid X-Wing seed size" }
        val expanded = XWingKem.expand(this.seed)
        try {
            val (pkM, skM) = MLKEM.fips203KeyPairFromSeed(expanded.copyOfRange(0, 32), expanded.copyOfRange(32, 64))
            x25519Secret = expanded.copyOfRange(64, 96)
            val pkX = ByteArray(32)
            NaClLowLevel.crypto_scalarmult_base(pkX, x25519Secret)
            mlKemSecret = skM
            publicKey = XWingPublicKey(pkM + pkX)
        } finally {
            expanded.fill(0)
        }
    }

    /** The 32-byte seed, the only form in which this key is stored. Treat it as the key itself. */
    fun exportToArray(): ByteArray = seed.copyOf()

    fun exportToEncryptedString(key: ByteArray): Result<String> =
        Kodium.encryptSymmetric(key, seed).mapCatching { it.encodeToBase64WithChecksum() }

    fun exportToEncryptedString(password: String, keyDerivationIterations: Int = Kodium.PBKDF2_ITERATIONS): Result<String> =
        Kodium.encryptSymmetric(password, seed, keyDerivationIterations).mapCatching { it.encodeToBase64WithChecksum() }

    internal fun decapsulate(ciphertext: ByteArray): ByteArray = XWingKem.decapsulate(this, ciphertext)
    internal val mlKemSecretKey: ByteArray get() = mlKemSecret
    internal val x25519SecretKey: ByteArray get() = x25519Secret

    override fun equals(other: Any?): Boolean = other is XWingPrivateKey && seed.contentEquals(other.seed)
    override fun hashCode(): Int = seed.contentHashCode()
    override fun toString(): String = "XWingPrivateKey(redacted)"

    companion object {
        /** A new key from 32 bytes of CSPRNG output. */
        fun generate(): XWingPrivateKey {
            val seed = nacl.randomBytes(XWingKem.SeedSize)
            try {
                return XWingPrivateKey(seed)
            } finally {
                seed.fill(0)
            }
        }

        /** GenerateKeyPairDerand of the draft: the key for a given 32-byte seed. [seed] is copied. */
        fun fromSeed(seed: ByteArray): XWingPrivateKey = XWingPrivateKey(seed)

        fun importFromArray(seed: ByteArray): Result<XWingPrivateKey> = runCatching { XWingPrivateKey(seed) }

        fun importFromEncryptedString(data: String, key: ByteArray): Result<XWingPrivateKey> = runCatching {
            val seed = Kodium.decryptSymmetric(key, data.decodeBase64WithChecksum()).getOrThrow()
            try { XWingPrivateKey(seed) } finally { seed.fill(0) }
        }

        fun importFromEncryptedString(
            data: String,
            password: String,
            keyDerivationIterations: Int = Kodium.PBKDF2_ITERATIONS
        ): Result<XWingPrivateKey> = runCatching {
            val seed = Kodium.decryptSymmetric(password, data.decodeBase64WithChecksum(), keyDerivationIterations).getOrThrow()
            try { XWingPrivateKey(seed) } finally { seed.fill(0) }
        }
    }
}

/**
 * X-Wing, the hybrid ML-KEM-768 + X25519 KEM of draft-connolly-cfrg-xwing-kem-11, exactly as specified:
 * 32-byte seed, 1216-byte public key, 1120-byte ciphertext, 32-byte shared secret. The pinned test
 * vectors of the draft's Appendix C are in `XWingTest`.
 *
 * The X25519 half runs exactly as the draft's pseudocode, which has no all-zero check (the draft neither
 * requires nor forbids one); the shared secret stays secure while either half holds. Encapsulation
 * applies the FIPS 203 §7.2 check to the ML-KEM half and, beyond the draft, refuses an ML-KEM half that
 * classifies as Kodium's [MlKemVariant.LEGACY].
 */
internal object XWingKem {
    const val SeedSize = 32
    const val PublicKeySize = MLKEM.PublicKeySize + 32 // 1216
    const val CiphertextSize = MLKEM.CiphertextSize + 32 // 1120
    const val SharedSecretSize = 32

    /** "\./" ‖ "/^\" */
    private val LABEL = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)
    private val BASE = ByteArray(32).also { it[0] = 9 }

    /** SHAKE256(sk, 96 bytes): d ‖ z ‖ sk_X. */
    fun expand(seed: ByteArray): ByteArray {
        val out = ByteArray(96)
        val xof = SHAKE256.xOf()
        xof.update(seed)
        xof.reader().read(out)
        return out
    }

    private fun combine(ssM: ByteArray, ssX: ByteArray, ctX: ByteArray, pkX: ByteArray): ByteArray =
        SHA3_256().apply {
            update(ssM); update(ssX); update(ctX); update(pkX); update(LABEL)
        }.digest()

    /**
     * Encapsulate, or EncapsulateDerand when [eseed] (64 bytes) is given. Returns (shared secret, ciphertext).
     */
    fun encapsulate(publicKey: XWingPublicKey, eseed: ByteArray? = null): Pair<ByteArray, ByteArray> {
        require(eseed == null || eseed.size == 64) { "Invalid X-Wing eseed size" }
        val pkX = publicKey.x25519Part
        val ekX = eseed?.copyOfRange(32, 64) ?: nacl.randomBytes(32)
        val m = eseed?.copyOfRange(0, 32)
        val ctX = ByteArray(32)
        val ssX = ByteArray(32)
        try {
            NaClLowLevel.crypto_scalarmult_base(ctX, ekX)
            NaClLowLevel.crypto_scalarmult_unchecked(ssX, ekX, pkX)
            val (ssM, ctM) = MLKEM.encapsulateFips203(publicKey.mlKemPart, m)
            val ss = combine(ssM, ssX, ctX, pkX)
            ssM.fill(0)
            return Pair(ss, ctM + ctX)
        } finally {
            ekX.fill(0)
            ssX.fill(0)
            m?.fill(0)
        }
    }

    /** Decapsulate. Like ML-KEM it never fails on a well-sized ciphertext; a wrong one yields a wrong secret. */
    fun decapsulate(privateKey: XWingPrivateKey, ciphertext: ByteArray): ByteArray {
        require(ciphertext.size == CiphertextSize) { "Invalid X-Wing ciphertext size" }
        val ctM = ciphertext.copyOfRange(0, MLKEM.CiphertextSize)
        val ctX = ciphertext.copyOfRange(MLKEM.CiphertextSize, CiphertextSize)
        val ssM = MLKEM.decapsulateFips203(ctM, privateKey.mlKemSecretKey)
            ?: throw IllegalStateException("X-Wing ML-KEM decapsulation failed")
        val ssX = ByteArray(32)
        try {
            NaClLowLevel.crypto_scalarmult_unchecked(ssX, privateKey.x25519SecretKey, ctX)
            return combine(ssM, ssX, ctX, privateKey.publicKey.x25519Part)
        } finally {
            ssM.fill(0)
            ssX.fill(0)
        }
    }

    // --- Sealing: a one-shot public-key encryption on top of X-Wing (Kodium's own construction) ---

    private const val SEAL_VERSION: Byte = 1
    private val SEAL_SALT = "Kodium-XWing-Seal-v1".encodeToByteArray()
    private const val MAX_CONTEXT = 0xFFFF

    /**
     * `[0x01][X-Wing ct 1120][SecretBox]`. Key and nonce come from HKDF-SHA-256 over the X-Wing secret,
     * salt "Kodium-XWing-Seal-v1", info = len16(context) ‖ context ‖ SHA-256(pk) ‖ SHA-256(ct) ‖ SHA-256(ad).
     * A fresh encapsulation makes every key single-use, so the nonce can be derived rather than sent.
     */
    fun seal(recipient: XWingPublicKey, context: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray {
        val (ss, ct) = encapsulate(recipient)
        val keyAndNonce = sealKeySchedule(ss, context, recipient, ct, associatedData)
        try {
            val box = nacl.SecretBox.seal(plaintext, keyAndNonce.copyOfRange(32, 56), keyAndNonce.copyOfRange(0, 32))
            return byteArrayOf(SEAL_VERSION) + ct + box
        } finally {
            ss.fill(0)
            keyAndNonce.fill(0)
        }
    }

    fun open(privateKey: XWingPrivateKey, context: ByteArray, sealed: ByteArray, associatedData: ByteArray): ByteArray {
        require(sealed.size >= 1 + CiphertextSize + nacl.SecretBox.MacSize) { "Sealed X-Wing data too short" }
        require(sealed[0] == SEAL_VERSION) { "Unknown sealed X-Wing version" }
        val ct = sealed.copyOfRange(1, 1 + CiphertextSize)
        val ss = decapsulate(privateKey, ct)
        val keyAndNonce = sealKeySchedule(ss, context, privateKey.publicKey, ct, associatedData)
        try {
            return nacl.SecretBox.open(
                sealed.copyOfRange(1 + CiphertextSize, sealed.size),
                keyAndNonce.copyOfRange(32, 56),
                keyAndNonce.copyOfRange(0, 32)
            ) ?: throw IllegalStateException("Sealed X-Wing data failed authentication")
        } finally {
            ss.fill(0)
            keyAndNonce.fill(0)
        }
    }

    private fun sealKeySchedule(
        ss: ByteArray,
        context: ByteArray,
        recipient: XWingPublicKey,
        ct: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        require(context.isNotEmpty()) { "A context string is required" }
        require(context.size <= MAX_CONTEXT) { "Context string too long" }
        val info = byteArrayOf((context.size shr 8).toByte(), context.size.toByte()) +
            context +
            SHA256().digest(recipient.toByteArray()) +
            SHA256().digest(ct) +
            SHA256().digest(associatedData)
        return HKDF.deriveSecrets(salt = SEAL_SALT, ikm = ss, info = info, length = 56)
    }
}
