package io.kodium.ratchet

import io.kodium.KodiumPublicKey
import io.kodium.core.MLKEM

/**
 * The plaintext header of a [PQRatchetMessage]: [PQRatchetHeader] for ratchet v1, the format every Kodium
 * release reads, or [PQRatchetHeaderV2] for the ephemeral-KEM ratchet v2 of Kodium 1.2.0 and later.
 */
sealed interface PQRatchetMessageHeader {
    /** 1 or 2. */
    val version: Int
    /** The length of the sender's previous sending chain. */
    val pn: Int
    /** The message number within the sender's current sending chain. */
    val n: Int
    /** The exact bytes that go on the wire, which are also authenticated as associated data. */
    fun serialize(): ByteArray
}

/**
 * Represents the plaintext header attached to every message sent within a Post-Quantum
 * Double Ratchet session using ratchet v1.
 *
 * Unlike a classical RatchetHeader (which is 40 bytes), the PQRatchetHeader is significantly
 * larger (typically ~1,160 bytes) because it must carry the ML-KEM ciphertext required to
 * perform the quantum-resistant asymmetric ratchet step.
 *
 * @property dh The sender's current ephemeral public unified ratchet key for the DH ratchet step.
 * @property kemCiphertext The ML-KEM ciphertext encapsulated to the recipient's long-term PQC public key.
 * @property pn The length of the previous sending chain (used to calculate how many messages to skip).
 * @property n The sequential message number within the current sending chain.
 */
data class PQRatchetHeader(
    val dh: KodiumPublicKey,
    val kemCiphertext: ByteArray,
    override val pn: Int,
    override val n: Int
) : PQRatchetMessageHeader {
    override val version: Int get() = 1

    /**
     * Serializes the header into a byte array suitable for transmission and for inclusion
     * as Associated Data (AD) during AEAD encryption.
     *
     * Format: `[64-byte unified DH Key][1088-byte ML-KEM Ciphertext][4-byte PN][4-byte N]`
     */
    override fun serialize(): ByteArray {
        require(kemCiphertext.size == MLKEM.CiphertextSize) { "Invalid ML-KEM ciphertext size" }
        val dhSize = 64
        val kemSize = MLKEM.CiphertextSize
        
        val bytes = ByteArray(dhSize + kemSize + 4 + 4)
        
        dh.encryptionKey.copyInto(bytes, 0)
        dh.signingKey.copyInto(bytes, 32)
        kemCiphertext.copyInto(bytes, dhSize)
        
        val offsetPn = dhSize + kemSize
        bytes[offsetPn] = (pn shr 24).toByte()
        bytes[offsetPn + 1] = (pn shr 16).toByte()
        bytes[offsetPn + 2] = (pn shr 8).toByte()
        bytes[offsetPn + 3] = pn.toByte()

        val offsetN = offsetPn + 4
        bytes[offsetN] = (n shr 24).toByte()
        bytes[offsetN + 1] = (n shr 16).toByte()
        bytes[offsetN + 2] = (n shr 8).toByte()
        bytes[offsetN + 3] = n.toByte()

        return bytes
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PQRatchetHeader) return false

        if (dh != other.dh) return false
        if (!kemCiphertext.contentEquals(other.kemCiphertext)) return false
        if (pn != other.pn) return false
        if (n != other.n) return false

        return true
    }

    override fun hashCode(): Int {
        var result = dh.hashCode()
        result = 31 * result + kemCiphertext.contentHashCode()
        result = 31 * result + pn
        result = 31 * result + n
        return result
    }

    companion object {
        /**
         * Deserializes a byte array back into a [PQRatchetHeader].
         *
         * @param bytes The serialized header array.
         * @return The parsed [PQRatchetHeader] object.
         * @throws IllegalArgumentException if the provided byte array is smaller than the required size.
         */
        fun deserialize(bytes: ByteArray): PQRatchetHeader {
            val dhSize = 64
            val kemSize = MLKEM.CiphertextSize
            val expectedSize = dhSize + kemSize + 8
            
            require(bytes.size >= expectedSize) { "Header size must be at least $expectedSize bytes" }
            
            val encryptionKey = bytes.sliceArray(0 until 32)
            val signingKey = bytes.sliceArray(32 until 64)
            val dh = KodiumPublicKey(encryptionKey, signingKey)
            
            val kemCiphertext = bytes.sliceArray(dhSize until dhSize + kemSize)
            
            val offsetPn = dhSize + kemSize
            val pn = ((bytes[offsetPn].toInt() and 0xFF) shl 24) or
                     ((bytes[offsetPn + 1].toInt() and 0xFF) shl 16) or
                     ((bytes[offsetPn + 2].toInt() and 0xFF) shl 8) or
                     (bytes[offsetPn + 3].toInt() and 0xFF)
                     
            val offsetN = offsetPn + 4
            val n = ((bytes[offsetN].toInt() and 0xFF) shl 24) or
                    ((bytes[offsetN + 1].toInt() and 0xFF) shl 16) or
                    ((bytes[offsetN + 2].toInt() and 0xFF) shl 8) or
                    (bytes[offsetN + 3].toInt() and 0xFF)
            
            return PQRatchetHeader(dh, kemCiphertext, pn, n)
        }
    }
}

/**
 * A composite structure containing both the plaintext PQC Ratchet header and the encrypted payload.
 *
 * @property header The plaintext [PQRatchetHeader] required for the recipient to process the message.
 * @property ciphertext The AEAD encrypted message payload.
 */
data class PQRatchetMessage(
    val header: PQRatchetMessageHeader,
    val ciphertext: ByteArray
) {
    /**
     * Serializes the entire message (header + ciphertext) into a single byte array for network transmission.
     */
    fun serialize(): ByteArray {
        val headerBytes = header.serialize()
        return headerBytes + ciphertext
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PQRatchetMessage) return false

        if (header != other.header) return false
        if (!ciphertext.contentEquals(other.ciphertext)) return false

        return true
    }

    override fun hashCode(): Int {
        var result = header.hashCode()
        result = 31 * result + ciphertext.contentHashCode()
        return result
    }

    companion object {
        /**
         * Parses a serialized message byte array back into a [PQRatchetMessage].
         *
         * A v1 message has no version byte: it starts with the sender's random ratchet key, so about one
         * v1 chain in 256 starts with the byte `0x02` that marks v2. A message is therefore read as v2 only
         * when it starts with `0x02` *and* parses completely under the strict v2 rules (exact length
         * fields, a valid FIPS 203 KEM key); anything else is read as v1. The fallback happens on a parse
         * failure only, never on a decryption failure.
         */
        fun deserialize(bytes: ByteArray): PQRatchetMessage {
            if (bytes.isNotEmpty() && bytes[0] == PQRatchetHeaderV2.VERSION_BYTE) {
                val v2 = runCatching { PQRatchetHeaderV2.parse(bytes) }.getOrNull()
                if (v2 != null) {
                    val (header, headerSize) = v2
                    return PQRatchetMessage(header, bytes.copyOfRange(headerSize, bytes.size))
                }
            }
            val header = PQRatchetHeader.deserialize(bytes)
            val headerSize = 64 + MLKEM.CiphertextSize + 8
            val ciphertext = bytes.sliceArray(headerSize until bytes.size)
            return PQRatchetMessage(header, ciphertext)
        }
    }
}

/**
 * The header of a ratchet v2 message (Kodium 1.2.0 and later).
 *
 * Layout, canonical and length-prefixed (big-endian lengths and integers):
 * `[0x02][dh: 32][0x04A0][kemPublicKey: 1184][len: 2 = 0 or 0x0440][kemCiphertext: 0 or 1088][pn: 4][n: 4]`
 *
 * - [dh] is the sender's X25519 ratchet key for its current sending chain.
 * - [kemPublicKey] is a fresh FIPS 203 ML-KEM-768 key made with that chain. The recipient encapsulates to it
 *   at its next DH step.
 * - [kemCiphertext] is the encapsulation to the newest KEM key the sender had received from the recipient.
 *   It is absent only on the first v2 chain from a side that has not yet received one.
 *
 * Every message of a chain carries the same [dh], [kemPublicKey] and [kemCiphertext], because any of them
 * may be the first to arrive. Parsing rejects wrong lengths, trailing length mismatches, and a KEM key that
 * fails the FIPS 203 §7.2 check or classifies as [io.kodium.MlKemVariant.LEGACY], before any session state
 * is touched.
 */
class PQRatchetHeaderV2 internal constructor(
    dh: ByteArray,
    kemPublicKey: ByteArray,
    kemCiphertext: ByteArray?,
    override val pn: Int,
    override val n: Int
) : PQRatchetMessageHeader {
    override val version: Int get() = 2

    private val dhBytes: ByteArray = dh.copyOf()
    private val kemPkBytes: ByteArray = kemPublicKey.copyOf()
    private val kemCtBytes: ByteArray? = kemCiphertext?.copyOf()

    init {
        require(dhBytes.size == DH_SIZE) { "Invalid ratchet key size" }
        require(kemPkBytes.size == MLKEM.PublicKeySize) { "Invalid ML-KEM public key size" }
        require(kemCtBytes == null || kemCtBytes.size == MLKEM.CiphertextSize) { "Invalid ML-KEM ciphertext size" }
    }

    /** The sender's 32-byte X25519 ratchet public key. */
    val dh: ByteArray get() = dhBytes.copyOf()
    /** The sender's ephemeral FIPS 203 ML-KEM-768 public key for this chain. */
    val kemPublicKey: ByteArray get() = kemPkBytes.copyOf()
    /** The encapsulation to the recipient's newest ephemeral KEM key, or null. */
    val kemCiphertext: ByteArray? get() = kemCtBytes?.copyOf()

    internal val dhRaw: ByteArray get() = dhBytes
    internal val kemPublicKeyRaw: ByteArray get() = kemPkBytes
    internal val kemCiphertextRaw: ByteArray? get() = kemCtBytes

    override fun serialize(): ByteArray {
        val ctLen = kemCtBytes?.size ?: 0
        val out = ByteArray(size(ctLen))
        var o = 0
        out[o++] = VERSION_BYTE
        dhBytes.copyInto(out, o); o += DH_SIZE
        o = putU16(out, o, MLKEM.PublicKeySize)
        kemPkBytes.copyInto(out, o); o += MLKEM.PublicKeySize
        o = putU16(out, o, ctLen)
        kemCtBytes?.copyInto(out, o); o += ctLen
        o = putI32(out, o, pn)
        putI32(out, o, n)
        return out
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PQRatchetHeaderV2) return false
        return serialize().contentEquals(other.serialize())
    }

    override fun hashCode(): Int = serialize().contentHashCode()

    override fun toString(): String = "PQRatchetHeaderV2(pn=$pn, n=$n, kemCiphertext=${kemCtBytes != null})"

    companion object {
        const val VERSION_BYTE: Byte = 0x02
        internal const val DH_SIZE = 32

        private fun size(ctLen: Int) = 1 + DH_SIZE + 2 + MLKEM.PublicKeySize + 2 + ctLen + 4 + 4

        private fun putU16(out: ByteArray, o: Int, v: Int): Int {
            out[o] = (v shr 8).toByte(); out[o + 1] = v.toByte(); return o + 2
        }

        private fun putI32(out: ByteArray, o: Int, v: Int): Int {
            out[o] = (v shr 24).toByte(); out[o + 1] = (v shr 16).toByte()
            out[o + 2] = (v shr 8).toByte(); out[o + 3] = v.toByte(); return o + 4
        }

        private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

        private fun i32(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

        /**
         * Strictly parses a v2 header at the start of [bytes]; returns it and its length in bytes.
         *
         * @throws IllegalArgumentException on any deviation from the layout or an unacceptable KEM key.
         */
        fun parse(bytes: ByteArray): Pair<PQRatchetHeaderV2, Int> {
            require(bytes.size >= size(0)) { "Too short for a v2 ratchet header" }
            require(bytes[0] == VERSION_BYTE) { "Not a v2 ratchet header" }
            var o = 1
            val dh = bytes.copyOfRange(o, o + DH_SIZE); o += DH_SIZE
            require(u16(bytes, o) == MLKEM.PublicKeySize) { "Invalid ML-KEM public key length" }; o += 2
            val kemPk = bytes.copyOfRange(o, o + MLKEM.PublicKeySize); o += MLKEM.PublicKeySize
            val ctLen = u16(bytes, o); o += 2
            require(ctLen == 0 || ctLen == MLKEM.CiphertextSize) { "Invalid ML-KEM ciphertext length" }
            require(bytes.size >= size(ctLen)) { "Too short for a v2 ratchet header" }
            val ct = if (ctLen == 0) null else bytes.copyOfRange(o, o + ctLen)
            o += ctLen
            val pn = i32(bytes, o); o += 4
            val n = i32(bytes, o); o += 4
            // Validate the KEM key before anything can act on it: §7.2 modulus check, FIPS 203 only.
            MLKEM.parseFips203PublicKey(kemPk)
            return Pair(PQRatchetHeaderV2(dh, kemPk, ct, pn, n), o)
        }
    }
}
