package io.kodium

import io.kodium.core.nacl
import java.math.BigInteger
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A signature whose R is the identity point. It satisfies TweetNaCl's verification equation, because
 * S = h·a makes [S]B − [h]A the identity, so lax verification accepts it. Strict verification must not.
 */
class StrictSignatureJvmTest {

    private val l = BigInteger.ONE.shiftLeft(252).add(BigInteger("27742317777372353535851937790883648493"))

    private fun littleEndian(bytes: ByteArray) = BigInteger(1, bytes.reversedArray())

    private fun toLittleEndian32(v: BigInteger): ByteArray {
        val be = v.toByteArray() // big-endian, possibly with a leading zero byte
        val out = ByteArray(32)
        for (i in 0 until minOf(32, be.size)) out[i] = be[be.size - 1 - i]
        return out
    }

    @Test
    fun identityRWithMatchingSIsRejected() {
        val seed = ByteArray(32) { it.toByte() }
        val (pk, _) = nacl.Sign.keyPairFromSeed(seed)
        val h = MessageDigest.getInstance("SHA-512").digest(seed)
        val a = h.copyOfRange(0, 32).also {
            it[0] = (it[0].toInt() and 248).toByte()
            it[31] = ((it[31].toInt() and 127) or 64).toByte()
        }
        val r = ByteArray(32).also { it[0] = 1 } // the identity point
        for (message in listOf("pay alice", "pay mallory")) {
            val m = message.encodeToByteArray()
            val k = littleEndian(MessageDigest.getInstance("SHA-512").digest(r + pk + m)).mod(l)
            val s = k.multiply(littleEndian(a)).mod(l)
            val signature = r + toLittleEndian32(s)
            assertFalse(nacl.Sign.verifyDetached(signature, m, pk), message)
        }
        // The same key still verifies its honest signatures.
        val (_, fullSk) = nacl.Sign.keyPairFromSeed(seed)
        val honest = nacl.Sign.signDetached("pay alice".encodeToByteArray(), fullSk)
        assertTrue(nacl.Sign.verifyDetached(honest, "pay alice".encodeToByteArray(), pk))
    }
}
