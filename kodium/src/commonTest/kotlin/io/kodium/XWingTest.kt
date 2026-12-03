package io.kodium

import io.kodium.core.MLKEM
import io.kodium.core.nacl
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class XWingTest {

    @Test
    fun draft11VectorsKeyGenEncapsDecaps() {
        for ((i, v) in XWingVectors.all.withIndex()) {
            val sk = XWingPrivateKey.fromSeed(v.seed.hexToByteArray())
            assertEquals(v.pk, sk.publicKey.toByteArray().toHexString(), "pk #$i")

            val (ss, ct) = XWingKem.encapsulate(sk.publicKey, v.eseed.hexToByteArray())
            assertEquals(v.ct, ct.toHexString(), "ct #$i")
            assertEquals(v.ss, ss.toHexString(), "ss (encaps) #$i")

            assertEquals(v.ss, Kodium.xwing.decapsulate(sk, v.ct.hexToByteArray()).getOrThrow().toHexString(), "ss (decaps) #$i")
        }
    }

    @Test
    fun randomKeysAgree() {
        repeat(5) {
            val sk = Kodium.xwing.generateKeyPair()
            val pk = XWingPublicKey.importFromEncodedString(sk.publicKey.exportToEncodedString()).getOrThrow()
            val (ss, ct) = Kodium.xwing.encapsulate(pk).getOrThrow()
            assertEquals(Kodium.xwing.CiphertextSize, ct.size)
            assertContentEquals(ss, Kodium.xwing.decapsulate(sk, ct).getOrThrow())
            assertEquals(sk, XWingPrivateKey.importFromArray(sk.exportToArray()).getOrThrow())
        }
    }

    @Test
    fun wrongCiphertextGivesDifferentSecretNotError() {
        val sk = Kodium.xwing.generateKeyPair()
        val (ss, ct) = Kodium.xwing.encapsulate(sk.publicKey).getOrThrow()
        ct[5] = (ct[5].toInt() xor 1).toByte()
        val other = Kodium.xwing.decapsulate(sk, ct).getOrThrow()
        assertFalse(ss.contentEquals(other))
        assertTrue(Kodium.xwing.decapsulate(sk, ct.copyOf(100)).isFailure)
    }

    @Test
    fun publicKeyValidation() {
        val good = Kodium.xwing.generateKeyPair().publicKey.toByteArray()
        assertTrue(XWingPublicKey.importFromArray(good.copyOf(good.size - 1)).isFailure)
        assertTrue(XWingPublicKey.importFromArray(good + byteArrayOf(0)).isFailure)

        // ML-KEM half failing the FIPS 203 §7.2 modulus check (coefficient 0xFFF ≥ q).
        val badModulus = good.copyOf().also { it.fill(0xFF.toByte(), 0, 3) }
        assertTrue(XWingPublicKey.importFromArray(badModulus).isFailure)

        // A Kodium 1.0.0 (LEGACY) ML-KEM key is refused even though it is well-formed.
        val (legacyPk, _) = MLKEM.keyPair(MlKemVariant.LEGACY)
        assertTrue(XWingPublicKey.importFromArray(legacyPk + good.copyOfRange(MLKEM.PublicKeySize, good.size)).isFailure)
    }

    @Test
    fun sealOpenRoundTripAndBindings() {
        val sk = Kodium.xwing.generateKeyPair()
        val context = "Kodium test sealed header".encodeToByteArray()
        val ad = "recipient=bob/device=1".encodeToByteArray()
        val plaintext = "the header".encodeToByteArray()

        val sealed = Kodium.xwing.seal(sk.publicKey, context, plaintext, ad).getOrThrow()
        assertEquals(1 + Kodium.xwing.CiphertextSize + nacl.SecretBox.MacSize + plaintext.size, sealed.size)
        assertContentEquals(plaintext, Kodium.xwing.open(sk, context, sealed, ad).getOrThrow())

        // Every input is bound.
        assertTrue(Kodium.xwing.open(sk, "other context".encodeToByteArray(), sealed, ad).isFailure)
        assertTrue(Kodium.xwing.open(sk, context, sealed, ByteArray(0)).isFailure)
        assertTrue(Kodium.xwing.open(Kodium.xwing.generateKeyPair(), context, sealed, ad).isFailure)
        for (index in listOf(0, 1, 500, 1100, 1120, 1125, sealed.size - 1)) {
            val tampered = sealed.copyOf().also { it[index] = (it[index].toInt() xor 0x40).toByte() }
            assertTrue(Kodium.xwing.open(sk, context, tampered, ad).isFailure, "byte $index")
        }
        assertTrue(Kodium.xwing.open(sk, context, sealed.copyOf(40), ad).isFailure)
    }

    @Test
    fun contextIsMandatory() {
        val sk = Kodium.xwing.generateKeyPair()
        assertTrue(Kodium.xwing.seal(sk.publicKey, ByteArray(0), byteArrayOf(1)).isFailure)
        assertFailsWith<IllegalArgumentException> { XWingKem.seal(sk.publicKey, ByteArray(0), byteArrayOf(1), ByteArray(0)) }
    }

    @Test
    fun sealsAreRandomized() {
        val sk = Kodium.xwing.generateKeyPair()
        val c = "ctx".encodeToByteArray()
        val a = Kodium.xwing.seal(sk.publicKey, c, byteArrayOf(1, 2, 3)).getOrThrow()
        val b = Kodium.xwing.seal(sk.publicKey, c, byteArrayOf(1, 2, 3)).getOrThrow()
        assertFalse(a.contentEquals(b))
    }

    @Test
    fun privateKeyNeverPrintsSecrets() {
        val sk = Kodium.xwing.generateKeyPair()
        assertFalse(sk.toString().contains(sk.exportToArray().toHexString()))
    }
}
