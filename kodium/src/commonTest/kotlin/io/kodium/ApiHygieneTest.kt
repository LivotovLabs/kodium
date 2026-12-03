package io.kodium

import io.kodium.core.encodeToBase64WithChecksum
import io.kodium.core.nacl
import io.kodium.ratchet.PQDoubleRatchetSession
import io.kodium.ratchet.PQXDH
import io.kodium.ratchet.RatchetUtils
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** X25519 all-zero results (audit A6) and API hygiene (release plan §5.3). */
class ApiHygieneTest {

    private val lowOrderPoints = listOf(
        ByteArray(32),                         // u = 0
        ByteArray(32).also { it[0] = 1 },      // u = 1
    )

    @Test
    fun x25519RejectsLowOrderPoints() {
        val me = Kodium.generateKeyPair()
        for (point in lowOrderPoints) {
            assertFailsWith<IllegalStateException> { RatchetUtils.dh(me.secretKey, point) }

            val victim = KodiumPublicKey(point, me.getPublicKey().signingKey)
            assertTrue(Kodium.encrypt(me, victim, byteArrayOf(1)).isFailure)
            assertTrue(Kodium.decrypt(me, victim, ByteArray(64)).isFailure)
            assertEquals(null, nacl.Box.open(ByteArray(32), ByteArray(24), point, me.secretKey))

            val pqc = Kodium.pqc.generateKeyPair()
            val badPqc = KodiumPqcPublicKey(point, pqc.getPublicKey().classicalSignPublicKey, pqc.getPublicKey().pqcPublicKey)
            assertTrue(Kodium.pqc.encrypt(pqc, badPqc, byteArrayOf(1)).isFailure)
        }
        // Ordinary keys are unaffected.
        val other = Kodium.generateKeyPair()
        val box = Kodium.encrypt(me, other.getPublicKey(), byteArrayOf(7)).getOrThrow()
        assertContentEquals(byteArrayOf(7), Kodium.decrypt(other, me.getPublicKey(), box).getOrThrow())
    }

    @Test
    fun resultApisNeverThrowOnBadInput() {
        val key = Kodium.generateKeyPair()
        val pqc = Kodium.pqc.generateKeyPair()
        val junk = listOf("", "!!!", "QUJD", "not base64 at all ~~~")
        for (s in junk) {
            assertTrue(Kodium.decryptFromEncodedString(key, key.getPublicKey(), s).isFailure, s)
            assertTrue(Kodium.pqc.decryptFromEncodedString(pqc, pqc.getPublicKey(), s).isFailure, s)
            assertTrue(Kodium.decryptSymmetricFromEncodedString(ByteArray(32), s).isFailure, s)
            assertTrue(Kodium.decryptSymmetricFromEncodedString("pw", s, 1).isFailure, s)
            assertTrue(KodiumPrivateKey.importFromEncryptedString(s, ByteArray(32)).isFailure, s)
            assertTrue(KodiumPrivateKey.importFromEncryptedString(s, "pw", 1).isFailure, s)
            assertTrue(KodiumPqcPrivateKey.importFromEncryptedString(s, ByteArray(32)).isFailure, s)
            assertTrue(KodiumPqcPrivateKey.importFromEncryptedString(s, "pw", 1).isFailure, s)
            assertTrue(KodiumPublicKey.importFromEncodedString(s).isFailure, s)
            assertTrue(KodiumPqcPublicKey.importFromEncodedString(s).isFailure, s)
            assertTrue(PQDoubleRatchetSession.importFromEncryptedString(s, ByteArray(32)).isFailure, s)
            assertTrue(PQDoubleRatchetSession.importFromEncryptedString(s, "pw", 1).isFailure, s)
            assertTrue(XWingPublicKey.importFromEncodedString(s).isFailure, s)
            assertTrue(XWingPrivateKey.importFromEncryptedString(s, ByteArray(32)).isFailure, s)
            assertTrue(PQXDH.PublicBundle.importFromEncodedString(s).isFailure, s)
            assertTrue(PQXDH.PQInitiatorPayload.importFromEncodedString(s).isFailure, s)
        }
        // Wrong key sizes fail as Results too.
        val wrongSize = Kodium.decrypt(key, key.getPublicKey(), ByteArray(80))
        assertTrue(wrongSize.isFailure)
        assertTrue(Kodium.decryptSymmetric(ByteArray(5), ByteArray(80)).isFailure)
        assertTrue(KodiumPqcPrivateKey.importFromArray(ByteArray(100)).isFailure)
    }

    @Test
    fun base64ErrorsDoNotEchoInput() {
        val secretLooking = "c2VjcmV0"
        val error = Kodium.decodeArrayFromString(secretLooking).exceptionOrNull()
        assertFalse(error?.message.orEmpty().contains(secretLooking))
    }

    @Test
    fun sharedSecretIsNeverPrinted() {
        val alice = Kodium.generateKeyPair()
        val bob = Kodium.generateKeyPair()
        val bobPqc = Kodium.pqc.generateKeyPair()
        val secret = PQXDH.calculateSecretAsInitiator(
            alice, Kodium.pqc.generateKeyPair(), PQXDH.PublicBundle(bob.getPublicKey(), bobPqc.getPublicKey())
        )
        val text = secret.toString()
        assertFalse(text.contains(secret.masterSecret.toHexString()))
        assertFalse(text.contains(secret.masterSecret.contentToString()))
        assertFalse(alice.toString().contains(alice.secretKey.toHexString()))
        assertFalse(bobPqc.toString().contains(bobPqc.classicalSecretKey.toHexString()))
    }

    @Test
    fun keyConstructorsCopyCallerArrays() {
        val enc = Kodium.generateKeyPair().getPublicKey().encryptionKey
        val sign = Kodium.generateKeyPair().getPublicKey().signingKey
        val key = KodiumPublicKey(enc, sign)
        val before = key.exportToEncodedString()
        enc.fill(0); sign.fill(0)
        assertEquals(before, key.exportToEncodedString())

        val raw = Kodium.generateKeyPair().secretKey.copyOf()
        val sk = KodiumPrivateKey.fromRaw(raw)
        val rawCopy = raw.copyOf()
        raw.fill(0)
        assertContentEquals(rawCopy, sk.secretKey)

        val pq = Kodium.pqc.generateKeyPair().getPublicKey()
        val c = pq.classicalPublicKey.copyOf(); val s = pq.classicalSignPublicKey.copyOf(); val p = pq.pqcPublicKey.copyOf()
        val pk = KodiumPqcPublicKey(c, s, p)
        p.fill(0)
        assertEquals(pq, pk)

        val material = Kodium.pqc.generateKeyPair().exportToArray()
        val pqSk = KodiumPqcPrivateKey.importFromArray(material).getOrThrow()
        val expected = material.copyOf()
        material.fill(0)
        assertContentEquals(expected, pqSk.exportToArray())
    }

    @Test
    fun hybridPublicKeysAreValidatedAtConstruction() {
        val pq = Kodium.pqc.generateKeyPair().getPublicKey()
        assertFailsWith<IllegalArgumentException> { KodiumPqcPublicKey(pq.classicalPublicKey, pq.classicalSignPublicKey, ByteArray(10)) }
        val badModulus = pq.pqcPublicKey.copyOf().also { it.fill(0xFF.toByte(), 0, 3) }
        assertFailsWith<IllegalArgumentException> { KodiumPqcPublicKey(pq.classicalPublicKey, pq.classicalSignPublicKey, badModulus) }
        assertTrue(KodiumPqcPublicKey.importFromEncodedString((pq.classicalPublicKey + pq.classicalSignPublicKey + badModulus).encodeToBase64WithChecksum()).isFailure)
        assertTrue(KodiumPqcPublicKey.importFromEncodedString((pq.exportToEncodedString())).isSuccess)
        assertFailsWith<IllegalArgumentException> { KodiumPublicKey(ByteArray(31), ByteArray(32)) }

        // The variant getter never throws, and requireVariant enforces FIPS 203 where needed.
        assertEquals(MlKemVariant.FIPS_203, pq.mlKemVariant)
        assertEquals(pq, pq.requireVariant(MlKemVariant.FIPS_203))
        val legacy = Kodium.pqc.generateKeyPair(MlKemVariant.LEGACY).getPublicKey()
        assertEquals(MlKemVariant.LEGACY, legacy.mlKemVariant)
        assertFailsWith<IllegalArgumentException> { legacy.requireVariant(MlKemVariant.FIPS_203) }
    }
}
