package io.kodium.ratchet

import io.kodium.Kodium
import io.kodium.KodiumPqcPrivateKey
import io.kodium.KodiumPrivateKey
import io.kodium.KodiumPublicKey
import io.kodium.MlKemVariant
import io.kodium.core.MLKEM
import io.kodium.core.encodeToBase64WithChecksum
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Ratchet v2 (ephemeral ML-KEM), the in-place upgrade from v1, and the rules every decrypt now follows:
 * transactional state, bounded gaps, sticky negotiation. Long-term keys are LEGACY, as in Keylane today.
 */
class PQRatchetV2Test {

    private class Pair2(
        val alice: PQDoubleRatchetSession,
        val bob: PQDoubleRatchetSession,
        val aliceKey: KodiumPqcPrivateKey,
        val bobKey: KodiumPqcPrivateKey
    )

    private fun pair(version: PQRatchetVersion, responderVersion: PQRatchetVersion = version): Pair2 {
        val aliceId = Kodium.generateKeyPair()
        val alicePqc = Kodium.pqc.generateKeyPair(MlKemVariant.LEGACY)
        val bobId = Kodium.generateKeyPair()
        val bobPqc = Kodium.pqc.generateKeyPair(MlKemVariant.LEGACY)
        val bundle = PQXDH.PublicBundle(bobId.getPublicKey(), bobPqc.getPublicKey())
        val init = PQXDH.calculateSecretAsInitiator(aliceId, alicePqc, bundle)
        val bobSecret = PQXDH.calculateSecretAsResponder(bobId, bobPqc, init.encapsulationPayload)
        return Pair2(
            PQDoubleRatchetSession.initializeAsInitiator(init.masterSecret, bobPqc.getPublicKey(), alicePqc, version = version),
            PQDoubleRatchetSession.initializeAsResponder(bobSecret, bobPqc, alicePqc.getPublicKey(), version = responderVersion),
            alicePqc, bobPqc
        )
    }

    private fun PQDoubleRatchetSession.send(text: String): String =
        encryptToEncodedString(text.encodeToByteArray()).getOrThrow()

    private fun PQDoubleRatchetSession.receive(wire: String): String =
        decryptFromEncodedString(wire).getOrThrow().decodeToString()

    private fun header(wire: String) = PQRatchetMessage.deserialize(Kodium.decodeArrayFromString(wire).getOrThrow()).header

    /** [wire] must fail and leave [session] byte-for-byte unchanged. */
    private fun assertRejectedWithoutChange(session: PQDoubleRatchetSession, wire: String, what: String) {
        val before = session.exportToArray()
        assertTrue(session.decryptFromEncodedString(wire).isFailure, what)
        assertContentEquals(before, session.exportToArray(), "state changed by: $what")
    }

    private fun tampered(wire: String, index: Int): String {
        val bytes = Kodium.decodeArrayFromString(wire).getOrThrow()
        bytes[index] = (bytes[index].toInt() xor 0x01).toByte()
        return bytes.encodeToBase64WithChecksum()
    }

    private fun ByteArray.containsRun(needle: ByteArray): Boolean {
        outer@ for (i in 0..(size - needle.size)) {
            for (j in needle.indices) if (this[i + j] != needle[j]) continue@outer
            return true
        }
        return false
    }

    // --- Fresh v2 sessions ---

    @Test
    fun freshV2SessionsBecomePostQuantumOnTheFirstReply() {
        val p = pair(PQRatchetVersion.V2)
        val a1 = p.alice.send("a1")
        val h1 = assertIs<PQRatchetHeaderV2>(header(a1))
        assertNull(h1.kemCiphertext, "the initiator has no ephemeral key of Bob's yet")
        assertFalse(p.alice.isPostQuantumProtected)

        assertEquals("a1", p.bob.receive(a1))
        assertTrue(p.bob.hasPeerSentV2)
        // Bob's new sending chain already holds a KEM secret, but his receiving chain does not.
        assertFalse(p.bob.isPostQuantumProtected)

        val b1 = p.bob.send("b1")
        val h2 = assertIs<PQRatchetHeaderV2>(header(b1))
        assertNotNull(h2.kemCiphertext)
        assertEquals(1 + 32 + 2 + MLKEM.PublicKeySize + 2 + MLKEM.CiphertextSize + 8, h2.serialize().size)
        assertEquals("b1", p.alice.receive(b1))
        assertTrue(p.alice.isPostQuantumProtected)

        // Every DH step brings a fresh KEM key.
        val seen = mutableSetOf(h1.kemPublicKey.toHexString(), h2.kemPublicKey.toHexString())
        for (round in 0 until 4) {
            val a = p.alice.send("a$round")
            val ha = assertIs<PQRatchetHeaderV2>(header(a))
            assertNotNull(ha.kemCiphertext)
            assertTrue(seen.add(ha.kemPublicKey.toHexString()))
            assertEquals("a$round", p.bob.receive(a))
            assertTrue(p.bob.isPostQuantumProtected, "Bob decapsulated Alice's ciphertext")
            val b = p.bob.send("b$round")
            assertTrue(seen.add(assertIs<PQRatchetHeaderV2>(header(b)).kemPublicKey.toHexString()))
            assertEquals("b$round", p.alice.receive(b))
        }
    }

    @Test
    fun noLongTermSecretOutsideTheExportHead() {
        // Audit A7: the own long-term classical secret may appear only in the leading own-key block.
        for (version in PQRatchetVersion.entries) {
            val p = pair(version)
            val export = p.bob.exportToArray()
            val head = p.bobKey.exportToArray()
            assertContentEquals(head, export.copyOfRange(0, head.size), "$version head")
            val body = export.copyOfRange(head.size, export.size)
            assertFalse(body.containsRun(p.bobKey.classicalSecretKey), "$version responder export holds the own key")

            val restored = PQDoubleRatchetSession.importFromArray(export).getOrThrow()
            assertEquals("hi", restored.receive(p.alice.send("hi")))
        }
    }

    // --- In-place upgrade ---

    @Test
    fun upgradeWhenOnlyOneSideEnablesV2() {
        val p = pair(PQRatchetVersion.V1)
        assertEquals("a1", p.bob.receive(p.alice.send("a1")))
        val b1 = p.bob.send("b1")
        assertIs<PQRatchetHeader>(header(b1))

        p.alice.enableV2()
        assertEquals("b1", p.alice.receive(b1))
        assertEquals(2, p.alice.sendingVersion)

        val a2 = p.alice.send("a2")
        val h = assertIs<PQRatchetHeaderV2>(header(a2))
        assertNull(h.kemCiphertext, "Bob has sent no ephemeral key yet")
        assertFalse(p.bob.isV2Enabled)

        // Bob never called enableV2: the authenticated v2 message moves him, and his reply chain is
        // already v2 and encapsulates to Alice's ephemeral key.
        assertEquals("a2", p.bob.receive(a2))
        assertTrue(p.bob.isV2Enabled)
        assertEquals(2, p.bob.sendingVersion)
        assertFalse(p.bob.isPostQuantumProtected, "Bob has encapsulated but not yet decapsulated")
        val b2 = p.bob.send("b2")
        assertNotNull(assertIs<PQRatchetHeaderV2>(header(b2)).kemCiphertext)
        assertEquals("b2", p.alice.receive(b2))
        assertTrue(p.alice.isPostQuantumProtected)

        repeat(3) {
            assertEquals("x$it", p.bob.receive(p.alice.send("x$it")))
            assertTrue(p.bob.isPostQuantumProtected)
            assertEquals("y$it", p.alice.receive(p.bob.send("y$it")))
        }
    }

    @Test
    fun withoutEnableV2SessionsStayV1() {
        val p = pair(PQRatchetVersion.V1)
        repeat(3) {
            val a = p.alice.send("a$it")
            assertIs<PQRatchetHeader>(header(a))
            assertEquals("a$it", p.bob.receive(a))
            val b = p.bob.send("b$it")
            assertIs<PQRatchetHeader>(header(b))
            assertEquals("b$it", p.alice.receive(b))
        }
        assertFalse(p.alice.isPostQuantumProtected)
        assertEquals(1, p.bob.sendingVersion)
    }

    @Test
    fun lateV1MessagesStillDecryptButV1CannotRestartAfterV2() {
        val p = pair(PQRatchetVersion.V1)
        p.alice.enableV2()
        p.bob.enableV2()

        val a1 = p.alice.send("a1")
        val a1late = p.alice.send("a1 late")
        val aliceBeforeV2 = p.alice.exportToArray()
        assertEquals("a1", p.bob.receive(a1))

        val b1 = p.bob.send("b1")
        assertIs<PQRatchetHeaderV2>(header(b1))
        assertEquals("b1", p.alice.receive(b1))
        assertEquals("a2", p.bob.receive(p.alice.send("a2")))
        assertTrue(p.bob.hasPeerSentV2)

        // A real v1 message of the earlier chain: its key was kept, so it decrypts.
        assertIs<PQRatchetHeader>(header(a1late))
        assertEquals("a1 late", p.bob.receive(a1late))

        // A rolled-back Alice continuing her v1 chain cannot get anything past Bob.
        val oldAlice = PQDoubleRatchetSession.importFromArray(aliceBeforeV2).getOrThrow()
        assertRejectedWithoutChange(p.bob, oldAlice.send("downgrade"), "v1 after v2")

        assertEquals("b2", p.alice.receive(p.bob.send("b2")))
    }

    // --- Transactional decrypt (audit A2) ---

    @Test
    fun tamperedMessagesChangeNothing() {
        for (version in PQRatchetVersion.entries) {
            val p = pair(version)
            assertEquals("a1", p.bob.receive(p.alice.send("a1")))
            val newChain = p.bob.send("b1")      // starts a chain at Alice: a DH step
            val sameChain = p.bob.send("b2")
            val size = Kodium.decodeArrayFromString(newChain).getOrThrow().size
            val positions = if (version == PQRatchetVersion.V2) {
                listOf(0, 1, 20, 33, 34, 40, 1218, 1219, 1225, 2300, 2310, 2315, size - 40, size - 1)
            } else {
                listOf(0, 1, 31, 32, 40, 63, 64, 600, 1152, 1155, 1159, size - 40, size - 1)
            }
            for (i in positions) {
                assertRejectedWithoutChange(p.alice, tampered(newChain, i), "$version new chain byte $i")
                assertRejectedWithoutChange(p.alice, tampered(sameChain, i), "$version same chain byte $i")
            }
            assertRejectedWithoutChange(p.alice, "garbage", "$version garbage")
            assertEquals("b1", p.alice.receive(newChain))
            assertEquals("b2", p.alice.receive(sameChain))
        }
    }

    @Test
    fun replaysAndOldEpochsChangeNothing() {
        for (version in PQRatchetVersion.entries) {
            val p = pair(version)
            val a1 = p.alice.send("a1")
            assertEquals("a1", p.bob.receive(a1))
            val b1 = p.bob.send("b1")
            assertEquals("b1", p.alice.receive(b1))
            val a2 = p.alice.send("a2")
            assertEquals("a2", p.bob.receive(a2))

            assertRejectedWithoutChange(p.bob, a2, "$version same-chain replay")
            assertRejectedWithoutChange(p.bob, a1, "$version old-epoch replay")
            assertRejectedWithoutChange(p.alice, b1, "$version replay at Alice")

            assertEquals("b2", p.alice.receive(p.bob.send("b2")))
            assertEquals("a3", p.bob.receive(p.alice.send("a3")))
        }
    }

    @Test
    fun wrongAssociatedDataChangesNothing() {
        for (version in PQRatchetVersion.entries) {
            val p = pair(version)
            val ad = "conversation-1".encodeToByteArray()
            val m = p.alice.encrypt("x".encodeToByteArray(), ad).getOrThrow()
            val before = p.bob.exportToArray()
            assertTrue(p.bob.decrypt(m, "conversation-2".encodeToByteArray()).isFailure)
            assertContentEquals(before, p.bob.exportToArray())
            assertEquals("x", p.bob.decrypt(m, ad).getOrThrow().decodeToString())
        }
    }

    // --- Ordering ---

    @Test
    fun outOfOrderAcrossKemSteps() {
        for (version in PQRatchetVersion.entries) {
            val p = pair(version)
            val a1 = p.alice.send("a1")
            val a2 = p.alice.send("a2")
            val a3 = p.alice.send("a3")
            assertEquals("a3", p.bob.receive(a3))

            val b1 = p.bob.send("b1")
            val b1x = p.bob.send("b1x")
            assertEquals("b1", p.alice.receive(b1))
            val a4 = p.alice.send("a4")
            assertEquals("a4", p.bob.receive(a4))       // Bob's second DH step
            val b2 = p.bob.send("b2")
            assertEquals("b2", p.alice.receive(b2))     // Alice's second DH step
            val a5 = p.alice.send("a5")
            assertEquals("a5", p.bob.receive(a5))

            // Stragglers from two and three KEM steps back.
            assertEquals("a2", p.bob.receive(a2))
            assertEquals("a1", p.bob.receive(a1))
            assertEquals("b1x", p.alice.receive(b1x))
            if (version == PQRatchetVersion.V2) {
                assertTrue(p.alice.isPostQuantumProtected)
                assertTrue(p.bob.isPostQuantumProtected)
            }
            assertEquals("b3", p.alice.receive(p.bob.send("b3")))
        }
    }

    @Test
    fun v1HeadersThatStartWithTheV2ByteParseAsV1() {
        // About one v1 chain in 256 starts with 0x02. Such a message must never be read as v2.
        val dh = KodiumPublicKey(ByteArray(32) { (it + 1).toByte() }.also { it[0] = PQRatchetHeaderV2.VERSION_BYTE }, ByteArray(32) { 7 })
        val header = PQRatchetHeader(dh, ByteArray(MLKEM.CiphertextSize) { it.toByte() }, 3, 7)
        val bytes = PQRatchetMessage(header, ByteArray(80) { 1 }).serialize()
        val parsed = PQRatchetMessage.deserialize(bytes)
        assertEquals(header, assertIs<PQRatchetHeader>(parsed.header))
        assertContentEquals(bytes, parsed.serialize())
    }

    @Test
    fun v1SessionsWhoseFirstByteIsTheV2ByteStillWork() {
        // A ratchet key whose X25519 public key starts with 0x02 (SHA-256 of
        // "kodium-test-ratchet-key-0x02-96"), so the first v1 message starts with the v2 version byte.
        val ratchetKey = KodiumPrivateKey.fromRaw("575fdf807122352ad7d911c9bd15fa94a551202431a05d45ea4a674d9860aa0d".hexToByteArray())
        assertEquals(PQRatchetHeaderV2.VERSION_BYTE, ratchetKey.getPublicKey().encryptionKey[0])

        val aliceId = Kodium.generateKeyPair()
        val alicePqc = Kodium.pqc.generateKeyPair(MlKemVariant.LEGACY)
        val bobId = Kodium.generateKeyPair()
        val bobPqc = Kodium.pqc.generateKeyPair(MlKemVariant.LEGACY)
        val init = PQXDH.calculateSecretAsInitiator(aliceId, alicePqc, PQXDH.PublicBundle(bobId.getPublicKey(), bobPqc.getPublicKey()))
        val alice = PQDoubleRatchetSession.initializeAsInitiatorWithRatchetKeyForTesting(
            init.masterSecret, bobPqc.getPublicKey(), alicePqc, ratchetKey
        )
        val bob = PQDoubleRatchetSession.initializeAsResponder(
            PQXDH.calculateSecretAsResponder(bobId, bobPqc, init.encapsulationPayload), bobPqc, alicePqc.getPublicKey()
        )
        bob.enableV2()

        val first = alice.send("first")
        assertEquals(PQRatchetHeaderV2.VERSION_BYTE, Kodium.decodeArrayFromString(first).getOrThrow()[0])
        assertIs<PQRatchetHeader>(header(first))
        assertEquals("first", bob.receive(first))
        assertEquals("second", bob.receive(alice.send("second")))
        assertEquals("reply", alice.receive(bob.send("reply")))
    }

    // --- Validation before state change ---

    @Test
    fun legacyAndMalformedKemKeysAreRejectedBeforeAnyStateChange() {
        val p = pair(PQRatchetVersion.V2)
        val wire = p.alice.send("a1")
        val bytes = Kodium.decodeArrayFromString(wire).getOrThrow()
        val kemOffset = 1 + 32 + 2

        val (legacyPk, _) = MLKEM.keyPair(MlKemVariant.LEGACY)
        val withLegacy = bytes.copyOf().also { legacyPk.copyInto(it, kemOffset) }
        val withBadModulus = bytes.copyOf().also { it.fill(0xFF.toByte(), kemOffset, kemOffset + 3) }
        val withBadLength = bytes.copyOf().also { it[kemOffset - 1] = (it[kemOffset - 1] + 1).toByte() }
        val ctLenOffset = kemOffset + MLKEM.PublicKeySize
        val withBadCtLength = bytes.copyOf().also { it[ctLenOffset + 1] = 5 }

        for ((name, candidate) in listOf(
            "LEGACY KEM key" to withLegacy,
            "modulus" to withBadModulus,
            "KEM key length" to withBadLength,
            "ciphertext length" to withBadCtLength
        )) {
            assertTrue(runCatching { PQRatchetHeaderV2.parse(candidate) }.isFailure, name)
            assertRejectedWithoutChange(p.bob, candidate.encodeToBase64WithChecksum(), name)
        }
        assertEquals("a1", p.bob.receive(wire))
    }

    // --- Gaps (audit A4) ---

    @Test
    fun aHugeGapBeforeANewChainDoesNotWedgeTheSession() {
        for (version in PQRatchetVersion.entries) {
            val p = pair(version)
            assertEquals("a1", p.bob.receive(p.alice.send("a1")))
            assertEquals("b1", p.alice.receive(p.bob.send("b1")))
            val lost = (0 until 1500).map { p.bob.send("lost $it") }   // never delivered
            assertEquals("a2", p.bob.receive(p.alice.send("a2")))
            assertEquals("b2", p.alice.receive(p.bob.send("b2")))       // pn = 1501: used to throw forever
            assertEquals("lost 10", p.alice.receive(lost[10]))           // within the 1000 kept keys
            assertRejectedWithoutChange(p.alice, lost[1400], "$version beyond MAX_SKIP")
            assertEquals("a3", p.bob.receive(p.alice.send("a3")))
        }
    }

    @Test
    fun aHugeGapWithinAChainFailsWithoutDamage() {
        val p = pair(PQRatchetVersion.V2)
        val messages = (0 until 1102).map { p.alice.send("m$it") }
        assertRejectedWithoutChange(p.bob, messages.last(), "gap > MAX_SKIP inside one chain")
        assertEquals("m0", p.bob.receive(messages[0]))
    }

    // --- Persistence and mismatches ---

    @Test
    fun v2StateSurvivesExportAndImport() {
        val p = pair(PQRatchetVersion.V1)
        p.alice.enableV2()
        assertEquals("a1", p.bob.receive(p.alice.send("a1")))
        val b1 = p.bob.send("b1")
        val b1late = p.bob.send("b1 late")
        assertEquals("b1", p.alice.receive(b1))
        assertEquals("a2", p.bob.receive(p.alice.send("a2")))
        assertEquals("b2", p.alice.receive(p.bob.send("b2")))

        val key = Kodium.generateHighEntropyKey()
        val alice = PQDoubleRatchetSession.importFromEncryptedString(p.alice.exportToEncryptedString(key).getOrThrow(), key).getOrThrow()
        val bob = PQDoubleRatchetSession.importFromArray(p.bob.exportToArray()).getOrThrow()
        assertContentEquals(p.alice.exportToArray(), alice.exportToArray())
        assertTrue(alice.isPostQuantumProtected && alice.hasPeerSentV2 && alice.isV2Enabled)
        assertEquals("b1 late", alice.receive(b1late))
        assertEquals("a3", bob.receive(alice.send("a3")))
        assertEquals("b3", alice.receive(bob.send("b3")))
    }

    @Test
    fun legacyLayoutWithSkippedKeysStillImports() {
        val p = pair(PQRatchetVersion.V1)
        val a1 = p.alice.send("a1")
        val a2 = p.alice.send("a2")
        assertEquals("a3", p.bob.receive(p.alice.send("a3")))
        val legacy = p.bob.exportToLegacyArrayForTesting()
        val bob = PQDoubleRatchetSession.importFromArray(legacy).getOrThrow()
        assertEquals("a1", bob.receive(a1))
        assertEquals("a2", bob.receive(a2))
        assertEquals("b1", p.alice.receive(bob.send("b1")))
    }

    @Test
    fun mismatchedStartingVersionsFailCleanly() {
        val p = pair(PQRatchetVersion.V2, responderVersion = PQRatchetVersion.V1)
        assertRejectedWithoutChange(p.bob, p.alice.send("a1"), "v2 initiator, v1 responder")
        val q = pair(PQRatchetVersion.V1, responderVersion = PQRatchetVersion.V2)
        assertRejectedWithoutChange(q.bob, q.alice.send("a1"), "v1 initiator, v2 responder")
    }

    @Test
    fun aV2ResponderCannotSendFirst() {
        val p = pair(PQRatchetVersion.V2)
        assertTrue(p.bob.encrypt("x".encodeToByteArray()).isFailure)
    }
}
