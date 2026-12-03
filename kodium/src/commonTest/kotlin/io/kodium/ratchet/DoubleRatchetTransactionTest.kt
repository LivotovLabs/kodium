package io.kodium.ratchet

import io.kodium.Kodium
import io.kodium.KodiumPrivateKey
import io.kodium.core.encodeToBase64WithChecksum
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The classical Double Ratchet: transactional decrypt (audit A2) and bounded gaps (audit A4). */
class DoubleRatchetTransactionTest {

    private fun pair(): Pair<DoubleRatchetSession, DoubleRatchetSession> {
        val secret = Kodium.generateHighEntropyKey()
        val bobRatchet = KodiumPrivateKey.generate()
        return Pair(
            DoubleRatchetSession.initializeAsInitiator(secret, bobRatchet.getPublicKey()),
            DoubleRatchetSession.initializeAsResponder(secret, bobRatchet)
        )
    }

    private fun DoubleRatchetSession.send(t: String) = encryptToEncodedString(t.encodeToByteArray()).getOrThrow()
    private fun DoubleRatchetSession.receive(w: String) = decryptFromEncodedString(w).getOrThrow().decodeToString()

    private fun assertRejectedWithoutChange(s: DoubleRatchetSession, wire: String, what: String) {
        val before = s.exportToArray()
        assertTrue(s.decryptFromEncodedString(wire).isFailure, what)
        assertContentEquals(before, s.exportToArray(), "state changed by: $what")
    }

    @Test
    fun corruptedHeadersAndReplaysChangeNothing() {
        val (alice, bob) = pair()
        val a1 = alice.send("a1")
        assertEquals("a1", bob.receive(a1))
        val b1 = bob.send("b1")
        for (i in listOf(0, 31, 32, 63, 64, 70)) {
            val bytes = Kodium.decodeArrayFromString(b1).getOrThrow()
            bytes[i] = (bytes[i].toInt() xor 1).toByte()
            assertRejectedWithoutChange(alice, bytes.encodeToBase64WithChecksum(), "byte $i")
        }
        assertEquals("b1", alice.receive(b1))
        assertRejectedWithoutChange(alice, b1, "replay")
        assertRejectedWithoutChange(bob, a1, "old epoch")
        assertEquals("a2", bob.receive(alice.send("a2")))
        assertEquals("b2", alice.receive(bob.send("b2")))
    }

    @Test
    fun hugeGapBeforeANewChainDoesNotWedge() {
        val (alice, bob) = pair()
        assertEquals("a1", bob.receive(alice.send("a1")))
        assertEquals("b1", alice.receive(bob.send("b1")))
        repeat(1500) { bob.send("lost") }
        assertEquals("a2", bob.receive(alice.send("a2")))
        assertEquals("b2", alice.receive(bob.send("b2")))
    }
}
