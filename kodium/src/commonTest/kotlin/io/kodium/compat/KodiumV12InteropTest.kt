package io.kodium.compat

import io.kodium.compat.KodiumV12InteropFixtures as G
import io.kodium.ratchet.PQDoubleRatchetSession
import kotlin.test.Test
import kotlin.test.assertEquals

/** Kodium 1.2 receives a reply that the real Kodium 1.0.0 code sent to 1.2's own v1 messages. */
class KodiumV12InteropTest {

    @Test
    fun kodium12DecryptsTheReplyOfTheKodium100Code() {
        val alice = PQDoubleRatchetSession.importFromArray(G.aliceStateAfterMsg3b.hexToByteArray()).getOrThrow()
        assertEquals(G.msg4Plaintext, alice.decryptFromEncodedString(G.msg4).getOrThrow().decodeToString())
        // And keeps going.
        val msg5 = alice.encryptToEncodedString("msg5".encodeToByteArray()).getOrThrow()
        assertEquals(true, msg5.isNotEmpty())
    }
}
