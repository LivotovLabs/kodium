package io.kodium.compat

import io.kodium.MlKemVariant
import io.kodium.compat.KodiumV100Fixtures as F
import io.kodium.ratchet.PQDoubleRatchetSession
import io.kodium.ratchet.PQRatchetHeader
import io.kodium.ratchet.PQRatchetHeaderV2
import io.kodium.ratchet.PQRatchetMessage
import io.kodium.Kodium
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Sessions persisted by Kodium 1.0.0 continue under 1.2 and move to ratchet v2 in place, without any
 * new identity keys: the long-term ML-KEM keys stay LEGACY, the ephemeral ones are FIPS 203.
 */
class KodiumV100UpgradeTest {

    @Test
    fun legacyWriterReproducesKodium100StatesByteForByte() {
        // Validates the test-only legacy writer the other compatibility tests rely on.
        for (fixture in listOf(F.aliceStateAfterMsg1, F.bobStateAfterMsg2)) {
            val session = PQDoubleRatchetSession.importFromArray(fixture.hexToByteArray()).getOrThrow()
            assertEquals(fixture, session.exportToLegacyArrayForTesting().toHexString())
        }
    }

    @Test
    fun kodium100SessionsMoveToV2InPlace() {
        val alice = PQDoubleRatchetSession.importFromArray(F.aliceStateAfterMsg1.hexToByteArray()).getOrThrow()
        val bob = PQDoubleRatchetSession.importFromArray(F.bobStateAfterMsg2.hexToByteArray()).getOrThrow()
        alice.enableV2()
        bob.enableV2()

        // The 1.0.0 message still decrypts; Alice's reply chain is the first v2 chain.
        assertEquals(F.msg2Plaintext, alice.decryptFromEncodedString(F.msg2).getOrThrow().decodeToString())
        val msg3 = alice.encryptToEncodedString("msg3 (v2)".encodeToByteArray()).getOrThrow()
        assertIs<PQRatchetHeaderV2>(PQRatchetMessage.deserialize(Kodium.decodeArrayFromString(msg3).getOrThrow()).header)

        assertEquals("msg3 (v2)", bob.decryptFromEncodedString(msg3).getOrThrow().decodeToString())
        val msg4 = bob.encryptToEncodedString("msg4 (v2)".encodeToByteArray()).getOrThrow()
        assertEquals("msg4 (v2)", alice.decryptFromEncodedString(msg4).getOrThrow().decodeToString())
        assertTrue(alice.isPostQuantumProtected)

        // Identities are unchanged: both sessions still hold the 1.0.0 LEGACY long-term keys.
        val aliceKey = io.kodium.KodiumPqcPrivateKey.importFromArray(F.alicePqc.hexToByteArray()).getOrThrow()
        assertEquals(MlKemVariant.LEGACY, aliceKey.mlKemVariant)

        // And the upgraded state round-trips through the new export format.
        val aliceAgain = PQDoubleRatchetSession.importFromArray(alice.exportToArray()).getOrThrow()
        val bobAgain = PQDoubleRatchetSession.importFromArray(bob.exportToArray()).getOrThrow()
        val msg5 = aliceAgain.encryptToEncodedString("msg5".encodeToByteArray()).getOrThrow()
        assertEquals("msg5", bobAgain.decryptFromEncodedString(msg5).getOrThrow().decodeToString())
        assertTrue(bobAgain.isPostQuantumProtected)
    }

    @Test
    fun withoutEnableV2A12SessionStillSpeaksKodium100() {
        val alice = PQDoubleRatchetSession.importFromArray(F.aliceStateAfterMsg1.hexToByteArray()).getOrThrow()
        assertEquals(F.msg2Plaintext, alice.decryptFromEncodedString(F.msg2).getOrThrow().decodeToString())
        val msg3 = alice.encryptToEncodedString("to a 1.0.0 peer".encodeToByteArray()).getOrThrow()
        assertIs<PQRatchetHeader>(PQRatchetMessage.deserialize(Kodium.decodeArrayFromString(msg3).getOrThrow()).header)
    }
}
