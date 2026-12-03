package io.kodium

import io.kodium.core.NaClLowLevel
import io.kodium.core.encodeToBase64WithChecksum
import io.kodium.core.nacl
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Strict Ed25519 verification and key import (audit A5). */
class StrictSignatureTest {

    // RFC 8032 §7.1, TEST 1–3: secret key, public key, message, signature.
    private val rfc8032 = listOf(
        listOf(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ),
        listOf(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        ),
        listOf(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        )
    )

    // The group order L, little-endian.
    private val orderL = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010".hexToByteArray()

    private fun addLittleEndian(a: ByteArray, b: ByteArray): ByteArray {
        val out = ByteArray(32)
        var carry = 0
        for (i in 0 until 32) {
            val s = (a[i].toInt() and 0xff) + (b[i].toInt() and 0xff) + carry
            out[i] = s.toByte()
            carry = s shr 8
        }
        return out
    }

    @Test
    fun rfc8032VectorsSignAndVerify() {
        for ((i, v) in rfc8032.withIndex()) {
            val (sk, pk, msg, sig) = v
            val (derivedPk, fullSk) = nacl.Sign.keyPairFromSeed(sk.hexToByteArray())
            assertEquals(pk, derivedPk.toHexString(), "pk #$i")
            assertEquals(sig, nacl.Sign.signDetached(msg.hexToByteArray(), fullSk).toHexString(), "sig #$i")
            assertTrue(nacl.Sign.verifyDetached(sig.hexToByteArray(), msg.hexToByteArray(), pk.hexToByteArray()), "verify #$i")
            assertTrue(nacl.Sign.isValidPublicKey(pk.hexToByteArray()))
        }
    }

    @Test
    fun malleableSignatureWithSPlusLIsRejected() {
        val (_, pk, msg, sig) = rfc8032[1]
        val s = sig.hexToByteArray()
        val sPlusL = addLittleEndian(s.copyOfRange(32, 64), orderL)
        val mauled = s.copyOfRange(0, 32) + sPlusL
        // TweetNaCl accepted this second form of the same signature.
        assertFalse(nacl.Sign.verifyDetached(mauled, msg.hexToByteArray(), pk.hexToByteArray()))
    }

    @Test
    fun identityKeyWithFixedSignatureNoLongerVerifiesEverything() {
        // A = identity, R = identity, S = 0: [S]B = R + [h]A holds for every message.
        val identity = ByteArray(32).also { it[0] = 1 }
        val signature = identity + ByteArray(32)
        for (msg in listOf("anything", "else", "")) {
            assertFalse(nacl.Sign.verifyDetached(signature, msg.encodeToByteArray(), identity), msg)
        }
    }

    @Test
    fun smallOrderAndNonCanonicalKeysAreInvalid() {
        val p = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f".hexToByteArray() // 2^255 - 19
        val smallOrder = listOf(
            ByteArray(32).also { it[0] = 1 },                                // identity (order 1)
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f".hexToByteArray(), // y = -1 (order 2)
            ByteArray(32),                                                   // y = 0 (order 4)
            ByteArray(32).also { it[31] = 0x80.toByte() },                   // y = 0, other x (order 4)
        )
        for ((i, key) in smallOrder.withIndex()) {
            assertFalse(nacl.Sign.isValidPublicKey(key), "small order #$i")
        }
        // y = p and y = p + 1 encode the order-4 and identity points non-canonically.
        assertFalse(nacl.Sign.isValidPublicKey(p))
        assertFalse(nacl.Sign.isValidPublicKey(p.copyOf().also { it[0] = 0xee.toByte() }))

        // Any y = p + k (k < 19) that decodes is a non-canonical encoding of the point with y = k.
        for (k in 2 until 19) {
            val nonCanonical = p.copyOf().also { it[0] = (0xed + k).toByte() }
            assertFalse(nacl.Sign.isValidPublicKey(nonCanonical), "y = p + $k")
        }

        assertFalse(nacl.Sign.isValidPublicKey(ByteArray(31)))
        assertTrue(nacl.Sign.isValidPublicKey(Kodium.generateKeyPair().getPublicKey().signingKey))
    }

    @Test
    fun keyImportRejectsUnusableSigningKeys() {
        val good = Kodium.generateKeyPair().getPublicKey()
        val identity = ByteArray(32).also { it[0] = 1 }
        val bad = (good.encryptionKey + identity).encodeToBase64WithChecksum()
        assertTrue(KodiumPublicKey.importFromEncodedString(bad).isFailure)
        assertTrue(KodiumPublicKey.importFromEncodedString(good.exportToEncodedString()).isSuccess)
        assertFalse(KodiumPublicKey(good.encryptionKey, identity).hasValidSigningKey)

        val pqc = Kodium.pqc.generateKeyPair().getPublicKey()
        val badPqc = (pqc.classicalPublicKey + identity + pqc.pqcPublicKey).encodeToBase64WithChecksum()
        assertTrue(KodiumPqcPublicKey.importFromEncodedString(badPqc).isFailure)
        assertTrue(KodiumPqcPublicKey.importFromEncodedString(pqc.exportToEncodedString()).isSuccess)
    }

    @Test
    fun lowLevelOpenStillReturnsTheMessage() {
        val pk = ByteArray(32)
        val sk = ByteArray(64)
        NaClLowLevel.crypto_sign_keypair(pk, sk)
        val message = "hello".encodeToByteArray()
        val sm = ByteArray(64 + message.size)
        NaClLowLevel.crypto_sign(sm, message, message.size.toULong(), sk)
        val m = ByteArray(sm.size)
        assertEquals(0, NaClLowLevel.crypto_sign_open(m, sm, sm.size.toULong(), pk))
        assertContentEquals(message, m.copyOfRange(0, message.size))
    }
}
