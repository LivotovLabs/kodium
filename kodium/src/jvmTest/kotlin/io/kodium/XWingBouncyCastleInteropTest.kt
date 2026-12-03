package io.kodium

import io.kodium.core.MLKEM
import io.kodium.core.NaClLowLevel
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator
import org.bouncycastle.pqc.crypto.xwing.XWingKeyGenerationParameters
import org.bouncycastle.pqc.crypto.xwing.XWingKeyPairGenerator
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters
import org.kotlincrypto.hash.sha3.SHA3_256
import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse

/**
 * X-Wing against BouncyCastle's independent implementation, with random keys in both directions.
 *
 * BouncyCastle 1.80 implements an X-Wing draft from before -05, whose combiner hashes the label
 * *first*: SHA3-256(label ‖ ss_M ‖ ss_X ‖ ct_X ‖ pk_X). Draft-11, which Kodium implements and whose
 * vectors `XWingTest` pins, puts the label last. So this test recomputes Kodium's component secrets and
 * checks that BouncyCastle's secret is the label-first combination of exactly those: the key layout,
 * the ciphertext layout, ML-KEM-768 and X25519 all agree; only the documented combiner order differs.
 */
class XWingBouncyCastleInteropTest {

    private val random = SecureRandom()
    private val label = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)

    private fun labelFirst(ssM: ByteArray, ssX: ByteArray, ctX: ByteArray, pkX: ByteArray) =
        SHA3_256().apply { update(label); update(ssM); update(ssX); update(ctX); update(pkX) }.digest()

    @Test
    fun bouncyCastleEncapsulatesToKodiumKeys() {
        repeat(100) {
            val sk = Kodium.xwing.generateKeyPair()
            val enc = XWingKEMGenerator(random).generateEncapsulated(XWingPublicKeyParameters(sk.publicKey.toByteArray()))
            val ct = enc.encapsulation
            val ctX = ct.copyOfRange(MLKEM.CiphertextSize, ct.size)
            val ssM = MLKEM.decapsulateFips203(ct.copyOfRange(0, MLKEM.CiphertextSize), sk.mlKemSecretKey)!!
            val ssX = ByteArray(32).also { NaClLowLevel.crypto_scalarmult_unchecked(it, sk.x25519SecretKey, ctX) }
            assertContentEquals(enc.secret, labelFirst(ssM, ssX, ctX, sk.publicKey.x25519Part))
            // ...and Kodium's own (draft-11) secret is the label-last one, so the two must differ.
            assertFalse(enc.secret.contentEquals(Kodium.xwing.decapsulate(sk, ct).getOrThrow()))
        }
    }

    @Test
    fun kodiumEncapsulatesToBouncyCastleKeys() {
        repeat(100) {
            val kp = XWingKeyPairGenerator().apply { init(XWingKeyGenerationParameters(random)) }.generateKeyPair()
            val pk = XWingPublicKey((kp.public as XWingPublicKeyParameters).encoded)
            val eseed = ByteArray(64).also { random.nextBytes(it) }
            val (_, ct) = XWingKem.encapsulate(pk, eseed)

            val (ssM, ctM) = MLKEM.encapsulateFips203(pk.mlKemPart, eseed.copyOfRange(0, 32))
            assertContentEquals(ctM, ct.copyOfRange(0, MLKEM.CiphertextSize))
            val ctX = ct.copyOfRange(MLKEM.CiphertextSize, ct.size)
            val ssX = ByteArray(32).also { NaClLowLevel.crypto_scalarmult_unchecked(it, eseed.copyOfRange(32, 64), pk.x25519Part) }
            val bcSecret = XWingKEMExtractor(kp.private as XWingPrivateKeyParameters).extractSecret(ct)
            assertContentEquals(bcSecret, labelFirst(ssM, ssX, ctX, pk.x25519Part))
        }
    }
}
