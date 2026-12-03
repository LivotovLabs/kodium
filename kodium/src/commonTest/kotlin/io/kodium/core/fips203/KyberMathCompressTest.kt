package io.kodium.core.fips203

import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The division-free Compress_d (KyberSlash fix) must give the same low d bits as the division it
 * replaced, for every value [KyberMath.montgomeryReduce] can return and every bit size in use.
 */
class KyberMathCompressTest {

    private val q = KyberConstants.Q

    @Test
    fun matchesFloorDivisionOverTheWholeMontgomeryRange() {
        for (d in listOf(1, 4, 5, 10, 11)) {
            val mask = (1 shl d) - 1
            for (u in -32768..(32768 + q)) {
                val expected = ((u shl d) + KyberConstants.Q_HALF).floorDiv(q) and mask
                assertEquals(expected, KyberMath.compressCoefficient(u, d) and mask, "u=$u d=$d")
            }
        }
    }

    @Test
    fun matchesTheOldTruncatingDivisionForNonNegativeInputs() {
        // The replaced code: ((2^d · u) + ⌊q/2⌋) / q, with Kotlin's truncating division.
        for (d in listOf(1, 4, 5, 10, 11)) {
            val mask = (1 shl d) - 1
            for (u in 0..(32768 + q)) {
                val old = (((1 shl d) * u) + KyberConstants.Q_HALF) / q
                assertEquals(old and mask, KyberMath.compressCoefficient(u, d) and mask, "u=$u d=$d")
            }
        }
    }

    @Test
    fun montgomeryReduceStaysInTheTestedRange() {
        // The range above is only exhaustive if montgomeryReduce never leaves it; spot-check the extremes.
        for (t in listOf(Int.MIN_VALUE, Int.MIN_VALUE + 1, -1, 0, 1, Int.MAX_VALUE - 1, Int.MAX_VALUE)) {
            val u = KyberMath.montgomeryReduce(t)
            kotlin.test.assertTrue(u in -32768..(32768 + q), "montgomeryReduce($t) = $u")
        }
    }
}
