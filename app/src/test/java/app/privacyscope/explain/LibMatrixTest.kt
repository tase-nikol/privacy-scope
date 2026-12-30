package app.privacyscope.explain

import org.junit.Assert.assertEquals
import org.junit.Test

class LibMatrixTest {
    @Test
    fun chromiumOnlyMeasuredVersionsDecide() {
        assertEquals(Outcome.CLASSICAL, LibMatrix.chromium(113))
        assertEquals(Outcome.CLASSICAL, LibMatrix.chromium(126))
        assertEquals(Outcome.UNTESTED, LibMatrix.chromium(130)) // between the last classical and first PQ measured
        assertEquals(Outcome.PQ, LibMatrix.chromium(133))
        assertEquals(Outcome.PQ, LibMatrix.chromium(159))
        assertEquals(Outcome.UNTESTED, LibMatrix.chromium(null))
        assertEquals(133, LibMatrix.major("133.0.6943.137"))
    }

    @Test
    fun platformByConscryptModuleElseByRelease() {
        val a16 = AndroidVersion(36)
        assertEquals(Outcome.CLASSICAL, LibMatrix.platform(360_526_000L, a16))
        assertEquals(Outcome.CLASSICAL, LibMatrix.platform(370_546_200L, AndroidVersion(37)))
        // Measured on an Android 17 phone (results/phone-android17): the last module known to be classical.
        assertEquals(Outcome.CLASSICAL, LibMatrix.platform(370_549_380L, AndroidVersion(37)))
        // Between the last classical and the first PQ module measured: no guess.
        assertEquals(Outcome.UNTESTED, LibMatrix.platform(370_549_381L, AndroidVersion(37)))
        assertEquals(Outcome.UNTESTED, LibMatrix.platform(375_000_000L, AndroidVersion(37)))
        assertEquals(Outcome.UNTESTED, LibMatrix.platform(380_299_998L, AndroidVersion(37)))
        assertEquals(Outcome.PQ, LibMatrix.platform(380_299_999L, AndroidVersion(37, preview = true)))
        assertEquals(Outcome.CLASSICAL, LibMatrix.platform(null, AndroidVersion(28)))
        assertEquals(Outcome.PQ, LibMatrix.platform(null, AndroidVersion(38)))
    }

    @Test
    fun playServicesCronetByPlayServicesVersion() {
        assertEquals(Outcome.CLASSICAL, LibMatrix.playServicesCronet("24.23.35 (190400-646585959)"))
        assertEquals(Outcome.UNTESTED, LibMatrix.playServicesCronet("24.40.11"))
        assertEquals(Outcome.PQ, LibMatrix.playServicesCronet("25.07.34 (260400-734679633)"))
        assertEquals(Outcome.PQ, LibMatrix.playServicesCronet("26.49.34"))
        assertEquals(Outcome.UNTESTED, LibMatrix.playServicesCronet(null))
        assertEquals(Outcome.UNTESTED, LibMatrix.playServicesCronet("beta"))
    }

    @Test
    fun bundledConscryptFromTwoTen() {
        assertEquals(Outcome.PQ, LibMatrix.bundledConscrypt("2.10.0"))
        assertEquals(Outcome.PQ, LibMatrix.bundledConscrypt("2.11"))
        assertEquals(Outcome.UNTESTED, LibMatrix.bundledConscrypt("2.5.2"))
        assertEquals(Outcome.UNTESTED, LibMatrix.bundledConscrypt(null))
    }

    @Test
    fun androidReleaseNames() {
        assertEquals("Android 8", AndroidVersion(26).label)
        assertEquals("Android 10", AndroidVersion(29).label)
        assertEquals("Android 12", AndroidVersion(32).label)
        assertEquals("Android 13", AndroidVersion(33).label)
        assertEquals("Android 16", AndroidVersion(36).label)
        assertEquals("Android 17", AndroidVersion(37).label)
        assertEquals("Android 18 beta", AndroidVersion(37, preview = true).label) // a preview reports the previous SDK level
    }
}
