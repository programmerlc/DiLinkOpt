package io.dilinkopt.car

import io.dilinkopt.car.bridge.ShizukuUserService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShizukuUserServiceValidationTest {

    @Test
    fun `accepts valid Android package names and rejects shell injection payloads`() {
        assertTrue(ShizukuUserService.isValidPackageName("com.qiyi.video.pad"))
        assertTrue(ShizukuUserService.isValidPackageName("io.dilinkopt.car"))
        assertTrue(ShizukuUserService.isValidPackageName("com.ts.car.someip.service"))

        assertFalse(ShizukuUserService.isValidPackageName("com.foo; rm -rf /"))
        assertFalse(ShizukuUserService.isValidPackageName("com.foo && id"))
        assertFalse(ShizukuUserService.isValidPackageName("com.foo\$(whoami)"))
        assertFalse(ShizukuUserService.isValidPackageName("singleword"))
        assertFalse(ShizukuUserService.isValidPackageName(""))
    }

    @Test
    fun `rejects non-allowlisted global settings and out-of-range DPI values`() {
        val svc = ShizukuUserService()
        assertEquals(
            ShizukuUserService.ERR_INVALID_ARG,
            svc.putGlobalSetting("adb_allowed_connection_time", "0"),
        )
        assertEquals(
            ShizukuUserService.ERR_INVALID_ARG,
            svc.putGlobalSetting("window_animation_scale", "9.9"),
        )
        assertEquals(
            ShizukuUserService.ERR_INVALID_ARG,
            svc.setDisplayDensity(120),
        )
        assertEquals(
            ShizukuUserService.ERR_INVALID_ARG,
            svc.setDisplayDensity(480),
        )
        assertEquals(
            ShizukuUserService.ERR_INVALID_ARG,
            svc.setAppOpsMode("com.qiyi.video.pad", "PLAY_AUDIO", "deny", 0),
        )
    }
}
