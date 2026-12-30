package io.dilinkopt.car

import io.dilinkopt.car.bridge.DiagnosticDumpKind
import io.dilinkopt.car.bridge.ShizukuPrivilegeShellCallback
import org.junit.Assert.assertEquals
import org.junit.Test
import uniffi.dilinkopt_ffi.FfiPrivilegeChannel

class ShizukuPrivilegeShellCallbackTest {

    private class RecordingUserService : IDiLinkOptUserService.Stub() {
        val calls = mutableListOf<String>()

        override fun destroy() { calls += "destroy" }
        override fun ping(): Boolean = true
        override fun setApplicationEnabledSetting(pkg: String, newState: Int, flags: Int, userId: Int): Int {
            calls += "pm_state:$pkg:$newState:$userId"
            return 0
        }
        override fun forceStopPackage(pkg: String, userId: Int): Int {
            calls += "force_stop:$pkg:$userId"
            return 0
        }
        override fun uninstallSystemUpdate(pkg: String, userId: Int): Int {
            calls += "uninstall:$pkg:$userId"
            return 0
        }
        override fun setAppOpsMode(pkg: String, opName: String, mode: String, userId: Int): Int {
            calls += "appops:$pkg:$opName:$mode:$userId"
            return 0
        }
        override fun setStandbyBucket(pkg: String, bucket: String, userId: Int): Int {
            calls += "standby:$pkg:$bucket:$userId"
            return 0
        }
        override fun putGlobalSetting(key: String, value: String): Int {
            calls += "settings:$key:$value"
            return 0
        }
        override fun setDisplayDensity(densityDpi: Int): Int {
            calls += "dpi:$densityDpi"
            return 0
        }
        override fun compilePackageAot(pkg: String, mode: String, reset: Boolean): Int {
            calls += "aot:$pkg:$mode:$reset"
            return 0
        }
        override fun trimCaches(targetFreeBytes: Long): Int {
            calls += "trim:$targetFreeBytes"
            return 0
        }
        override fun dumpReadOnlyDiagnostics(dumpKindEnum: Int): String {
            calls += "dump:$dumpKindEnum"
            return "ok:$dumpKindEnum"
        }
    }

    @Test
    fun `reports ZERO_PERM and UNAVAILABLE when service is disconnected`() {
        val cb = ShizukuPrivilegeShellCallback { null }
        assertEquals(FfiPrivilegeChannel.ZERO_PERM, cb.channel())
        val res = cb.execArgv(listOf("pm", "disable-user", "--user", "0", "com.qiyi.video.pad"), 5_000uL)
        assertEquals(ShizukuPrivilegeShellCallback.UNAVAILABLE, res.exitCode)
    }

    @Test
    fun `dispatches allowlisted argv to typed UserService methods and rejects arbitrary commands`() {
        val fake = RecordingUserService()
        val cb = ShizukuPrivilegeShellCallback { fake }
        assertEquals(FfiPrivilegeChannel.SHIZUKU_UID2000, cb.channel())

        assertEquals(0, cb.execArgv(listOf("/system/bin/am", "force-stop", "--user", "10", "com.qiyi.video.pad"), 5_000uL).exitCode)
        assertEquals(0, cb.execArgv(listOf("pm", "disable-user", "--user", "10", "com.qiyi.video.pad"), 5_000uL).exitCode)
        assertEquals(0, cb.execArgv(listOf("settings", "put", "global", "window_animation_scale", "0.5"), 5_000uL).exitCode)
        assertEquals(0, cb.execArgv(listOf("wm", "density", "reset"), 5_000uL).exitCode)
        val dumpRes = cb.execArgv(listOf("dumpsys", "thermalservice"), 2_000uL)
        assertEquals(0, dumpRes.exitCode)
        assertEquals("ok:${DiagnosticDumpKind.THERMAL_SERVICE}", dumpRes.stdout)

        // Non-whitelisted or dangerous commands MUST be rejected
        assertEquals(ShizukuPrivilegeShellCallback.REJECTED, cb.execArgv(listOf("sh", "-c", "id"), 5_000uL).exitCode)
        assertEquals(ShizukuPrivilegeShellCallback.REJECTED, cb.execArgv(listOf("wm", "size", "1280x720"), 5_000uL).exitCode)
        assertEquals(ShizukuPrivilegeShellCallback.REJECTED, cb.execArgv(listOf("pm", "clear", "com.qiyi.video.pad"), 5_000uL).exitCode)

        assertEquals(
            listOf(
                "force_stop:com.qiyi.video.pad:10",
                "pm_state:com.qiyi.video.pad:3:10",
                "settings:window_animation_scale:0.5",
                "dpi:0",
                "dump:${DiagnosticDumpKind.THERMAL_SERVICE}",
            ),
            fake.calls,
        )
    }
}
