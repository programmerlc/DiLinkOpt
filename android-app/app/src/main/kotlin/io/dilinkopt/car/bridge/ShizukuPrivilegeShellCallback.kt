package io.dilinkopt.car.bridge

import io.dilinkopt.car.IDiLinkOptUserService
import uniffi.dilinkopt_ffi.FfiPrivilegeChannel
import uniffi.dilinkopt_ffi.FfiShellResult
import uniffi.dilinkopt_ffi.PrivilegeShellCallback

/**
 * Rust -> Android privileged execution bridge (UniFFI `PrivilegeShellCallback`).
 *
 * SECURITY INVARIANT: the Rust core hands us a validated argv array, but this adapter NEVER spawns
 * a shell or generic process. Every argv is parsed into one of the typed whitelist methods of
 * [IDiLinkOptUserService]; anything else is rejected with exit code [REJECTED] (zero generic exec).
 */
class ShizukuPrivilegeShellCallback(
    private val serviceProvider: () -> IDiLinkOptUserService?,
) : PrivilegeShellCallback {

    override fun channel(): FfiPrivilegeChannel =
        if (serviceProvider() != null) FfiPrivilegeChannel.SHIZUKU_UID2000 else FfiPrivilegeChannel.ZERO_PERM

    override fun execArgv(argv: List<String>, timeoutMs: ULong): FfiShellResult {
        val svc = serviceProvider()
            ?: return FfiShellResult(UNAVAILABLE, "", "privileged channel unavailable (read-only degraded)")
        return try {
            dispatch(svc, normalize(argv))
        } catch (t: Throwable) {
            FfiShellResult(FAILED, "", t.javaClass.simpleName)
        }
    }

    private fun normalize(argv: List<String>): List<String> =
        if (argv.isEmpty()) argv else listOf(argv[0].substringAfterLast('/')) + argv.drop(1)

    private fun dispatch(svc: IDiLinkOptUserService, a: List<String>): FfiShellResult {
        fun code(rc: Int) = FfiShellResult(rc, "", if (rc == 0) "" else "rc=$rc")
        fun uid(i: Int) = a.getOrNull(i)?.toIntOrNull()

        when (a.firstOrNull()) {
            "pm" -> when (a.getOrNull(1)) {
                "disable-user" -> if (a.getOrNull(2) == "--user" && a.size == 5) {
                    return code(svc.setApplicationEnabledSetting(a[4], DISABLED_USER, 0, uid(3) ?: return reject()))
                }
                "enable" -> if (a.getOrNull(2) == "--user" && a.size == 5) {
                    return code(svc.setApplicationEnabledSetting(a[4], ENABLED, 0, uid(3) ?: return reject()))
                }
                "uninstall" -> if (a.getOrNull(2) == "--user" && a.size == 5) {
                    return code(svc.uninstallSystemUpdate(a[4], uid(3) ?: return reject()))
                }
                "trim-caches" -> if (a.size == 3) {
                    return code(svc.trimCaches(a[2].toLongOrNull() ?: return reject()))
                }
            }
            "am" -> when (a.getOrNull(1)) {
                "force-stop" -> if (a.getOrNull(2) == "--user" && a.size == 5) {
                    return code(svc.forceStopPackage(a[4], uid(3) ?: return reject()))
                }
                "set-standby-bucket" -> if (a.getOrNull(2) == "--user" && a.size == 6) {
                    return code(svc.setStandbyBucket(a[4], a[5], uid(3) ?: return reject()))
                }
                "get-current-user" -> if (a.size == 2) {
                    return FfiShellResult(0, svc.dumpReadOnlyDiagnostics(DiagnosticDumpKind.ACTIVE_USER), "")
                }
            }
            "cmd" -> when {
                a.getOrNull(1) == "appops" && a.getOrNull(2) == "set" && a.getOrNull(3) == "--user" && a.size == 8 ->
                    return code(svc.setAppOpsMode(a[5], a[6], a[7], uid(4) ?: return reject()))
                a.getOrNull(1) == "package" && a.getOrNull(2) == "compile" -> when {
                    a.size == 5 && a[3] == "--reset" -> return code(svc.compilePackageAot(a[4], "", true))
                    a.size == 6 && a[3] == "-m" -> return code(svc.compilePackageAot(a[5], a[4], false))
                    a.size == 7 && a[3] == "-m" && a[5] == "-f" -> return code(svc.compilePackageAot(a[6], a[4], false))
                }
            }
            "settings" -> if (a.size == 5 && a[1] == "put" && a[2] == "global") {
                return code(svc.putGlobalSetting(a[3], a[4]))
            }
            "wm" -> if (a.getOrNull(1) == "density") when {
                a.size == 3 && a[2] == "reset" -> return code(svc.setDisplayDensity(0))
                a.size == 3 -> return code(svc.setDisplayDensity(a[2].toIntOrNull() ?: return reject()))
            }
            "dumpsys" -> if (a.size >= 2) {
                val kind = DUMP_KINDS[a[1]] ?: return reject()
                return FfiShellResult(0, svc.dumpReadOnlyDiagnostics(kind), "")
            }
        }
        return reject()
    }

    private fun reject() = FfiShellResult(REJECTED, "", "argv rejected: not in typed whitelist")

    companion object {
        const val REJECTED = -22
        const val UNAVAILABLE = -19
        const val FAILED = -5
        private const val DISABLED_USER = 3 // PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER
        private const val ENABLED = 1 // PackageManager.COMPONENT_ENABLED_STATE_ENABLED

        private val DUMP_KINDS = mapOf(
            "thermalservice" to DiagnosticDumpKind.THERMAL_SERVICE,
            "meminfo" to DiagnosticDumpKind.MEMINFO_SUMMARY,
            "bluetooth_manager" to DiagnosticDumpKind.BLUETOOTH_A2DP_CODEC,
            "notification" to DiagnosticDumpKind.NOTIFICATION,
            "netstats" to DiagnosticDumpKind.NETSTATS,
            "alarm" to DiagnosticDumpKind.ALARM,
            "batterystats" to DiagnosticDumpKind.BATTERYSTATS,
            "audio" to DiagnosticDumpKind.AUDIO_FOCUS,
            "media_session" to DiagnosticDumpKind.MEDIA_SESSION,
            "gfxinfo" to DiagnosticDumpKind.GFXINFO,
        )
    }
}
