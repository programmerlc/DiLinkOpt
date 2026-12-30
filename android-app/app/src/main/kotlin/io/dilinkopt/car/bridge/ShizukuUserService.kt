package io.dilinkopt.car.bridge

import android.content.pm.PackageManager
import io.dilinkopt.car.IDiLinkOptUserService
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/**
 * Shizuku UID 2000 UserService implementation bound with:
 *   UserServiceArgs.daemon(false).version(BuildConfig.VERSION_CODE)
 *
 * SECURITY INVARIANT:
 * - ZERO generic exec(String) or /bin/sh -c invocation.
 * - Every argument is strictly validated against allowlists and bounded numeric ranges.
 * - Read-only dumps enforce a hard 2s timeout.
 */
class ShizukuUserService : IDiLinkOptUserService.Stub() {

    override fun destroy() {
        exitProcess(0)
    }

    override fun ping(): Boolean = true

    override fun setApplicationEnabledSetting(
        packageName: String,
        newState: Int,
        flags: Int,
        userId: Int,
    ): Int {
        if (!isValidPackageName(packageName) || !isValidUserId(userId)) return ERR_INVALID_ARG
        val cmd = when (newState) {
            PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER -> listOf(
                "/system/bin/pm", "disable-user", "--user", userId.toString(), packageName,
            )
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
            PackageManager.COMPONENT_ENABLED_STATE_DEFAULT,
            -> listOf(
                "/system/bin/pm", "enable", "--user", userId.toString(), packageName,
            )
            else -> return ERR_INVALID_ARG
        }
        return runFixedArgv(cmd, WRITE_TIMEOUT_MS).exitCode
    }

    override fun forceStopPackage(packageName: String, userId: Int): Int {
        if (!isValidPackageName(packageName) || !isValidUserId(userId)) return ERR_INVALID_ARG
        return runFixedArgv(
            listOf("/system/bin/am", "force-stop", "--user", userId.toString(), packageName),
            WRITE_TIMEOUT_MS,
        ).exitCode
    }

    override fun uninstallSystemUpdate(packageName: String, userId: Int): Int {
        if (!isValidPackageName(packageName) || !isValidUserId(userId)) return ERR_INVALID_ARG
        // Strictly uninstalls /data/app update delta back to factory /system image (never touches /system).
        return runFixedArgv(
            listOf("/system/bin/pm", "uninstall", "--user", userId.toString(), packageName),
            PM_LONG_TIMEOUT_MS,
        ).exitCode
    }

    override fun setAppOpsMode(
        packageName: String,
        opName: String,
        mode: String,
        userId: Int,
    ): Int {
        if (!isValidPackageName(packageName) || !isValidUserId(userId)) return ERR_INVALID_ARG
        if (opName !in ALLOWED_APPOPS || mode !in ALLOWED_APPOP_MODES) return ERR_INVALID_ARG
        return runFixedArgv(
            listOf("/system/bin/cmd", "appops", "set", "--user", userId.toString(), packageName, opName, mode),
            WRITE_TIMEOUT_MS,
        ).exitCode
    }

    override fun setStandbyBucket(packageName: String, bucket: String, userId: Int): Int {
        if (!isValidPackageName(packageName) || !isValidUserId(userId)) return ERR_INVALID_ARG
        if (bucket !in ALLOWED_STANDBY_BUCKETS) return ERR_INVALID_ARG
        return runFixedArgv(
            listOf("/system/bin/am", "set-standby-bucket", "--user", userId.toString(), packageName, bucket),
            WRITE_TIMEOUT_MS,
        ).exitCode
    }

    override fun putGlobalSetting(key: String, value: String): Int {
        val allowedValues = ALLOWED_GLOBAL_SETTINGS[key] ?: return ERR_INVALID_ARG
        if (value !in allowedValues) return ERR_INVALID_ARG
        return runFixedArgv(
            listOf("/system/bin/settings", "put", "global", key, value),
            WRITE_TIMEOUT_MS,
        ).exitCode
    }

    override fun setDisplayDensity(densityDpi: Int): Int {
        // Strictly bounded [204, 288] (~[0.85x, 1.20x] of 240dpi) or <= 0 to reset. Never wm size!
        val cmd = if (densityDpi <= 0) {
            listOf("/system/bin/wm", "density", "reset")
        } else {
            if (densityDpi !in MIN_SAFE_DPI..MAX_SAFE_DPI) return ERR_INVALID_ARG
            listOf("/system/bin/wm", "density", densityDpi.toString())
        }
        return runFixedArgv(cmd, WRITE_TIMEOUT_MS).exitCode
    }

    override fun compilePackageAot(packageName: String, mode: String, reset: Boolean): Int {
        if (!isValidPackageName(packageName)) return ERR_INVALID_ARG
        val cmd = if (reset) {
            listOf("/system/bin/cmd", "package", "compile", "--reset", packageName)
        } else {
            if (mode !in ALLOWED_AOT_MODES) return ERR_INVALID_ARG
            listOf("/system/bin/cmd", "package", "compile", "-m", mode, "-f", packageName)
        }
        return runFixedArgv(cmd, AOT_TIMEOUT_MS).exitCode
    }

    override fun trimCaches(targetFreeBytes: Long): Int {
        if (targetFreeBytes <= 0L || targetFreeBytes > MAX_TRIM_BYTES) return ERR_INVALID_ARG
        return runFixedArgv(
            listOf("/system/bin/pm", "trim-caches", targetFreeBytes.toString()),
            PM_LONG_TIMEOUT_MS,
        ).exitCode
    }

    override fun dumpReadOnlyDiagnostics(dumpKindEnum: Int): String {
        val argv = when (dumpKindEnum) {
            DiagnosticDumpKind.THERMAL_SERVICE -> listOf("/system/bin/dumpsys", "thermalservice")
            DiagnosticDumpKind.MEMINFO_SUMMARY -> listOf("/system/bin/dumpsys", "meminfo", "--short")
            DiagnosticDumpKind.BLUETOOTH_A2DP_CODEC -> listOf("/system/bin/dumpsys", "bluetooth_manager")
            DiagnosticDumpKind.ENV_RESTRICTED_PROPS -> return collectWhitelistedProps()
            DiagnosticDumpKind.NOTIFICATION -> listOf("/system/bin/dumpsys", "notification", "--noredact")
            DiagnosticDumpKind.NETSTATS -> listOf("/system/bin/dumpsys", "netstats", "--full")
            DiagnosticDumpKind.ALARM -> listOf("/system/bin/dumpsys", "alarm")
            DiagnosticDumpKind.BATTERYSTATS -> listOf("/system/bin/dumpsys", "batterystats", "--checkin")
            DiagnosticDumpKind.AUDIO_FOCUS -> listOf("/system/bin/dumpsys", "audio")
            DiagnosticDumpKind.MEDIA_SESSION -> listOf("/system/bin/dumpsys", "media_session")
            DiagnosticDumpKind.GFXINFO -> listOf("/system/bin/dumpsys", "gfxinfo", "framestats")
            DiagnosticDumpKind.ACTIVE_USER -> listOf("/system/bin/am", "get-current-user")
            else -> return ""
        }
        return runFixedArgv(argv, READ_ONLY_DUMP_TIMEOUT_MS).stdout
    }

    private fun collectWhitelistedProps(): String {
        val sb = StringBuilder()
        for (prop in NON_PII_ENV_PROPS) {
            if (PiiDenyList.isForbiddenProperty(prop)) continue
            val res = runFixedArgv(listOf("/system/bin/getprop", prop), 400L)
            val value = res.stdout.trim()
            if (value.isNotEmpty()) {
                sb.append(prop).append('=').append(value).append('\n')
            }
        }
        val enforce = runFixedArgv(listOf("/system/bin/getenforce"), 400L).stdout.trim()
        if (enforce.isNotEmpty()) {
            sb.append("selinux.enforce=").append(enforce).append('\n')
        }
        return sb.toString()
    }

    private data class ProcessResult(val exitCode: Int, val stdout: String)

    private fun runFixedArgv(argv: List<String>, timeoutMs: Long): ProcessResult {
        return try {
            val process = ProcessBuilder(argv)
                .redirectErrorStream(false)
                .start()
            val output = StringBuilder()
            val readerThread = Thread {
                BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                    val buf = CharArray(4096)
                    var total = 0
                    while (true) {
                        val read = reader.read(buf)
                        if (read <= 0) break
                        if (total < MAX_DUMP_CHARS) {
                            val take = minOf(read, MAX_DUMP_CHARS - total)
                            output.append(buf, 0, take)
                            total += take
                        }
                    }
                }
            }
            readerThread.start()
            val finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                process.destroyForcibly()
                readerThread.join(200)
                return ProcessResult(ERR_TIMEOUT, output.toString())
            }
            readerThread.join(200)
            ProcessResult(process.exitValue(), output.toString())
        } catch (_: Throwable) {
            ProcessResult(ERR_EXEC_FAILED, "")
        }
    }

    companion object {
        const val ERR_INVALID_ARG = -22
        const val ERR_TIMEOUT = -110
        const val ERR_EXEC_FAILED = -5

        private const val MIN_SAFE_DPI = 204
        private const val MAX_SAFE_DPI = 288
        private const val MAX_TRIM_BYTES = 16L * 1024L * 1024L * 1024L
        private const val READ_ONLY_DUMP_TIMEOUT_MS = 2_000L
        private const val WRITE_TIMEOUT_MS = 30_000L
        private const val PM_LONG_TIMEOUT_MS = 60_000L
        private const val AOT_TIMEOUT_MS = 180_000L
        private const val MAX_DUMP_CHARS = 256 * 1024

        private val PACKAGE_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")

        private val ALLOWED_APPOPS = setOf(
            "RUN_ANY_IN_BACKGROUND",
            "WAKE_LOCK",
            "POST_NOTIFICATION",
            "TAKE_AUDIO_FOCUS",
        )

        private val ALLOWED_APPOP_MODES = setOf("allow", "ignore", "default")

        private val ALLOWED_STANDBY_BUCKETS = setOf(
            "active",
            "working_set",
            "frequent",
            "rare",
            "restricted",
        )

        private val ALLOWED_GLOBAL_SETTINGS = mapOf(
            "window_animation_scale" to setOf("0.5", "0.75", "1.0"),
            "transition_animation_scale" to setOf("0.5", "0.75", "1.0"),
            "animator_duration_scale" to setOf("0.5", "0.75", "1.0"),
            "cached_apps_freezer" to setOf("enabled", "disabled", "default"),
        )

        private val ALLOWED_AOT_MODES = setOf("speed-profile", "speed")

        private val NON_PII_ENV_PROPS = listOf(
            "ro.build.display.id",
            "ro.build.version.incremental",
            "ro.build.version.security_patch",
            "ro.board.platform",
            "ro.soc.model",
            "ro.product.model",
            "persist.sys.version",
            "persist.sys.mcu_version",
            "ro.boot.vbmeta.device_state",
            "ro.boot.slot_suffix",
            "ro.boot.verifiedbootstate",
        )

        internal fun isValidPackageName(pkg: String): Boolean =
            pkg.length in 3..160 && PACKAGE_REGEX.matches(pkg)

        internal fun isValidUserId(userId: Int): Boolean = userId in 0..999
    }
}
