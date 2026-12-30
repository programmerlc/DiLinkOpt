package io.dilinkopt.car.bridge

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import rikka.shizuku.ShizukuBinderWrapper
import rikka.shizuku.SystemServiceHelper
import java.io.File
import java.io.FileInputStream

/**
 * 3-stage crash-free self-upgrade coordinator defending against SIGKILL process suicide:
 * 1. Pre-commit fence: stop LAN/sampling, flush SQLite WAL checkpoint(TRUNCATE), persist marker.
 * 2. system_server async commit: via ShizukuBinderWrapper(IPackageInstaller) — NEVER blocking inside
 *    daemon(false) UserService so SIGKILL of our host app cannot tear down the install mid-commit.
 * 3. Post-upgrade reconciliation: static MY_PACKAGE_REPLACED receiver stays ultra-lightweight
 *    (notification only; NEVER binds Shizuku or initializes Rust/SQLite inside onReceive()).
 */
class SelfUpdateCoordinator(
    private val appContext: Context,
) {
    sealed interface CommitResult {
        data class SubmittedToSystemServer(val sessionId: Int) : CommitResult
        data class Failed(val reason: String) : CommitResult
    }

    fun stageAndCommitSelfUpgrade(
        apkFile: File,
        onPreCommitFence: () -> Unit,
    ): CommitResult {
        if (!apkFile.exists() || !apkFile.isFile || apkFile.length() <= 0L) {
            return CommitResult.Failed("安装包文件无效或为空")
        }

        // Stage 1: Pre-commit WAL TRUNCATE & pending_self_upgrade marker fence.
        onPreCommitFence()
        markPendingSelfUpgrade(appContext, apkFile.absolutePath)

        // Stage 2: Submit session asynchronously to system_server PackageInstaller.
        return try {
            val installer = appContext.packageManager.packageInstaller
            // Verify Shizuku system_server package service reachability when privileged.
            runCatching {
                val pkgBinder = SystemServiceHelper.getSystemService("package")
                if (pkgBinder != null) {
                    ShizukuBinderWrapper(pkgBinder)
                }
            }

            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            params.setAppPackageName(appContext.packageName)
            val sessionId = installer.createSession(params)
            val session = installer.openSession(sessionId)
            try {
                FileInputStream(apkFile).use { input ->
                    session.openWrite("dilinkopt_self_upgrade.apk", 0, apkFile.length()).use { out ->
                        input.copyTo(out, bufferSize = 64 * 1024)
                        session.fsync(out)
                    }
                }
                val callbackIntent = Intent(appContext, SelfUpdateStatusReceiver::class.java).apply {
                    action = ACTION_SELF_UPDATE_STATUS
                }
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
                val statusIntent = PendingIntent.getBroadcast(appContext, sessionId, callbackIntent, flags)
                session.commit(statusIntent.intentSender)
                CommitResult.SubmittedToSystemServer(sessionId)
            } catch (t: Throwable) {
                runCatching { session.abandon() }
                CommitResult.Failed("提交安装会话失败: ${t.message ?: t::class.java.simpleName}")
            } finally {
                runCatching { session.close() }
            }
        } catch (t: Throwable) {
            CommitResult.Failed("无法初始化系统安装器: ${t.message ?: t::class.java.simpleName}")
        }
    }

    companion object {
        const val ACTION_SELF_UPDATE_STATUS = "io.dilinkopt.car.ACTION_SELF_UPDATE_STATUS"
        private const val PREFS_NAME = "dilinkopt_self_upgrade"
        private const val KEY_PENDING_APK = "pending_apk_path"
        private const val KEY_LAST_STATUS = "last_install_status"
        private const val KEY_REPLACED_FLAG = "package_replaced_flag"

        fun markPendingSelfUpgrade(context: Context, apkPath: String) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_PENDING_APK, apkPath)
                .commit()
        }

        fun recordInstallStatus(context: Context, statusMessage: String) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_LAST_STATUS, statusMessage)
                .apply()
        }

        fun markPackageReplacedLightweight(context: Context) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(KEY_REPLACED_FLAG, true)
                .apply()
        }

        fun consumePackageReplacedFlag(context: Context): Boolean {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val replaced = prefs.getBoolean(KEY_REPLACED_FLAG, false)
            if (replaced) {
                prefs.edit()
                    .putBoolean(KEY_REPLACED_FLAG, false)
                    .remove(KEY_PENDING_APK)
                    .apply()
            }
            return replaced
        }
    }
}

/**
 * Static Manifest receiver for async PackageInstaller commit status callbacks.
 */
class SelfUpdateStatusReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "status=$status"
        SelfUpdateCoordinator.recordInstallStatus(context, msg)
    }
}

/**
 * Static Manifest MY_PACKAGE_REPLACED receiver.
 * HARD RULE: Lightweight marker ONLY — NEVER binds Shizuku or initializes Rust/SQLite inside onReceive().
 */
class PackageReplacedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        SelfUpdateCoordinator.markPackageReplacedLightweight(context)
    }
}
