package io.dilinkopt.car.bridge

import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings

sealed interface IntentLaunchOutcome {
    data class Launched(val targetLabel: String) : IntentLaunchOutcome
    data class FallbackLaunched(val fallbackLabel: String, val guidance: String) : IntentLaunchOutcome
    data class FailedWithGuidance(val guidance: String, val errorType: String) : IntentLaunchOutcome
}

/**
 * Red-Team hardened external Intent launcher.
 * Wraps ALL OEM & Android system settings jumps catching ActivityNotFoundException | SecurityException
 * and degrading cleanly to App Details or Chinese step-by-step path guidance (0 crashes).
 */
object SafeIntentLauncher {

    fun launchWithFallback(
        primaryIntent: Intent,
        primaryLabel: String,
        fallbackIntent: Intent? = null,
        fallbackLabel: String = "系统应用详情页",
        manualGuidance: String,
        starter: (Intent) -> Unit,
    ): IntentLaunchOutcome {
        try {
            starter(primaryIntent)
            return IntentLaunchOutcome.Launched(primaryLabel)
        } catch (primaryErr: Throwable) {
            if (primaryErr !is ActivityNotFoundException && primaryErr !is SecurityException) {
                return IntentLaunchOutcome.FailedWithGuidance(
                    guidance = manualGuidance,
                    errorType = primaryErr::class.java.simpleName,
                )
            }
            if (fallbackIntent != null) {
                try {
                    starter(fallbackIntent)
                    return IntentLaunchOutcome.FallbackLaunched(fallbackLabel, manualGuidance)
                } catch (fallbackErr: Throwable) {
                    return IntentLaunchOutcome.FailedWithGuidance(
                        guidance = manualGuidance,
                        errorType = fallbackErr::class.java.simpleName,
                    )
                }
            }
            return IntentLaunchOutcome.FailedWithGuidance(
                guidance = manualGuidance,
                errorType = primaryErr::class.java.simpleName,
            )
        }
    }

    fun launchBydAutostartManager(context: Context): IntentLaunchOutcome {
        val primary = Intent().apply {
            component = ComponentName(
                "com.byd.appstartmanagement",
                "com.byd.appstartmanagement.frame.AppStartManagement",
            )
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val fallback = Intent(Settings.ACTION_APPLICATION_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return launchWithFallback(
            primaryIntent = primary,
            primaryLabel = "比亚迪原厂自启动管理",
            fallbackIntent = fallback,
            fallbackLabel = "Android 系统应用管理",
            manualGuidance = "当前固件未暴露原厂自启动快捷页，请手动进入：设置 -> 应用管理 -> 自启动管理。",
            starter = { context.startActivity(it) },
        )
    }

    fun launchNotificationChannelSettings(
        context: Context,
        packageName: String,
        channelId: String? = null,
    ): IntentLaunchOutcome {
        val primary = if (!channelId.isNullOrBlank()) {
            Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS).apply {
                putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                putExtra(Settings.EXTRA_CHANNEL_ID, channelId)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        } else {
            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        }
        val fallback = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return launchWithFallback(
            primaryIntent = primary,
            primaryLabel = "应用通知频道静音页",
            fallbackIntent = fallback,
            fallbackLabel = "应用详情页",
            manualGuidance = "请手动进入：设置 -> 应用管理 -> 目标应用 -> 通知管理，仅关闭营销推送频道。",
            starter = { context.startActivity(it) },
        )
    }

    fun launchUsageAccessSettings(context: Context): IntentLaunchOutcome {
        val primary = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val fallback = Intent(Settings.ACTION_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return launchWithFallback(
            primaryIntent = primary,
            primaryLabel = "使用情况访问权限页",
            fallbackIntent = fallback,
            fallbackLabel = "车机系统设置",
            manualGuidance = "请手动进入：设置 -> 隐私/特殊应用权限 -> 使用情况访问权限 -> 允许 DiLinkOpt。",
            starter = { context.startActivity(it) },
        )
    }

    fun launchDeveloperWirelessDebugging(context: Context): IntentLaunchOutcome {
        val primary = Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val fallback = Intent(Settings.ACTION_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return launchWithFallback(
            primaryIntent = primary,
            primaryLabel = "开发者选项（无线调试）",
            fallbackIntent = fallback,
            fallbackLabel = "车机系统设置",
            manualGuidance = "请手动进入：设置 -> 系统 -> 开发者选项 -> 无线调试 -> 使用配对码配对设备。",
            starter = { context.startActivity(it) },
        )
    }
}
