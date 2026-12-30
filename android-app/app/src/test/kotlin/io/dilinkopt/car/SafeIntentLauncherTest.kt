package io.dilinkopt.car

import android.content.ActivityNotFoundException
import android.content.Intent
import io.dilinkopt.car.bridge.IntentLaunchOutcome
import io.dilinkopt.car.bridge.SafeIntentLauncher
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SafeIntentLauncherTest {

    @Test
    fun `returns Launched when primary intent succeeds`() {
        val primary = Intent("primary")
        val outcome = SafeIntentLauncher.launchWithFallback(
            primaryIntent = primary,
            primaryLabel = "比亚迪原厂自启动管理",
            fallbackIntent = Intent("fallback"),
            manualGuidance = "手动路径",
            starter = { /* succeeds */ },
        )
        assertTrue(outcome is IntentLaunchOutcome.Launched)
        assertEquals("比亚迪原厂自启动管理", (outcome as IntentLaunchOutcome.Launched).targetLabel)
    }

    @Test
    fun `falls back cleanly when primary throws ActivityNotFoundException`() {
        val primary = Intent("primary")
        val fallback = Intent("fallback")
        var attempts = 0
        val outcome = SafeIntentLauncher.launchWithFallback(
            primaryIntent = primary,
            primaryLabel = "原厂页",
            fallbackIntent = fallback,
            fallbackLabel = "应用详情页",
            manualGuidance = "手动进入应用管理",
            starter = {
                attempts++
                if (attempts == 1) throw ActivityNotFoundException("OEM component removed")
            },
        )
        assertTrue(outcome is IntentLaunchOutcome.FallbackLaunched)
        assertEquals("应用详情页", (outcome as IntentLaunchOutcome.FallbackLaunched).fallbackLabel)
        assertEquals(2, attempts)
    }

    @Test
    fun `falls back cleanly when primary throws SecurityException`() {
        var attempts = 0
        val outcome = SafeIntentLauncher.launchWithFallback(
            primaryIntent = Intent("primary"),
            primaryLabel = "原厂页",
            fallbackIntent = Intent("fallback"),
            fallbackLabel = "系统设置",
            manualGuidance = "请手动进入设置",
            starter = {
                attempts++
                if (attempts == 1) throw SecurityException("Permission Denial")
            },
        )
        assertTrue(outcome is IntentLaunchOutcome.FallbackLaunched)
        assertEquals(2, attempts)
    }

    @Test
    fun `returns FailedWithGuidance without crashing when both primary and fallback fail`() {
        val outcome = SafeIntentLauncher.launchWithFallback(
            primaryIntent = Intent("primary"),
            primaryLabel = "原厂页",
            fallbackIntent = Intent("fallback"),
            manualGuidance = "请手动前往：设置 -> 应用管理 -> 自启动管理",
            starter = { throw SecurityException("Locked by OEM") },
        )
        assertTrue(outcome is IntentLaunchOutcome.FailedWithGuidance)
        val failed = outcome as IntentLaunchOutcome.FailedWithGuidance
        assertEquals("SecurityException", failed.errorType)
        assertTrue(failed.guidance.contains("自启动管理"))
    }
}
