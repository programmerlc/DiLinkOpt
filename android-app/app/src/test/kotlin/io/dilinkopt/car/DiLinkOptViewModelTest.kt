package io.dilinkopt.car

import io.dilinkopt.car.backend.NativeDiLinkOptBackend
import io.dilinkopt.car.ui.model.CockpitView
import io.dilinkopt.car.ui.model.DryRunRequestUi
import io.dilinkopt.car.ui.model.UpdateSourcePolicy
import io.dilinkopt.car.ui.model.UxMode
import io.dilinkopt.car.ui.viewmodel.DiLinkOptViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class DiLinkOptViewModelTest {

    private val testDispatcher = StandardTestDispatcher()

    private val sampleChangelogJson = """
        {
          "releases": [
            {
              "version_code": 320,
              "version_name": "3.2.0",
              "release_date": "2026-04-12",
              "title_plain": "红队稳态加固",
              "title_geek": "v3.2.0 Red-Team",
              "items": [{"category":"sec","plain":"看门狗加固","geek":"CLOCK_BOOTTIME"}]
            },
            {
              "version_code": 310,
              "version_name": "3.1.0",
              "release_date": "2026-03-24",
              "title_plain": "零滚动左轨",
              "title_geek": "v3.1.0 Rail",
              "items": [{"category":"feat","plain":"600dp 左轨","geek":"BoxWithConstraints"}]
            },
            {
              "version_code": 300,
              "version_name": "3.0.0",
              "release_date": "2026-02-18",
              "title_plain": "双模交互",
              "title_geek": "v3.0.0 Dual",
              "items": [{"category":"feat","plain":"白话极客","geek":"Plain/Geek"}]
            },
            {
              "version_code": 200,
              "version_name": "2.0.0",
              "release_date": "2025-12-05",
              "title_plain": "两档冻结",
              "title_geek": "v2.0.0 Freeze",
              "items": [{"category":"feat","plain":"Tier A/B","geek":"Tier A/B"}]
            }
          ]
        }
    """.trimIndent()

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `DrivingLock blocks write operations and DryRun dialogs until parked`() = runTest {
        val backend = NativeDiLinkOptBackend()
        val vm = DiLinkOptViewModel(backend = backend, offlineChangelogJson = sampleChangelogJson)

        vm.toggleDrivingLock(true)
        assertTrue(vm.uiState.value.isDrivingLocked)
        assertTrue(backend.isDrivingLocked())

        vm.requestDryRun(
            DryRunRequestUi(
                title = "停用测试",
                summaryPlain = "test",
                commandGeek = "pm disable-user",
                rollbackCommand = "pm enable",
                actionKey = "tier_a",
                targetId = "com.ximalaya.ting.android.car",
            ),
        )
        assertNull("DryRun modal must NOT open while driving lock is active", vm.uiState.value.dryRunRequest)

        val prevScale = vm.uiState.value.animationScale
        vm.setAnimationScale("1.0")
        assertEquals(prevScale, vm.uiState.value.animationScale)

        vm.applySafeDpiWithWatchdog(264)
        assertEquals(240, vm.uiState.value.currentDpi)
        assertEquals(0, vm.uiState.value.dpiWatchdogSecondsLeft)

        // Unlock when parked -> operations work again
        vm.toggleDrivingLock(false)
        assertFalse(vm.uiState.value.isDrivingLocked)
        vm.setAnimationScale("0.75")
        assertEquals("0.75", vm.uiState.value.animationScale)
    }

    @Test
    fun `WhatsNew merges intermediate versions and defers display while DrivingLock is active`() = runTest {
        val backend = NativeDiLinkOptBackend()
        val vm = DiLinkOptViewModel(backend = backend, offlineChangelogJson = sampleChangelogJson)

        // Fresh install (lastSeen == 0) must NOT show What's New
        vm.onPostUpgradeDetected(previousVersionCode = 0, currentVersionCode = 320)
        assertTrue(vm.uiState.value.whatsNewReleases.isEmpty())

        // While driving locked, multi-version upgrade (200 -> 320) must be deferred
        vm.toggleDrivingLock(true)
        vm.onPostUpgradeDetected(previousVersionCode = 200, currentVersionCode = 320)
        assertTrue(vm.uiState.value.whatsNewReleases.isEmpty())
        assertTrue(vm.uiState.value.pendingWhatsNewAfterPark)

        // Once parked (driving lock turned off), deferred 3.2.0 + 3.1.0 + 3.0.0 pops immediately
        vm.toggleDrivingLock(false)
        assertFalse(vm.uiState.value.pendingWhatsNewAfterPark)
        assertEquals(listOf(320, 310, 300), vm.uiState.value.whatsNewReleases.map { it.versionCode })

        // Acknowledge clears permanently
        vm.acknowledgeWhatsNew()
        assertTrue(vm.uiState.value.whatsNewReleases.isEmpty())
    }

    @Test
    fun `audit hash chain verifies intact and single rollback appends new immutable entry`() = runTest {
        val backend = NativeDiLinkOptBackend()
        val vm = DiLinkOptViewModel(backend = backend, offlineChangelogJson = sampleChangelogJson)

        val initialCount = vm.uiState.value.auditEntries.size
        vm.verifyAuditChainNow()
        assertTrue(vm.uiState.value.chainIntact)

        // Execute Tier A freeze on Ximalaya -> appends new audit entry + shows 8s UndoToast
        vm.requestDryRun(
            DryRunRequestUi(
                title = "无损停用",
                summaryPlain = "停用喜马拉雅",
                commandGeek = "pm disable-user",
                rollbackCommand = "pm enable",
                actionKey = "tier_a",
                targetId = "com.ximalaya.ting.android.car",
            ),
        )
        vm.confirmDryRun()
        assertEquals(initialCount + 1, vm.uiState.value.auditEntries.size)
        assertNotNull(vm.uiState.value.undoToast)

        // Trigger undo from toast -> appends ROLLBACK_SINGLE record without mutating prior rows
        vm.triggerUndoFromToast()
        assertNull(vm.uiState.value.undoToast)
        assertEquals(initialCount + 2, vm.uiState.value.auditEntries.size)
        assertEquals("ROLLBACK_SINGLE", vm.uiState.value.auditEntries.first().actionType)

        // Re-verify entire SHA-256 chain remains 100% intact
        vm.verifyAuditChainNow()
        assertTrue(vm.uiState.value.chainIntact)
    }

    @Test
    fun `navigation leaving OTA_LAN stops LAN server and mirror validation rejects http`() = runTest {
        val backend = NativeDiLinkOptBackend()
        val vm = DiLinkOptViewModel(backend = backend, offlineChangelogJson = sampleChangelogJson)

        vm.selectView(CockpitView.OTA_LAN)
        vm.setLanServerEnabled(true)
        assertTrue(vm.uiState.value.lanServerEnabled)

        // Navigating away drops LAN server immediately (0 MB background guarantee)
        vm.selectView(CockpitView.OVERVIEW)
        assertFalse(vm.uiState.value.lanServerEnabled)

        // UX mode & Night/Day transitions
        assertEquals(UxMode.PLAIN, vm.uiState.value.uxMode)
        vm.setUxMode(UxMode.GEEK)
        assertEquals(UxMode.GEEK, vm.uiState.value.uxMode)
        vm.setNightMode(false)
        assertFalse(vm.uiState.value.isNightMode)

        // Reject plaintext http:// custom mirror prefix
        vm.updateMirrorUrl("http://insecure-mirror.example.com/")
        vm.selectUpdateSourcePolicy(UpdateSourcePolicy.MIRROR_FIRST_5G)
        vm.probeUpdateSources(simulateAllFail = false)
        assertNotNull(vm.uiState.value.mirrorProbeReport)
        assertFalse(vm.uiState.value.mirrorProbeReport!!.success)
    }
}
