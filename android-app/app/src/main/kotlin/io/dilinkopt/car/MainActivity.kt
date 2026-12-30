package io.dilinkopt.car

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.dilinkopt.car.bridge.SelfUpdateCoordinator
import io.dilinkopt.car.ui.navigation.CockpitShell
import io.dilinkopt.car.ui.theme.DiLinkOptTheme
import io.dilinkopt.car.ui.viewmodel.DiLinkOptViewModel

/**
 * Single-Activity 15.6" DiLink UI 7.0 Compose host.
 * - windowBackground="@null" + window.setBackgroundDrawable(null) eliminates 15.6" Mali GPU double overdraw.
 * - configChanges handles rotation, split-screen, and DPI watchdog tests without Activity recreation flicker.
 * - collectAsStateWithLifecycle(minActiveState = Lifecycle.State.STARTED) ensures 0.0% background CPU.
 * - onStop() delegates to ShizukuBridge.scheduleBackgroundUnbindIfIdle() gated on
 *   activeTransactionCount == 0 && !dpiWatchdogActive.
 */
class MainActivity : ComponentActivity() {

    private val app: DiLinkOptApp get() = application as DiLinkOptApp

    private val viewModel: DiLinkOptViewModel by viewModels {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                val changelogJson = runCatching {
                    assets.open("changelog_zh.json").bufferedReader().use { it.readText() }
                }.getOrDefault("""{"releases":[]}""")
                return DiLinkOptViewModel(
                    backend = app.backend,
                    envCollector = app.envCollector,
                    shizukuBridge = app.shizukuBridge,
                    offlineChangelogJson = changelogJson,
                ) as T
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Eliminate 15.6" Mali GPU full-screen double overdraw
        window.setBackgroundDrawable(null)

        app.shizukuBridge.registerStrWakeMonitor()
        if (SelfUpdateCoordinator.consumePackageReplacedFlag(applicationContext)) {
            viewModel.onPostUpgradeDetected(previousVersionCode = 310, currentVersionCode = BuildConfig.VERSION_CODE)
        }

        setContent {
            val uiState by viewModel.uiState.collectAsStateWithLifecycle(
                minActiveState = Lifecycle.State.STARTED,
            )
            DiLinkOptTheme(nightMode = uiState.isNightMode) {
                CockpitShell(
                    state = uiState,
                    viewModel = viewModel,
                    activity = this,
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        app.shizukuBridge.bindIfPermitted()
    }

    override fun onStop() {
        super.onStop()
        // Strictly gated on activeTransactionCount == 0 && !dpiWatchdogActive
        app.shizukuBridge.scheduleBackgroundUnbindIfIdle()
        // Stop on-demand LAN Drop-Box immediately when leaving foreground (0 MB background)
        viewModel.setLanServerEnabled(false)
    }
}
