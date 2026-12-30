package io.dilinkopt.car

import android.app.Application
import io.dilinkopt.car.backend.DiLinkOptBackend
import io.dilinkopt.car.backend.EngineFactory
import io.dilinkopt.car.backend.NativeDiLinkOptBackend
import io.dilinkopt.car.bridge.IconPipeline
import io.dilinkopt.car.bridge.PlatformEnvCollector
import io.dilinkopt.car.bridge.SelfUpdateCoordinator
import io.dilinkopt.car.bridge.ShizukuBridge

/**
 * Lightweight Application shell for < 150ms cold start.
 * All native/bridge collaborators are created lazily on first access,
 * and onTrimMemory shrinks IconPipeline from 8 MB -> 2 MB.
 */
class DiLinkOptApp : Application() {

    val shizukuBridge: ShizukuBridge by lazy {
        ShizukuBridge(
            appContext = applicationContext,
            onStrWakeDetected = { jumpMs ->
                backend.appendRuntimeLog(
                    level = "WARN",
                    module = "shizuku",
                    message = "检测到 BYD STR 休眠唤醒（跳变 ${jumpMs / 1000}s），已清理僵尸连接",
                )
            },
        )
    }

    val backend: DiLinkOptBackend by lazy {
        val delegate = EngineFactory.create(
            dataDir = filesDir.absolutePath,
            bridge = shizukuBridge,
        )
        NativeDiLinkOptBackend(delegate = delegate)
    }
    val envCollector: PlatformEnvCollector by lazy { PlatformEnvCollector(applicationContext) }
    val iconPipeline: IconPipeline by lazy { IconPipeline(applicationContext) }
    val selfUpdateCoordinator: SelfUpdateCoordinator by lazy { SelfUpdateCoordinator(applicationContext) }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        iconPipeline.onTrimMemory(level)
    }
}
