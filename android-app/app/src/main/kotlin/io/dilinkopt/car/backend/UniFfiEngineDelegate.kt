package io.dilinkopt.car.backend

import io.dilinkopt.car.bridge.ShizukuBridge
import io.dilinkopt.car.bridge.ShizukuPrivilegeShellCallback
import uniffi.dilinkopt_ffi.FfiDiLinkOptEngine
import uniffi.dilinkopt_ffi.PrivilegeShellCallback
import uniffi.dilinkopt_ffi.openEngine

/**
 * Live Rust core delegate (`libdilinkopt_ffi.so` via UniFFI 0.33 + JNA 5.18.1).
 * Driving lock and version are owned by the Rust engine; privileged actions reach the device
 * through [privilegeCallback] -> typed [io.dilinkopt.car.IDiLinkOptUserService] whitelist.
 */
class UniFfiEngineDelegate(
    val engine: FfiDiLinkOptEngine,
    val privilegeCallback: PrivilegeShellCallback,
) : NativeDiLinkOptBackend.EngineDelegate {
    override val isNative: Boolean = true
    override fun coreVersion(): String = engine.engineVersion()
    override fun setDrivingLock(locked: Boolean) = engine.setDrivingLock(locked)
    override fun isDrivingLocked(): Boolean = engine.isDrivingLockActive()
    override fun activeTransactionCount(): Int = engine.activeTransactionCount().toInt()
    override fun canSafelyUnbindUserService(): Boolean = engine.canSafelyUnbindUserService()
}

object EngineFactory {
    /**
     * Android device runtime ALWAYS gets the live Rust engine. If the arm64 `.so` / JNA cannot load
     * (desktop JVM unit tests) or the engine fails to open, falls back to the pure-Kotlin stub so the
     * HMI stays usable in read-only degraded form instead of crashing.
     */
    fun create(dataDir: String, bridge: ShizukuBridge?): NativeDiLinkOptBackend.EngineDelegate =
        try {
            val engine = openEngine(dataDir, true)
            UniFfiEngineDelegate(
                engine = engine,
                privilegeCallback = ShizukuPrivilegeShellCallback { bridge?.currentServiceOrNull() },
            )
        } catch (_: Throwable) {
            NativeDiLinkOptBackend.PureKotlinStubEngine()
        }
}
