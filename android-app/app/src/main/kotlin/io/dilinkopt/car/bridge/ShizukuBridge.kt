package io.dilinkopt.car.bridge

import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import android.os.SystemClock
import io.dilinkopt.car.BuildConfig
import io.dilinkopt.car.IDiLinkOptUserService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import rikka.shizuku.Shizuku
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

enum class ShizukuBridgeState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    READ_ONLY_DEGRADED,
}

/**
 * Application-scoped Shizuku UserService bridge with BYD real-vehicle hardening:
 * - UserServiceArgs.daemon(false).version(BuildConfig.VERSION_CODE)
 * - 2s end-to-end pingUserService() heartbeat before write batches (BYD 2609+ HELPER_DOWN defense)
 * - IBinder.DeathRecipient exponential backoff (250 -> 500 -> 1000ms) + 3-strike 60s circuit breaker
 * - onStop() delayed unbind strictly gated on activeTransactionCount == 0 && !dpiWatchdogActive
 *   (protects in-flight operations when 360 AVM preempts the screen > 10s)
 * - STR ACTION_SCREEN_ON wake callback flushing stale sockets when elapsedRealtime jumps > 30s
 */
class ShizukuBridge(
    private val appContext: Context,
    private val onStrWakeDetected: (elapsedJumpMs: Long) -> Unit = {},
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _state = MutableStateFlow(ShizukuBridgeState.DISCONNECTED)
    val state: StateFlow<ShizukuBridgeState> = _state.asStateFlow()

    @Volatile
    private var service: IDiLinkOptUserService? = null

    private val activeTransactionCount = AtomicInteger(0)
    private val dpiWatchdogActive = AtomicBoolean(false)

    private val crashTimestampsMs = ArrayDeque<Long>()
    private var unbindJob: Job? = null
    private var lastScreenOnCheckElapsedMs: Long = SystemClock.elapsedRealtime()
    private var screenReceiverRegistered = false

    private val userServiceArgs = Shizuku.UserServiceArgs(
        ComponentName(appContext.packageName, ShizukuUserService::class.java.name),
    )
        .daemon(false)
        .processNameSuffix("user_service")
        .debuggable(BuildConfig.DEBUG)
        .version(BuildConfig.VERSION_CODE)

    private val deathRecipient = IBinder.DeathRecipient {
        service = null
        handleServiceDeath()
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            if (binder == null || !binder.pingBinder()) {
                _state.value = ShizukuBridgeState.READ_ONLY_DEGRADED
                return
            }
            try {
                binder.linkToDeath(deathRecipient, 0)
            } catch (_: Throwable) {
                // Binder died before linkToDeath completed.
            }
            service = IDiLinkOptUserService.Stub.asInterface(binder)
            _state.value = ShizukuBridgeState.CONNECTED
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service = null
            if (_state.value == ShizukuBridgeState.CONNECTED) {
                _state.value = ShizukuBridgeState.DISCONNECTED
            }
        }
    }

    private val screenOnReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != Intent.ACTION_SCREEN_ON) return
            val nowElapsed = SystemClock.elapsedRealtime()
            val deltaMs = nowElapsed - lastScreenOnCheckElapsedMs
            lastScreenOnCheckElapsedMs = nowElapsed
            if (deltaMs > STR_WAKE_THRESHOLD_MS) {
                // BYD STR wake detected: flush stale connections and verify liveness asynchronously.
                onStrWakeDetected(deltaMs)
                scope.launch {
                    val alive = pingUserService()
                    if (!alive && _state.value == ShizukuBridgeState.CONNECTED) {
                        _state.value = ShizukuBridgeState.READ_ONLY_DEGRADED
                    }
                }
            }
        }
    }

    fun registerStrWakeMonitor() {
        if (screenReceiverRegistered) return
        try {
            appContext.registerReceiver(
                screenOnReceiver,
                IntentFilter(Intent.ACTION_SCREEN_ON),
                Context.RECEIVER_NOT_EXPORTED,
            )
            lastScreenOnCheckElapsedMs = SystemClock.elapsedRealtime()
            screenReceiverRegistered = true
        } catch (_: Throwable) {
            // Best-effort registration; never crash app startup.
        }
    }

    fun isShizukuPermissionGranted(): Boolean {
        return try {
            Shizuku.pingBinder() &&
                Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        } catch (_: Throwable) {
            false
        }
    }

    fun bindIfPermitted() {
        unbindJob?.cancel()
        if (!isShizukuPermissionGranted()) {
            _state.value = ShizukuBridgeState.READ_ONLY_DEGRADED
            return
        }
        if (service != null) {
            _state.value = ShizukuBridgeState.CONNECTED
            return
        }
        _state.value = ShizukuBridgeState.CONNECTING
        try {
            Shizuku.bindUserService(userServiceArgs, serviceConnection)
        } catch (_: Throwable) {
            _state.value = ShizukuBridgeState.READ_ONLY_DEGRADED
        }
    }

    /**
     * End-to-end 2s liveness heartbeat before every write batch (defends against 2609+ HELPER_DOWN).
     */
    suspend fun pingUserService(): Boolean = withContext(Dispatchers.IO) {
        val current = service ?: return@withContext false
        withTimeoutOrNull(PING_TIMEOUT_MS) {
            try {
                current.ping()
            } catch (_: Throwable) {
                false
            }
        } ?: false
    }

    fun beginTransaction() {
        activeTransactionCount.incrementAndGet()
        unbindJob?.cancel()
    }

    fun endTransaction() {
        val remaining = activeTransactionCount.decrementAndGet().coerceAtLeast(0)
        if (remaining == 0 && !dpiWatchdogActive.get()) {
            // Safe to release if UI already went background while transaction finished.
        }
    }

    fun setDpiWatchdogActive(active: Boolean) {
        dpiWatchdogActive.set(active)
        if (active) {
            unbindJob?.cancel()
        }
    }

    fun activeTransactions(): Int = activeTransactionCount.get()

    fun isDpiWatchdogActive(): Boolean = dpiWatchdogActive.get()

    /**
     * Called from Activity.onStop(). Strictly gated on:
     *   activeTransactionCount == 0 && !dpiWatchdogActive
     * Prevents 360 AVM preemption (> 10s) from severing an active freeze/AOT transaction.
     */
    fun scheduleBackgroundUnbindIfIdle() {
        unbindJob?.cancel()
        unbindJob = scope.launch {
            delay(BACKGROUND_UNBIND_DELAY_MS)
            if (canSafelyUnbind()) {
                unbindNow()
            }
        }
    }

    internal fun canSafelyUnbind(): Boolean =
        activeTransactionCount.get() == 0 && !dpiWatchdogActive.get()

    fun unbindNow() {
        val current = service
        service = null
        try {
            current?.destroy()
        } catch (_: Throwable) {
            // Ignore remote death during teardown.
        }
        try {
            Shizuku.unbindUserService(userServiceArgs, serviceConnection, true)
        } catch (_: Throwable) {
            // Safe fallback if Shizuku binder is already gone.
        }
        if (_state.value != ShizukuBridgeState.READ_ONLY_DEGRADED) {
            _state.value = ShizukuBridgeState.DISCONNECTED
        }
    }

    fun currentServiceOrNull(): IDiLinkOptUserService? = service

    private fun handleServiceDeath() {
        val now = SystemClock.elapsedRealtime()
        val strikes = recordCrashAndCountRecent(now)
        if (strikes >= CIRCUIT_BREAKER_STRIKES) {
            _state.value = ShizukuBridgeState.READ_ONLY_DEGRADED
            return
        }
        val backoffMs = BACKOFF_MS_STEPS[(strikes - 1).coerceIn(0, BACKOFF_MS_STEPS.lastIndex)]
        scope.launch {
            delay(backoffMs)
            if (isShizukuPermissionGranted()) {
                bindIfPermitted()
            } else {
                _state.value = ShizukuBridgeState.READ_ONLY_DEGRADED
            }
        }
    }

    internal fun recordCrashAndCountRecent(nowMs: Long): Int {
        synchronized(crashTimestampsMs) {
            while (crashTimestampsMs.isNotEmpty() && nowMs - crashTimestampsMs.first() > CIRCUIT_BREAKER_WINDOW_MS) {
                crashTimestampsMs.removeFirst()
            }
            crashTimestampsMs.addLast(nowMs)
            return crashTimestampsMs.size
        }
    }

    companion object {
        private const val PING_TIMEOUT_MS = 2_000L
        private const val BACKGROUND_UNBIND_DELAY_MS = 10_000L
        private const val STR_WAKE_THRESHOLD_MS = 30_000L
        private const val CIRCUIT_BREAKER_WINDOW_MS = 60_000L
        private const val CIRCUIT_BREAKER_STRIKES = 3
        private val BACKOFF_MS_STEPS = longArrayOf(250L, 500L, 1_000L)
    }
}
