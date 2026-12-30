package io.dilinkopt.car;

/**
 * Strictly typed whitelist AIDL contract for DiLinkOpt Shizuku UserService (UID 2000).
 *
 * SECURITY INVARIANT:
 * - ZERO generic exec(String) or arbitrary shell evaluation methods.
 * - Every method validates package names, allowlisted keys, and bounded numeric ranges
 *   inside ShizukuUserService before invoking fixed argv commands.
 */
interface IDiLinkOptUserService {
    /** Standard Shizuku UserService lifecycle destructor. */
    void destroy() = 16777114;

    /** End-to-end 2s liveness heartbeat (defends against BYD 2609+ HELPER_DOWN). */
    boolean ping() = 1;

    /** Tier A / restore package enable-disable via fixed pm argv. */
    int setApplicationEnabledSetting(String packageName, int newState, int flags, int userId) = 2;

    /** Force-stop package process cleanly for active user. */
    int forceStopPackage(String packageName, int userId) = 3;

    /** Tier B: uninstall updated system app delta back to factory /system image. */
    int uninstallSystemUpdate(String packageName, int userId) = 4;

    /** Persistent AppOps background & wakelock governance. */
    int setAppOpsMode(String packageName, String opName, String mode, int userId) = 5;

    /** Session standby bucket boost (honestly annotated as potentially reset across reboots). */
    int setStandbyBucket(String packageName, String bucket, int userId) = 6;

    /** Allowlisted Settings.Global mutation (animation scales & cached_apps_freezer ONLY). */
    int putGlobalSetting(String key, String value) = 7;

    /** Bounded display density mutation ([204, 288] or <= 0 to reset). Never wm size. */
    int setDisplayDensity(int densityDpi) = 8;

    /** Thermal-gated parked AOT profile compilation or reset. */
    int compilePackageAot(String packageName, String mode, boolean reset) = 9;

    /** Safe system cache trim via pm trim-caches. */
    int trimCaches(long targetFreeBytes) = 10;

    /** Enum-gated read-only diagnostics with 2s timeout and zero user input interpolation. */
    String dumpReadOnlyDiagnostics(int dumpKindEnum) = 11;
}
