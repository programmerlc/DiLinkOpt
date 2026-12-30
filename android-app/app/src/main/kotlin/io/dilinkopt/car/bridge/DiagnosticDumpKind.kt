package io.dilinkopt.car.bridge

/**
 * Strongly typed enum values passed across IDiLinkOptUserService.dumpReadOnlyDiagnostics(int).
 * Every command inside ShizukuUserService maps strictly to a fixed argv array with zero user input.
 */
object DiagnosticDumpKind {
    const val THERMAL_SERVICE = 1
    const val MEMINFO_SUMMARY = 2
    const val BLUETOOTH_A2DP_CODEC = 3
    const val ENV_RESTRICTED_PROPS = 4
    const val NOTIFICATION = 5
    const val NETSTATS = 6
    const val ALARM = 7
    const val BATTERYSTATS = 8
    const val AUDIO_FOCUS = 9
    const val MEDIA_SESSION = 10
    const val GFXINFO = 11
    const val ACTIVE_USER = 12
}
