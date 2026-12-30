package io.dilinkopt.car.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/**
 * Exact approved Night & Day color tokens from docs/03-ui-prototype-preview.html.
 * WCAG AA >= 4.5:1 contrast, zero Modifier.blur(), zero scrolling shadowElevation > 0.
 */
@Immutable
data class CockpitPalette(
    val isNight: Boolean,
    val bgCanvas: Color,
    val bgSurface: Color,
    val bgSubtle: Color,
    val bgHover: Color,
    val bgCode: Color,
    val border: Color,
    val borderStrong: Color,
    val textPrimary: Color,
    val textMuted: Color,
    val accent: Color,
    val accentText: Color,
    val accentOn: Color,
    val accentSoft: Color,
    val safe: Color,
    val safeText: Color,
    val safeSoft: Color,
    val caution: Color,
    val cautionText: Color,
    val cautionSoft: Color,
    val danger: Color,
    val dangerSolid: Color,
    val dangerText: Color,
    val dangerOn: Color,
    val dangerSoft: Color,
)

val NightCockpitPalette = CockpitPalette(
    isNight = true,
    bgCanvas = Color(0xFF0D1014),
    bgSurface = Color(0xFF151A21),
    bgSubtle = Color(0xFF1B222C),
    bgHover = Color(0xFF212A36),
    bgCode = Color(0xFF0A0D11),
    border = Color(0x14FFFFFF),
    borderStrong = Color(0x29FFFFFF),
    textPrimary = Color(0xFFF2F5F8),
    textMuted = Color(0xFF94A3B8),
    accent = Color(0xFF0EA5A8),
    accentText = Color(0xFF22D3EE),
    accentOn = Color(0xFF061316),
    accentSoft = Color(0x260EA5A8),
    safe = Color(0xFF10B981),
    safeText = Color(0xFF34D399),
    safeSoft = Color(0x2110B981),
    caution = Color(0xFFF59E0B),
    cautionText = Color(0xFFFBBF24),
    cautionSoft = Color(0x24F59E0B),
    danger = Color(0xFFEF4444),
    dangerSolid = Color(0xFFDC2626),
    dangerText = Color(0xFFF87171),
    dangerOn = Color(0xFFFFFFFF),
    dangerSoft = Color(0x26EF4444),
)

val DayCockpitPalette = CockpitPalette(
    isNight = false,
    bgCanvas = Color(0xFFF4F6F8),
    bgSurface = Color(0xFFFFFFFF),
    bgSubtle = Color(0xFFEDF1F5),
    bgHover = Color(0xFFE4EAF0),
    bgCode = Color(0xFFF1F5F9),
    border = Color(0x1A0F172A),
    borderStrong = Color(0x330F172A),
    textPrimary = Color(0xFF111827),
    textMuted = Color(0xFF4B5563),
    accent = Color(0xFF0F766E),
    accentText = Color(0xFF0F766E),
    accentOn = Color(0xFFFFFFFF),
    accentSoft = Color(0x1A0F766E),
    safe = Color(0xFF059669),
    safeText = Color(0xFF047857),
    safeSoft = Color(0x1A047857),
    caution = Color(0xFFD97706),
    cautionText = Color(0xFFB45309),
    cautionSoft = Color(0x1AB45309),
    danger = Color(0xFFDC2626),
    dangerSolid = Color(0xFFB91C1C),
    dangerText = Color(0xFFB91C1C),
    dangerOn = Color(0xFFFFFFFF),
    dangerSoft = Color(0x1AB91C1C),
)

val LocalCockpitPalette = staticCompositionLocalOf { NightCockpitPalette }

/**
 * Industrial Car HMI Typography (65-75cm arm reach):
 * STRICT FLOOR: 14sp minimum (14sp / 16sp / 22sp / 28sp) with tabular-nums (`tnum`).
 */
val CockpitTypography = Typography(
    displaySmall = TextStyle(
        fontSize = 28.sp,
        lineHeight = 34.sp,
        fontWeight = FontWeight.Bold,
        fontFeatureSettings = "tnum",
    ),
    headlineSmall = TextStyle(
        fontSize = 22.sp,
        lineHeight = 28.sp,
        fontWeight = FontWeight.Bold,
        fontFeatureSettings = "tnum",
    ),
    titleMedium = TextStyle(
        fontSize = 16.sp,
        lineHeight = 22.sp,
        fontWeight = FontWeight.SemiBold,
        fontFeatureSettings = "tnum",
    ),
    bodyLarge = TextStyle(
        fontSize = 16.sp,
        lineHeight = 24.sp,
        fontWeight = FontWeight.Normal,
        fontFeatureSettings = "tnum",
    ),
    bodyMedium = TextStyle(
        fontSize = 14.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.Normal,
        fontFeatureSettings = "tnum",
    ),
    labelLarge = TextStyle(
        fontSize = 16.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.SemiBold,
        fontFeatureSettings = "tnum",
    ),
    labelMedium = TextStyle(
        fontSize = 14.sp,
        lineHeight = 18.sp,
        fontWeight = FontWeight.Medium,
        fontFeatureSettings = "tnum",
    ),
)

val MonoCodeStyle = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontSize = 14.sp,
    lineHeight = 20.sp,
    fontFeatureSettings = "tnum",
)

@Composable
fun DiLinkOptTheme(
    nightMode: Boolean,
    content: @Composable () -> Unit,
) {
    val palette = if (nightMode) NightCockpitPalette else DayCockpitPalette
    val colorScheme = if (nightMode) {
        darkColorScheme(
            primary = palette.accent,
            onPrimary = palette.accentOn,
            background = palette.bgCanvas,
            onBackground = palette.textPrimary,
            surface = palette.bgSurface,
            onSurface = palette.textPrimary,
            surfaceVariant = palette.bgSubtle,
            onSurfaceVariant = palette.textMuted,
            outline = palette.borderStrong,
            error = palette.danger,
            onError = palette.dangerOn,
        )
    } else {
        lightColorScheme(
            primary = palette.accent,
            onPrimary = palette.accentOn,
            background = palette.bgCanvas,
            onBackground = palette.textPrimary,
            surface = palette.bgSurface,
            onSurface = palette.textPrimary,
            surfaceVariant = palette.bgSubtle,
            onSurfaceVariant = palette.textMuted,
            outline = palette.borderStrong,
            error = palette.danger,
            onError = palette.dangerOn,
        )
    }

    CompositionLocalProvider(LocalCockpitPalette provides palette) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = CockpitTypography,
            content = content,
        )
    }
}
