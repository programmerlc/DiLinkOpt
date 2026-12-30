package io.dilinkopt.car.bridge

import android.content.ComponentCallbacks2
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.PixelFormat
import android.graphics.drawable.AdaptiveIconDrawable
import android.graphics.drawable.Drawable
import android.util.LruCache
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.withContext

/**
 * Fixed-budget 8 MB hybrid app icon decode pipeline:
 * - Default LruCache cap: 8 MB; shrinks to 2 MB on onTrimMemory().
 * - Parallelism capped at Dispatchers.IO.limitedParallelism(3).
 * - Fixed 96x96px decode target.
 * - Hybrid Bitmap.Config selection:
 *   * RGB_565 (~18 KB) ONLY when drawable !is AdaptiveIconDrawable && opacity == PixelFormat.OPAQUE
 *   * ARGB_8888 (~36 KB) for ALL AdaptiveIconDrawable and translucent icons (prevents black rounded corners!)
 */
class IconPipeline(
    private val appContext: Context,
) {
    @OptIn(ExperimentalCoroutinesApi::class)
    private val decodeDispatcher = Dispatchers.IO.limitedParallelism(MAX_PARALLEL_DECODES)

    private val cache = object : LruCache<String, ImageBitmap>(DEFAULT_CACHE_BYTES) {
        override fun sizeOf(key: String, value: ImageBitmap): Int {
            // Conservative per-pixel estimate: 4 bytes/px for ARGB_8888
            return (value.width * value.height * 4).coerceAtLeast(1024)
        }
    }

    suspend fun loadAppIcon(packageName: String): ImageBitmap? {
        cache.get(packageName)?.let { return it }
        return withContext(decodeDispatcher) {
            cache.get(packageName)?.let { return@withContext it }
            val drawable = runCatching {
                appContext.packageManager.getApplicationIcon(packageName)
            }.getOrNull() ?: return@withContext null

            val bitmap = decodeDrawableToBitmap(drawable, ICON_SIZE_PX)
            val imageBitmap = bitmap.asImageBitmap()
            cache.put(packageName, imageBitmap)
            imageBitmap
        }
    }

    fun onTrimMemory(level: Int) {
        if (level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_MODERATE) {
            cache.resize(TRIMMED_CACHE_BYTES)
        }
    }

    fun restoreFullBudget() {
        cache.resize(DEFAULT_CACHE_BYTES)
    }

    fun currentMaxSizeBytes(): Int = cache.maxSize()

    private fun decodeDrawableToBitmap(drawable: Drawable, sizePx: Int): Bitmap {
        @Suppress("DEPRECATION")
        val config = selectBitmapConfig(
            isAdaptiveIcon = drawable is AdaptiveIconDrawable,
            opacity = drawable.opacity,
        )
        val bitmap = Bitmap.createBitmap(sizePx, sizePx, config)
        val canvas = Canvas(bitmap)
        drawable.setBounds(0, 0, sizePx, sizePx)
        drawable.draw(canvas)
        return bitmap
    }

    companion object {
        const val DEFAULT_CACHE_BYTES = 8 * 1024 * 1024 // 8 MB
        const val TRIMMED_CACHE_BYTES = 2 * 1024 * 1024 // 2 MB
        const val ICON_SIZE_PX = 96
        private const val MAX_PARALLEL_DECODES = 3

        /**
         * Pure testable hybrid config selector.
         * RGB_565 is permitted ONLY when the drawable is NOT an AdaptiveIconDrawable
         * AND reports PixelFormat.OPAQUE; everything else uses ARGB_8888.
         */
        fun selectBitmapConfig(isAdaptiveIcon: Boolean, opacity: Int): Bitmap.Config {
            return if (!isAdaptiveIcon && opacity == PixelFormat.OPAQUE) {
                Bitmap.Config.RGB_565
            } else {
                Bitmap.Config.ARGB_8888
            }
        }
    }
}
