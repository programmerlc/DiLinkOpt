package io.dilinkopt.car

import android.graphics.Bitmap
import android.graphics.PixelFormat
import io.dilinkopt.car.bridge.IconPipeline
import org.junit.Assert.assertEquals
import org.junit.Test

class IconPipelineTest {

    @Test
    fun `uses RGB_565 ONLY for non-adaptive strictly OPAQUE drawables`() {
        val config = IconPipeline.selectBitmapConfig(
            isAdaptiveIcon = false,
            opacity = PixelFormat.OPAQUE,
        )
        assertEquals(Bitmap.Config.RGB_565, config)
    }

    @Test
    fun `forces ARGB_8888 for AdaptiveIconDrawable even when opacity reports OPAQUE`() {
        val config = IconPipeline.selectBitmapConfig(
            isAdaptiveIcon = true,
            opacity = PixelFormat.OPAQUE,
        )
        assertEquals(Bitmap.Config.ARGB_8888, config)
    }

    @Test
    fun `forces ARGB_8888 for translucent and transparent non-adaptive icons`() {
        assertEquals(
            Bitmap.Config.ARGB_8888,
            IconPipeline.selectBitmapConfig(isAdaptiveIcon = false, opacity = PixelFormat.TRANSLUCENT),
        )
        assertEquals(
            Bitmap.Config.ARGB_8888,
            IconPipeline.selectBitmapConfig(isAdaptiveIcon = false, opacity = PixelFormat.TRANSPARENT),
        )
        assertEquals(
            Bitmap.Config.ARGB_8888,
            IconPipeline.selectBitmapConfig(isAdaptiveIcon = false, opacity = PixelFormat.UNKNOWN),
        )
    }
}
