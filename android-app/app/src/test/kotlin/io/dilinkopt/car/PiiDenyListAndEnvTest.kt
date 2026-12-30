package io.dilinkopt.car

import io.dilinkopt.car.backend.NativeDiLinkOptBackend
import io.dilinkopt.car.bridge.MetricState
import io.dilinkopt.car.bridge.PiiDenyList
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PiiDenyListAndEnvTest {

    @Test
    fun `PII deny-list blocks all sensitive vehicle and hardware identifiers`() {
        val forbiddenKeys = listOf(
            "ro.serialno",
            "ro.boot.serialno",
            "persist.byd.vin",
            "ro.ril.imei",
            "persist.radio.iccid",
            "ro.telephony.imsi",
            "ro.wifi.mac",
            "persist.service.btaddr",
            "ro.cdma.meid",
            "ro.vendor.udid",
            "settings.secure.android_id",
            "persist.wifi.bssid",
            "",
            "   ",
        )
        for (key in forbiddenKeys) {
            assertTrue("Expected forbidden key to be blocked: $key", PiiDenyList.isForbiddenProperty(key))
        }
    }

    @Test
    fun `PII deny-list allows approved non-PII DiLink environment keys`() {
        val allowedKeys = listOf(
            "ro.build.display.id",
            "ro.build.version.incremental",
            "ro.build.version.security_patch",
            "ro.board.platform",
            "ro.soc.model",
            "ro.product.model",
            "persist.sys.version",
            "persist.sys.mcu_version",
            "ro.boot.vbmeta.device_state",
            "ro.boot.slot_suffix",
            "ro.boot.verifiedbootstate",
        )
        for (key in allowedKeys) {
            assertFalse("Expected non-PII key to be permitted: $key", PiiDenyList.isForbiddenProperty(key))
        }
    }

    @Test
    fun `filterSafeProperties strips all PII entries while keeping safe metadata`() {
        val raw = mapOf(
            "ro.product.model" to "BYD_DILINK",
            "ro.serialno" to "SN123456",
            "persist.byd.vin" to "LC0CE4CB1R0000001",
            "ro.boot.slot_suffix" to "_a",
        )
        val filtered = PiiDenyList.filterSafeProperties(raw)
        assertEquals(2, filtered.size)
        assertEquals("BYD_DILINK", filtered["ro.product.model"])
        assertEquals("_a", filtered["ro.boot.slot_suffix"])
    }

    @Test
    fun `UnexposedIsolatedEcu defaults to honest Chinese isolated domain message`() {
        val ecu = MetricState.UnexposedIsolatedEcu()
        assertTrue(ecu.reason.contains("系统未透出"))
    }

    @Test
    fun `sanitizePiiText redacts VIN phone MAC IP and token values`() {
        val backend = NativeDiLinkOptBackend()
        val input = "VIN=LC0CE4CB1R0000001 phone=13800138000 mac=AA:BB:CC:DD:EE:FF ip=192.168.43.108 token=secret123"
        val (redacted, count) = backend.sanitizePiiText(input)
        assertTrue(count >= 5)
        assertFalse(redacted.contains("LC0CE4CB1R0000001"))
        assertFalse(redacted.contains("13800138000"))
        assertFalse(redacted.contains("AA:BB:CC:DD:EE:FF"))
        assertFalse(redacted.contains("192.168.43.108"))
        assertFalse(redacted.contains("secret123"))
        assertTrue(redacted.contains("[REDACTED_VIN]"))
        assertTrue(redacted.contains("[REDACTED_PHONE]"))
        assertTrue(redacted.contains("[REDACTED_MAC]"))
        assertTrue(redacted.contains("[REDACTED_IP]"))
    }
}
