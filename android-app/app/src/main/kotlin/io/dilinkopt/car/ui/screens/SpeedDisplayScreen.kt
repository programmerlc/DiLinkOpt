package io.dilinkopt.car.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.dilinkopt.car.ui.components.SectionSurface
import io.dilinkopt.car.ui.components.SegmentedControl
import io.dilinkopt.car.ui.model.DiLinkOptUiState
import io.dilinkopt.car.ui.model.UxMode
import io.dilinkopt.car.ui.theme.LocalCockpitPalette
import io.dilinkopt.car.ui.theme.MonoCodeStyle
import io.dilinkopt.car.ui.viewmodel.DiLinkOptViewModel
import kotlinx.collections.immutable.persistentListOf

/**
 * Speed Boost & Safe Display DPI Scaling (ZERO continuous Sliders per ISO 15005).
 */
@Composable
fun SpeedDisplayScreen(
    state: DiLinkOptUiState,
    viewModel: DiLinkOptViewModel,
) {
    val p = LocalCockpitPalette.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text("流畅提速与安全显示", color = p.textPrimary, fontSize = 28.sp, fontWeight = FontWeight.Bold)
        Text(
            text = if (state.uxMode == UxMode.PLAIN) {
                "严格禁用精细滑块，全部采用防误触步进分段按钮；屏幕缩放自带 15 秒独立防黑屏看门狗。"
            } else {
                "Global Settings animation stepper · Cached Apps Freezer · Thermal-gated AOT (<55°C / 58°C trip) · CLOCK_BOOTTIME 15s DPI watchdog [204..288]"
            },
            color = p.textMuted,
            fontSize = 15.sp,
        )

        // Animation scale stepper (NO Slider!)
        SectionSurface {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("界面切换动效倍率", color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                    Text("缩短打开软件和切页动画等待，15.6 寸触控更干脆。", color = p.textMuted, fontSize = 14.sp)
                }
                SegmentedControl(
                    options = persistentListOf(
                        "0.5" to "0.5x 轻快档",
                        "0.75" to "0.75x 柔和",
                        "1.0" to "1.0x 原厂",
                    ),
                    selected = state.animationScale,
                    onSelect = viewModel::setAnimationScale,
                )
            }
            if (state.uxMode == UxMode.GEEK) {
                Text(
                    "settings put global window_animation_scale ${state.animationScale}",
                    style = MonoCodeStyle,
                    color = p.accentText,
                )
            }
        }

        // Cached Apps Freezer
        SectionSurface {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("系统原生深度省电冻结（Cached Apps Freezer）", color = p.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                    Text("开启 Android 官方底层冻结机制，闲置后台挂起零耗电，切回秒开。", color = p.textMuted, fontSize = 14.sp)
                }
                Switch(
                    checked = state.cachedAppsFreezerEnabled,
                    enabled = !state.isDrivingLocked,
                    onCheckedChange = viewModel::setCachedAppsFreezer,
                )
            }
        }

        // Safe DPI Scaling + 15s Independent CLOCK_BOOTTIME Watchdog
        SectionSurface {
            Text("安全屏幕缩放（15 秒独立防呆回滚看门狗）", color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
            Text(
                "当前生效：${state.currentDpi} DPI（安全限幅 204–288 DPI，严禁修改物理分辨率 wm size；修改前先原子落盘 wm density reset）。",
                color = p.textMuted,
                fontSize = 14.sp,
            )

            SegmentedControl(
                options = persistentListOf(
                    204 to "0.85x 视野更广 (204)",
                    240 to "1.00x 原厂标准 (240)",
                    264 to "1.10x 字体稍大 (264)",
                    288 to "1.20x 大字护眼 (288)",
                ),
                selected = state.currentDpi,
                onSelect = viewModel::applySafeDpiWithWatchdog,
                modifier = Modifier.fillMaxWidth(),
            )

            if (state.dpiWatchdogSecondsLeft > 0) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(p.cautionSoft)
                        .border(1.dp, p.caution, RoundedCornerShape(8.dp))
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "独立 CLOCK_BOOTTIME 看门狗计时中：${state.dpiWatchdogSecondsLeft} 秒后自动还原原厂 DPI",
                            color = p.cautionText,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.weight(1f),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedButton(
                                onClick = viewModel::revertDpiNow,
                                border = BorderStroke(1.dp, p.caution),
                                shape = RoundedCornerShape(6.dp),
                                modifier = Modifier.heightIn(min = 52.dp),
                            ) {
                                Text("立即回退原厂", color = p.cautionText, fontSize = 14.sp)
                            }
                            Button(
                                onClick = viewModel::confirmDpiWatchdog,
                                colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                                shape = RoundedCornerShape(6.dp),
                                modifier = Modifier.heightIn(min = 52.dp),
                            ) {
                                Text("画面清晰，保留缩放", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(3.dp))
                            .background(p.bgSubtle),
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth(fraction = (state.dpiWatchdogSecondsLeft / 15f).coerceIn(0f, 1f))
                                .height(6.dp)
                                .background(p.caution),
                        )
                    }
                }
            }
        }
    }
}
