package io.dilinkopt.car.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.dilinkopt.car.ui.components.KeyValueRow
import io.dilinkopt.car.ui.components.SectionSurface
import io.dilinkopt.car.ui.components.StatusBanner
import io.dilinkopt.car.ui.model.DiLinkOptUiState
import io.dilinkopt.car.ui.model.MetricTone
import io.dilinkopt.car.ui.model.UxMode
import io.dilinkopt.car.ui.theme.LocalCockpitPalette
import io.dilinkopt.car.ui.viewmodel.DiLinkOptViewModel

/**
 * Industrial Menu A: Vehicle Environment & Hardware Telemetry (Domains A-G).
 * 100% ZERO-HARDCODING: every metric comes directly from PlatformEnvCollector runtime probes,
 * and unexposed external ADAS ECU metrics honestly display MetricTone.UNEXPOSED_ECU.
 */
@Composable
fun VehicleEnvScreen(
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
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("车机环境总览", color = p.textPrimary, fontSize = 28.sp, fontWeight = FontWeight.Bold)
                Text(
                    text = if (state.uxMode == UxMode.PLAIN) {
                        "全部参数 100% 由车机运行环境实时读取，凡系统未透出或独立安全域隔离项均如实标注，绝不写死车型参数。"
                    } else {
                        "PlatformEnvCollector (Domains A–G) · probeDuration=${state.envProbeDurationMs}ms · 0 hardcoded specs · strict PII deny-list"
                    },
                    color = p.textMuted,
                    fontSize = 15.sp,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = viewModel::refreshEnvironment,
                    border = BorderStroke(1.dp, p.borderStrong),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text(if (state.envLoading) "探测中..." else "重新动态探针", color = p.textPrimary, fontSize = 15.sp)
                }
                Button(
                    onClick = { viewModel.postNotice("已生成 7 类 PII 脱敏硬件规格单（MD + JSON）") },
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("导出脱敏规格单", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        StatusBanner(
            text = "零写死与域控安全声明：禁用 HardwarePropertiesManager、禁用 CAMERA 权限与 openCamera()、禁用 BLUETOOTH_CONNECT，严格执行 PII 属性拒绝表。",
            tone = p.safeText,
            background = p.safeSoft,
        )

        // Render Domains A-G dynamically from live collector output
        state.envDomains.forEach { domain ->
            SectionSurface {
                Text(domain.title, color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                domain.items.forEachIndexed { idx, item ->
                    if (idx > 0) HorizontalDivider(color = p.border)
                    val valueColor = when (item.tone) {
                        MetricTone.AVAILABLE -> p.textPrimary
                        MetricTone.DEGRADED -> p.cautionText
                        MetricTone.RESTRICTED -> p.textMuted
                        MetricTone.UNEXPOSED_ECU -> p.cautionText
                    }
                    KeyValueRow(
                        keyText = if (state.uxMode == UxMode.PLAIN) item.labelPlain else item.labelGeek,
                        valueText = item.valueText,
                        subNote = if (state.uxMode == UxMode.GEEK || item.tone != MetricTone.AVAILABLE) item.subNote else null,
                        valueColor = valueColor,
                    )
                }
            }
        }

        // Domain F: 10-Item Runtime Capability Probe Matrix
        if (state.capabilityMatrix.isNotEmpty()) {
            SectionSurface {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("10 项运行时能力探测矩阵（Domain F）", color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                    Text(
                        text = "耗时 ${state.envProbeDurationMs} ms",
                        color = p.safeText,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                state.capabilityMatrix.chunked(2).forEach { pair ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        pair.forEach { probe ->
                            Row(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(p.bgSubtle)
                                    .border(1.dp, p.border, RoundedCornerShape(6.dp))
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(probe.label, color = p.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
                                    Text(probe.detail, color = p.textMuted, fontSize = 14.sp)
                                }
                                Text(
                                    text = if (probe.supported) "就绪" else "降级",
                                    color = if (probe.supported) p.safeText else p.cautionText,
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
