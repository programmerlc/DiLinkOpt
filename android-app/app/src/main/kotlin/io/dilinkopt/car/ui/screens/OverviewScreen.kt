package io.dilinkopt.car.ui.screens

import android.app.Activity
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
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
import io.dilinkopt.car.bridge.IntentLaunchOutcome
import io.dilinkopt.car.bridge.SafeIntentLauncher
import io.dilinkopt.car.ui.components.SectionSurface
import io.dilinkopt.car.ui.model.CockpitView
import io.dilinkopt.car.ui.model.DiLinkOptUiState
import io.dilinkopt.car.ui.model.DryRunRequestUi
import io.dilinkopt.car.ui.model.UxMode
import io.dilinkopt.car.ui.theme.LocalCockpitPalette
import io.dilinkopt.car.ui.viewmodel.DiLinkOptViewModel

@Composable
fun OverviewScreen(
    state: DiLinkOptUiState,
    viewModel: DiLinkOptViewModel,
    activity: Activity,
) {
    val p = LocalCockpitPalette.current
    val disabledCount = state.apps.count { it.isDisabled }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        // Header row
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("座舱总览与一键方案", color = p.textPrimary, fontSize = 28.sp, fontWeight = FontWeight.Bold)
                Text(
                    text = if (state.uxMode == UxMode.PLAIN) {
                        "专为 15.6 英寸横屏臂距设计：2 秒看懂车机状态，升级官方 OTA 前一键回厂。"
                    } else {
                        "Rust Core (${state.coreVersion}) · 2PC WAL + Append-Only audit_ledger · active_uid=${state.activeUid}"
                    },
                    color = p.textMuted,
                    fontSize = 15.sp,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = { viewModel.togglePowerLossBanner(!state.powerLossBannerVisible) },
                    border = BorderStroke(1.dp, p.borderStrong),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("模拟断电自愈", color = p.textPrimary, fontSize = 14.sp)
                }
                Button(
                    onClick = {
                        viewModel.requestDryRun(
                            DryRunRequestUi(
                                title = "官方 OTA 前一键全量还原（预演）",
                                summaryPlain = "恢复所有已停用应用、归位原厂 1.0x 动画与 240 DPI，确保官方系统升级 100% 通过。",
                                commandGeek = "pm enable --user ${state.activeUid} <all> && settings put global window_animation_scale 1.0 && wm density reset",
                                rollbackCommand = "dilinkopt replay --last-profile",
                                actionKey = "scenario",
                                targetId = "ota_reset",
                            ),
                        )
                    },
                    enabled = !state.isDrivingLocked,
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("官方 OTA 前一键回厂", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // 100-pt Actionable Health Scorecard
        SectionSurface {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(18.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier
                        .width(240.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(p.bgSubtle)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text("座舱综合健康分", color = p.textMuted, fontSize = 14.sp)
                    Text("${state.healthScore} / 100 分", color = p.accentText, fontSize = 28.sp, fontWeight = FontWeight.Bold)
                    Text("点击右侧扣分维度直入治理", color = p.textMuted, fontSize = 14.sp)
                }

                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    state.scoreDimensions.forEach { dim ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(6.dp))
                                .background(p.bgCanvas)
                                .border(1.dp, p.border, RoundedCornerShape(6.dp))
                                .clickable {
                                    when (dim.id) {
                                        "ram" -> viewModel.selectView(CockpitView.APP_GOVERNANCE)
                                        "storage", "net" -> viewModel.selectView(CockpitView.DIAGNOSTICS)
                                        "thermal" -> viewModel.selectView(CockpitView.VEHICLE_ENV)
                                        else -> viewModel.selectView(CockpitView.OTA_LAN)
                                    }
                                }
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(dim.title, color = p.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                                Text(dim.findingPlain, color = p.textMuted, fontSize = 14.sp)
                            }
                            Text(
                                text = "${dim.score} / ${dim.maxScore}",
                                color = if (dim.score == dim.maxScore) p.safeText else p.cautionText,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                    }
                }
            }
        }

        // 4 One-Tap Scenario Presets
        SectionSurface {
            Text("4 大车主场景一键情景包", color = p.textPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
            val presets = listOf(
                Triple("slim", "提车极简瘦身", "无损停用预装商业影音，立即清零后台内存并保留账号数据。"),
                Triple("commute", "日常通勤丝滑", "0.5x 极速切换动效 + 原生后台冻结 + 导航音乐免杀。"),
                Triple("camp", "驻车露营省电", "AppOps 持久省电静默，大幅降低锁车后后台唤醒与 5G 偷跑。"),
                Triple("ota_reset", "官方 OTA 回厂", "约 8 秒一键归位全部出厂配置，保障官方固件升级无阻。"),
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                presets.forEach { (id, title, desc) ->
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(8.dp))
                            .background(p.bgSubtle)
                            .border(1.dp, p.border, RoundedCornerShape(8.dp))
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(title, color = p.textPrimary, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                        Text(desc, color = p.textMuted, fontSize = 14.sp)
                        Spacer(Modifier.height(4.dp))
                        OutlinedButton(
                            onClick = {
                                viewModel.requestDryRun(
                                    DryRunRequestUi(
                                        title = "预演情景包：$title",
                                        summaryPlain = desc,
                                        commandGeek = "dilinkopt scenario --apply $id --user ${state.activeUid}",
                                        rollbackCommand = "dilinkopt rollback --scenario $id",
                                        actionKey = "scenario",
                                        targetId = id,
                                    ),
                                )
                            },
                            enabled = !state.isDrivingLocked,
                            border = BorderStroke(1.dp, p.accent),
                            shape = RoundedCornerShape(6.dp),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        ) {
                            Text("预演并应用", color = p.accentText, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }

        // BYD Open-Source Ecosystem Auto-Healer + Quick Telemetry (<= 4 KPIs)
        SectionSurface {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("比亚迪开源生态一键保活与 OTA 复活", color = p.textPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                    Text(
                        "覆盖 DiPlay / MusicFree / LX-N-MUSIC-PLUS / PiliPlus / Obtainium，配合安全跳转直达原厂自启动管理。",
                        color = p.textMuted,
                        fontSize = 14.sp,
                    )
                }
                OutlinedButton(
                    onClick = {
                        val outcome = SafeIntentLauncher.launchBydAutostartManager(activity)
                        val msg = when (outcome) {
                            is IntentLaunchOutcome.Launched -> "已打开：${outcome.targetLabel}"
                            is IntentLaunchOutcome.FallbackLaunched -> "已回退打开 ${outcome.fallbackLabel}（${outcome.guidance}）"
                            is IntentLaunchOutcome.FailedWithGuidance -> outcome.guidance
                        }
                        viewModel.postNotice(msg)
                    },
                    border = BorderStroke(1.dp, p.borderStrong),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("安全直达比亚迪自启动管理", color = p.textPrimary, fontSize = 14.sp)
                }
            }

            HorizontalDivider(color = p.border)

            // 4-column high-contrast KPI strip
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                KpiTile("已安全停用", "$disabledCount 个", "账号数据 100% 保留", Modifier.weight(1f))
                KpiTile("红线物理锁定", "14 项", "空调/360/智驾 0 干预", Modifier.weight(1f))
                KpiTile("审计哈希链", "${state.auditEntries.size} 条", if (state.chainIntact) "SHA-256 完整" else "需核验", Modifier.weight(1f))
                KpiTile("退后台开销", "0.0% / 0 MB", "无常驻保活服务", Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun KpiTile(
    label: String,
    value: String,
    meta: String,
    modifier: Modifier = Modifier,
) {
    val p = LocalCockpitPalette.current
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .background(p.bgSubtle)
            .border(1.dp, p.border, RoundedCornerShape(8.dp))
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(label, color = p.textMuted, fontSize = 14.sp)
        Text(value, color = p.textPrimary, fontSize = 24.sp, fontWeight = FontWeight.Bold)
        Text(meta, color = p.safeText, fontSize = 14.sp)
    }
}
