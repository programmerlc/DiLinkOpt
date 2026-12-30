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
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.dilinkopt.car.ui.components.SectionSurface
import io.dilinkopt.car.ui.components.StatusBanner
import io.dilinkopt.car.ui.model.CockpitView
import io.dilinkopt.car.ui.model.DiLinkOptUiState
import io.dilinkopt.car.ui.model.UxMode
import io.dilinkopt.car.ui.theme.LocalCockpitPalette
import io.dilinkopt.car.ui.theme.MonoCodeStyle
import io.dilinkopt.car.ui.viewmodel.DiLinkOptViewModel

@Composable
fun OtaLanScreen(
    state: DiLinkOptUiState,
    viewModel: DiLinkOptViewModel,
) {
    val p = LocalCockpitPalette.current
    val rollbackPreview = remember(state.apps, state.activeUid) {
        viewModel.getRollbackScriptPreview()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text("OTA 护航与手机扫码快传", color = p.textPrimary, fontSize = 28.sp, fontWeight = FontWeight.Bold)
        Text(
            text = if (state.uxMode == UxMode.PLAIN) {
                "手机浏览器扫码免装传包，离开本页立即关闭监听（后台 0 MB）；防投毒车友会配方自动拦截车控红线。"
            } else {
                "On-demand dilinkopt-lan (hyper 1 + fast_qr SVG, drop on leave) · Anti-poisoning .dilinkopt.json Redline sanitizer · POSIX 4-step rollback.txt"
            },
            color = p.textMuted,
            fontSize = 15.sp,
        )

        // On-Demand QR LAN Drop-Box
        SectionSurface {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("手机扫码免装传包（同一热点直连）", color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                    Text(
                        if (state.lanServerEnabled) "局域网投递盒运行中 · 6 位临时口令：${state.lanPinCode}（离开本页自动释放 0 MB）"
                        else "当前已关闭监听（后台严格 0.0% CPU / 0 MB 内存）",
                        color = if (state.lanServerEnabled) p.safeText else p.textMuted,
                        fontSize = 14.sp,
                    )
                }
                Switch(
                    checked = state.lanServerEnabled,
                    onCheckedChange = viewModel::setLanServerEnabled,
                )
            }
            if (state.lanServerEnabled) {
                StatusBanner(
                    text = "手机浏览器扫码直达局域网控制台，支持流式上传 .apk / .apks / .xapk（峰值内存 < 4 MB）与下载脱敏黑匣子。",
                    tone = p.accentText,
                    background = p.accentSoft,
                )
            }
        }

        // Anti-Poisoning Car-Club Profile Exchange
        SectionSurface {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("防投毒车友会配方交换（.dilinkopt.json）", color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                    Text("纯声明式操作清单（绝无 Shell 字符串），导入前强制过本机 BYD-Redline 红线清洗防火墙。", color = p.textMuted, fontSize = 14.sp)
                }
                Button(
                    onClick = viewModel::simulatePoisonedRecipeImport,
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("模拟导入并测试红线清洗", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                }
            }
            StatusBanner(
                text = state.recipeFirewallMessage,
                tone = p.safeText,
                background = p.safeSoft,
            )
        }

        // Sideload Options + Obtainium Mirror Link
        SectionSurface {
            Text("装包助手与开源好软 Obtainium 追更", color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("允许安装较老目标版本车机软件（Android 14+ SDK 兼容）", color = p.textPrimary, fontSize = 15.sp)
                Switch(checked = state.bypassLowTargetSdk, onCheckedChange = viewModel::setBypassLowTargetSdk)
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("允许保留数据退回稳定旧版本（降级安装）", color = p.textPrimary, fontSize = 15.sp)
                Switch(checked = state.allowDowngrade, onCheckedChange = viewModel::setAllowDowngrade)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton(
                    onClick = { viewModel.selectView(CockpitView.VERSION_CHANGELOG) },
                    border = BorderStroke(1.dp, p.accent),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("配置三源镜像策略（${state.updateSourcePolicy.label}）", color = p.accentText, fontSize = 14.sp)
                }
                Button(
                    onClick = { viewModel.postNotice("已按当前胜出镜像策略导出 Obtainium 开源清单 JSON") },
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("导出 Obtainium JSON", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // Plain-Text Atomic rollback.txt Preview
        SectionSurface {
            Text("纯文本 rollback.txt（不装软件也能恢复原厂）", color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(6.dp))
                    .background(p.bgCode)
                    .border(1.dp, p.border, RoundedCornerShape(6.dp))
                    .padding(14.dp),
            ) {
                Text(rollbackPreview, style = MonoCodeStyle, color = p.safeText)
            }
        }
    }
}
