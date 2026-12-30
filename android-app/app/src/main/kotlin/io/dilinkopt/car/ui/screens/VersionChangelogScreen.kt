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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.dilinkopt.car.BuildConfig
import io.dilinkopt.car.ui.components.SectionSurface
import io.dilinkopt.car.ui.components.SegmentedControl
import io.dilinkopt.car.ui.components.StatusBanner
import io.dilinkopt.car.ui.model.DiLinkOptUiState
import io.dilinkopt.car.ui.model.UpdateSourcePolicy
import io.dilinkopt.car.ui.model.UxMode
import io.dilinkopt.car.ui.theme.LocalCockpitPalette
import io.dilinkopt.car.ui.viewmodel.DiLinkOptViewModel
import kotlinx.collections.immutable.persistentListOf

@Composable
fun VersionChangelogScreen(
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
                Text("版本更新与离线历史记录", color = p.textPrimary, fontSize = 28.sp, fontWeight = FontWeight.Bold)
                Text(
                    text = if (state.uxMode == UxMode.PLAIN) {
                        "同包名固定证书原地丝滑升级，升级后首次驻车自动展示跨版合并更新说明。"
                    } else {
                        "io.dilinkopt.car v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) · Core ${state.coreVersion} · 3-stage self-upgrade · assets/changelog_zh.json"
                    },
                    color = p.textMuted,
                    fontSize = 15.sp,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = { viewModel.onPostUpgradeDetected(previousVersionCode = 200, currentVersionCode = 320) },
                    border = BorderStroke(1.dp, p.borderStrong),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("演练跨版合并 What's New", color = p.textPrimary, fontSize = 14.sp)
                }
                Button(
                    onClick = { viewModel.probeUpdateSources(simulateAllFail = false) },
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("三源错峰测速", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // Three-source staggered failover configuration
        SectionSurface {
            Text("Obtainium 与三源错峰更新配置（仅限 https://）", color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = state.mirrorUrlInput,
                    onValueChange = viewModel::updateMirrorUrl,
                    placeholder = { Text("自定义 HTTPS 镜像前缀，例如 https://gh-proxy.org/", fontSize = 14.sp) },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(
                    onClick = { viewModel.probeUpdateSources(simulateAllFail = true) },
                    border = BorderStroke(1.dp, p.caution),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("模拟全失效诊断", color = p.cautionText, fontSize = 14.sp)
                }
            }

            SegmentedControl(
                options = persistentListOf(
                    UpdateSourcePolicy.STAGGERED_GITHUB_FIRST to "错峰并发（GitHub优先）",
                    UpdateSourcePolicy.MIRROR_FIRST_5G to "国内5G（镜像优先）",
                    UpdateSourcePolicy.STRICT_SEQUENTIAL to "严格串行",
                ),
                selected = state.updateSourcePolicy,
                onSelect = viewModel::selectUpdateSourcePolicy,
                modifier = Modifier.fillMaxWidth(),
            )

            state.mirrorProbeReport?.let { report ->
                StatusBanner(
                    text = "${report.winnerSource} (${report.latencyMs}ms)\n${report.diagnostics.joinToString("\n")}",
                    tone = if (report.success) p.safeText else p.dangerText,
                    background = if (report.success) p.safeSoft else p.dangerSoft,
                )
            }
        }

        // Offline Historical Changelog Timeline
        SectionSurface {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("离线历史版本时间轴", color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                SegmentedControl(
                    options = persistentListOf(
                        "all" to "全部",
                        "feat" to "新功能",
                        "opt" to "优化",
                        "sec" to "安全修复",
                    ),
                    selected = state.changelogCategoryFilter,
                    onSelect = viewModel::selectChangelogCategory,
                )
            }

            state.changelogReleases.forEach { rel ->
                val filteredItems = rel.items.filter {
                    state.changelogCategoryFilter == "all" || it.category == state.changelogCategoryFilter
                }
                if (filteredItems.isNotEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(p.bgSubtle)
                            .border(1.dp, p.border, RoundedCornerShape(8.dp))
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = "v${rel.versionName} · ${if (state.uxMode == UxMode.PLAIN) rel.titlePlain else rel.titleGeek}",
                                color = p.accentText,
                                fontSize = 17.sp,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(rel.releaseDate, color = p.textMuted, fontSize = 14.sp)
                        }
                        HorizontalDivider(color = p.border)
                        filteredItems.forEach { item ->
                            val badge = when (item.category) {
                                "feat" -> "【新功能】"
                                "opt" -> "【优化】"
                                else -> "【安全修复】"
                            }
                            Text(
                                text = "$badge ${if (state.uxMode == UxMode.PLAIN) item.plain else item.geek}",
                                color = p.textPrimary,
                                fontSize = 15.sp,
                            )
                        }
                    }
                }
            }
        }
    }
}
