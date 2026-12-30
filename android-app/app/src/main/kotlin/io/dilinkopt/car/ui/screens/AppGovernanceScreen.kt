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
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.dilinkopt.car.bridge.IntentLaunchOutcome
import io.dilinkopt.car.bridge.SafeIntentLauncher
import io.dilinkopt.car.ui.components.HoldToConfirmButton
import io.dilinkopt.car.ui.components.KeyValueRow
import io.dilinkopt.car.ui.components.SectionSurface
import io.dilinkopt.car.ui.components.SegmentedControl
import io.dilinkopt.car.ui.components.StatusBanner
import io.dilinkopt.car.ui.model.DiLinkOptUiState
import io.dilinkopt.car.ui.model.DryRunRequestUi
import io.dilinkopt.car.ui.model.ManagedAppUi
import io.dilinkopt.car.ui.model.RiskTier
import io.dilinkopt.car.ui.model.UxMode
import io.dilinkopt.car.ui.theme.LocalCockpitPalette
import io.dilinkopt.car.ui.viewmodel.DiLinkOptViewModel
import kotlinx.collections.immutable.persistentListOf

@Composable
fun AppGovernanceScreen(
    state: DiLinkOptUiState,
    viewModel: DiLinkOptViewModel,
    activity: Activity,
) {
    val p = LocalCockpitPalette.current
    val filteredApps = remember(state.apps, state.appSearchQuery, state.appRiskFilter) {
        val q = state.appSearchQuery.trim().lowercase()
        state.apps.filter { app ->
            val matchesFilter = state.appRiskFilter == null || app.riskTier == state.appRiskFilter
            val matchesQuery = q.isEmpty() ||
                app.displayName.lowercase().contains(q) ||
                app.packageName.lowercase().contains(q)
            matchesFilter && matchesQuery
        }
    }
    val selectedApp = filteredApps.firstOrNull { it.packageName == state.selectedPackageName }
        ?: filteredApps.firstOrNull()

    Row(modifier = Modifier.fillMaxSize()) {
        // Left Master List Pane (LazyColumn with key + contentType, ZERO shadowElevation)
        Column(
            modifier = Modifier
                .weight(0.42f)
                .fillMaxHeight()
                .background(p.bgSurface)
                .border(1.dp, p.border)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("应用治理与两档冻结", color = p.textPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
            OutlinedTextField(
                value = state.appSearchQuery,
                onValueChange = viewModel::updateAppSearch,
                placeholder = { Text("搜索应用名或包名", fontSize = 14.sp) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            SegmentedControl(
                options = persistentListOf(
                    null to "全部",
                    RiskTier.SAFE to "安全",
                    RiskTier.CAUTION to "谨慎",
                    RiskTier.BYD_REDLINE to "红线",
                ),
                selected = state.appRiskFilter,
                onSelect = viewModel::selectAppRiskFilter,
                modifier = Modifier.fillMaxWidth(),
            )

            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                items(
                    items = filteredApps,
                    key = { it.packageName },
                    contentType = { it.riskTier },
                ) { app ->
                    AppListRow(
                        app = app,
                        selected = app.packageName == selectedApp?.packageName,
                        uxMode = state.uxMode,
                        onClick = { viewModel.selectPackage(app.packageName) },
                    )
                }
            }
        }

        // Right Detail Inspector Pane
        Column(
            modifier = Modifier
                .weight(0.58f)
                .fillMaxHeight()
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (selectedApp == null) {
                Text("当前筛选条件下无匹配应用", color = p.textMuted, fontSize = 16.sp)
            } else {
                AppDetailInspector(
                    app = selectedApp,
                    state = state,
                    viewModel = viewModel,
                    activity = activity,
                )
            }
        }
    }
}

@Composable
private fun AppListRow(
    app: ManagedAppUi,
    selected: Boolean,
    uxMode: UxMode,
    onClick: () -> Unit,
) {
    val p = LocalCockpitPalette.current
    val riskColor = when (app.riskTier) {
        RiskTier.SAFE -> p.safeText
        RiskTier.CAUTION -> p.cautionText
        RiskTier.SYSTEM_CORE -> p.cautionText
        RiskTier.BYD_REDLINE -> p.dangerText
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .clip(RoundedCornerShape(6.dp))
            .background(if (selected) p.accentSoft else p.bgCanvas)
            .border(1.dp, if (selected) p.accent else p.border, RoundedCornerShape(6.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = app.displayName,
                color = p.textPrimary,
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = if (uxMode == UxMode.PLAIN) {
                    if (app.isDisabled) "已无损停用 · 0 MB 内存" else "运行中 · 约 ${app.ramMb} MB"
                } else {
                    app.packageName
                },
                color = p.textMuted,
                fontSize = 14.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(Modifier.width(8.dp))
        Text(
            text = if (uxMode == UxMode.PLAIN) app.riskTier.labelPlain else app.riskTier.labelGeek,
            color = riskColor,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

@Composable
private fun AppDetailInspector(
    app: ManagedAppUi,
    state: DiLinkOptUiState,
    viewModel: DiLinkOptViewModel,
    activity: Activity,
) {
    val p = LocalCockpitPalette.current
    val isRedline = app.riskTier == RiskTier.BYD_REDLINE
    val isSystemCoreLocked = app.riskTier == RiskTier.SYSTEM_CORE && !state.expertRedlineUnlocked

    SectionSurface {
        Text(app.displayName, color = p.textPrimary, fontSize = 24.sp, fontWeight = FontWeight.Bold)
        if (state.uxMode == UxMode.GEEK) {
            Text(app.packageName, color = p.accentText, fontSize = 14.sp)
        }
        Text(
            text = if (state.uxMode == UxMode.PLAIN) app.reasonPlain else app.reasonGeek,
            color = p.textMuted,
            fontSize = 15.sp,
        )
        HorizontalDivider(color = p.border)
        KeyValueRow("当前运行态", if (app.isDisabled) "已无损停用（账号数据保留）" else "启用中 · 内存约 ${app.ramMb} MB")
        KeyValueRow("更新包与缓存", "更新增量 ${app.updateDeltaMb} MB · 缓存 ${app.cacheMb} MB")
        KeyValueRow("供应链与签名卫士", app.signatureSummary)
    }

    if (isRedline) {
        StatusBanner(
            text = "BYD-Redline 车控核心已物理上锁（空调/360影像/智驾/SOME-IP），严禁停用、卸载或干扰。",
            tone = p.dangerText,
            background = p.dangerSoft,
        )
        return
    }

    if (isSystemCoreLocked) {
        SectionSurface {
            StatusBanner(
                text = "系统核心组件默认锁定，需长按 1.5 秒解锁专家模式后方可操作。",
                tone = p.cautionText,
                background = p.cautionSoft,
            )
            HoldToConfirmButton(
                label = "长按 1.5 秒解锁系统核心保护",
                enabled = !state.isDrivingLocked,
                onConfirmed = viewModel::unlockExpertRedline,
                dangerStyle = true,
            )
        }
        return
    }

    // Two-tier intuitive freeze controls
    SectionSurface {
        Text("两档直观冻结治理", color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Tier A
            Column(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(8.dp))
                    .background(p.bgSubtle)
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Tier A · 无损停用（保数据）", color = p.accentText, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                Text("100% 清零内存与自启，账号数据全保留，随时 1 秒恢复并配 8 秒撤销条。", color = p.textMuted, fontSize = 14.sp)
                Button(
                    onClick = {
                        val actionKey = if (app.isDisabled) "restore" else "tier_a"
                        viewModel.requestDryRun(
                            DryRunRequestUi(
                                title = if (app.isDisabled) "恢复启用 ${app.displayName}" else "无损停用 ${app.displayName}",
                                summaryPlain = if (app.isDisabled) "立即恢复图标与使用权限。" else "强制停止进程并无损停用，100% 保留账号与本地数据。",
                                commandGeek = if (app.isDisabled) {
                                    "pm enable --user ${state.activeUid} ${app.packageName}"
                                } else {
                                    "am force-stop --user ${state.activeUid} ${app.packageName} && pm disable-user --user ${state.activeUid} ${app.packageName}"
                                },
                                rollbackCommand = "pm enable --user ${state.activeUid} ${app.packageName}",
                                actionKey = actionKey,
                                targetId = app.packageName,
                            ),
                        )
                    },
                    enabled = !state.isDrivingLocked,
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                ) {
                    Text(if (app.isDisabled) "1 秒恢复启用" else "预演无损停用", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                }
            }

            // Tier B (strictly FLAG_SYSTEM && FLAG_UPDATED_SYSTEM_APP with 1.5s Hold Ring)
            Column(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(8.dp))
                    .background(p.bgSubtle)
                    .padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Tier B · 深度瘦身冻结（清空间）", color = p.cautionText, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                Text(
                    text = if (app.isSystemApp && app.isUpdatedSystemApp) {
                        "退回出厂版卸载 ${app.updateDeltaMb} MB 更新包再停用（不动只读 /system 分区保 OTA）。"
                    } else {
                        "仅适用于已更新过的系统预装应用；当前应用无冗余更新包。"
                    },
                    color = p.textMuted,
                    fontSize = 14.sp,
                )
                HoldToConfirmButton(
                    label = "长按 1.5s 深度瘦身",
                    enabled = !state.isDrivingLocked && app.isSystemApp && app.isUpdatedSystemApp,
                    onConfirmed = { viewModel.executeDirectTierBDebloat(app.packageName) },
                    dangerStyle = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }

    // Persistent AppOps Quiet + Safe Notification Channel Direct Jump
    SectionSurface {
        Text("驻车省电静默与广告通知直达静音", color = p.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            OutlinedButton(
                onClick = {
                    viewModel.requestDryRun(
                        DryRunRequestUi(
                            title = "驻车省电静默（重启持久）",
                            summaryPlain = "保留桌面图标正常使用，退出后禁止后台偷跑与频繁唤醒芯片。",
                            commandGeek = "cmd appops set --user ${state.activeUid} ${app.packageName} RUN_ANY_IN_BACKGROUND ignore",
                            rollbackCommand = "cmd appops set --user ${state.activeUid} ${app.packageName} RUN_ANY_IN_BACKGROUND allow",
                            actionKey = "appops",
                            targetId = app.packageName,
                        ),
                    )
                },
                enabled = !state.isDrivingLocked,
                border = BorderStroke(1.dp, p.accent),
                shape = RoundedCornerShape(6.dp),
                modifier = Modifier.weight(1f).heightIn(min = 52.dp),
            ) {
                Text(
                    if (app.isAppOpsQuiet) "已开启驻车静默（点击切换）" else "开启驻车省电静默",
                    color = p.accentText,
                    fontSize = 15.sp,
                )
            }

            OutlinedButton(
                onClick = {
                    val outcome = SafeIntentLauncher.launchNotificationChannelSettings(activity, app.packageName)
                    val msg = when (outcome) {
                        is IntentLaunchOutcome.Launched -> "已直达通知频道设置页"
                        is IntentLaunchOutcome.FallbackLaunched -> "已回退至 ${outcome.fallbackLabel}（${outcome.guidance}）"
                        is IntentLaunchOutcome.FailedWithGuidance -> outcome.guidance
                    }
                    viewModel.postNotice(msg)
                },
                border = BorderStroke(1.dp, p.borderStrong),
                shape = RoundedCornerShape(6.dp),
                modifier = Modifier.weight(1f).heightIn(min = 52.dp),
            ) {
                Text("0 权限直达广告通知静音", color = p.textPrimary, fontSize = 15.sp)
            }
        }
    }
}
