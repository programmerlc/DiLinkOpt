package io.dilinkopt.car.ui.navigation

import android.app.Activity
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.dilinkopt.car.BuildConfig
import io.dilinkopt.car.R
import io.dilinkopt.car.bridge.SafeIntentLauncher
import io.dilinkopt.car.ui.components.DryRunConfirmDialog
import io.dilinkopt.car.ui.components.PairingWizardModal
import io.dilinkopt.car.ui.components.SegmentedControl
import io.dilinkopt.car.ui.components.StatusBanner
import io.dilinkopt.car.ui.components.UndoToast
import io.dilinkopt.car.ui.components.WhatsNewModal
import io.dilinkopt.car.ui.model.CockpitView
import io.dilinkopt.car.ui.model.DiLinkOptUiState
import io.dilinkopt.car.ui.model.PrivilegeChannel
import io.dilinkopt.car.ui.model.UxMode
import io.dilinkopt.car.ui.screens.AppGovernanceScreen
import io.dilinkopt.car.ui.screens.AuditLogsScreen
import io.dilinkopt.car.ui.screens.DiagnosticsScreen
import io.dilinkopt.car.ui.screens.OtaLanScreen
import io.dilinkopt.car.ui.screens.OverviewScreen
import io.dilinkopt.car.ui.screens.SpeedDisplayScreen
import io.dilinkopt.car.ui.screens.VehicleEnvScreen
import io.dilinkopt.car.ui.screens.VersionChangelogScreen
import io.dilinkopt.car.ui.theme.LocalCockpitPalette
import io.dilinkopt.car.ui.viewmodel.DiLinkOptViewModel
import kotlinx.collections.immutable.persistentListOf

@Immutable
private data class RailNavItem(
    val view: CockpitView,
    val label: String,
    val shortLabel: String,
    val iconRes: Int,
)

private val CORE_NAV_ITEMS = listOf(
    RailNavItem(CockpitView.OVERVIEW, "座舱总览", "总览", R.drawable.ic_nav_overview),
    RailNavItem(CockpitView.VEHICLE_ENV, "车机环境", "环境", R.drawable.ic_nav_env),
    RailNavItem(CockpitView.APP_GOVERNANCE, "应用治理", "应用", R.drawable.ic_nav_apps),
    RailNavItem(CockpitView.DIAGNOSTICS, "存储诊断", "诊断", R.drawable.ic_nav_diag),
    RailNavItem(CockpitView.SPEED_DISPLAY, "流畅显示", "显示", R.drawable.ic_nav_speed),
    RailNavItem(CockpitView.OTA_LAN, "OTA与快传", "快传", R.drawable.ic_nav_ota),
    RailNavItem(CockpitView.AUDIT_LOGS, "操作审计", "审计", R.drawable.ic_nav_audit),
)

/**
 * 15.6" DiLink UI 7.0 Adaptive Cockpit Shell:
 * - Zero-scroll 9-item Left Rail:
 *   * Standard height (>= 600dp): 68dp Driving Lock + 7x60dp nav + 56dp Version = 600dp total
 *   * Compact height at 1.20x DPI (< 600dp): 56dp Driving Lock + 7x52dp nav + 52dp Version = 520dp total
 * - 3-tier width breakpoints:
 *   * >= 840dp: full 240dp left rail + right workspace
 *   * 600..839dp (rotated portrait): 84dp icon+short-label rail + single-column workspace
 *   * < 600dp (1/3 narrow split-screen): narrow split-screen pairing/status compact shell
 * - >= 64dp bottom inset clearance for BYD HVAC dock.
 */
@Composable
fun CockpitShell(
    state: DiLinkOptUiState,
    viewModel: DiLinkOptViewModel,
    activity: Activity,
) {
    val p = LocalCockpitPalette.current

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(p.bgCanvas),
    ) {
        val isCompactHeight = maxHeight < 600.dp
        val isFullWidth = maxWidth >= 840.dp
        val isMediumWidth = maxWidth in 600.dp..839.dp

        if (!isFullWidth && !isMediumWidth) {
            // < 600dp: 1/3 narrow split-screen mode (optimized for wireless debugging pairing)
            NarrowSplitScreenMode(state = state, viewModel = viewModel)
        } else {
            val railWidth = if (isFullWidth) 240.dp else 84.dp
            Row(modifier = Modifier.fillMaxSize()) {
                ZeroScrollLeftRail(
                    state = state,
                    railWidth = railWidth,
                    compactWidth = !isFullWidth,
                    compactHeight = isCompactHeight,
                    onToggleDrivingLock = { viewModel.toggleDrivingLock(!state.isDrivingLocked) },
                    onSelectView = viewModel::selectView,
                )

                // Right Workspace
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                ) {
                    CockpitTopBar(
                        state = state,
                        compact = !isFullWidth,
                        onSelectUxMode = viewModel::setUxMode,
                        onOpenWizard = { viewModel.setPairingWizardOpen(true) },
                        onCyclePrivilege = {
                            val next = when (state.privilegeChannel) {
                                PrivilegeChannel.SHIZUKU -> PrivilegeChannel.WIRELESS_ADB
                                PrivilegeChannel.WIRELESS_ADB -> PrivilegeChannel.READONLY_2606
                                PrivilegeChannel.READONLY_2606 -> PrivilegeChannel.SHIZUKU
                            }
                            viewModel.setPrivilegeChannel(next)
                        },
                        onSelectNightMode = viewModel::setNightMode,
                    )

                    // Global alert banners
                    if (state.isDrivingLocked) {
                        StatusBanner(
                            text = "行车保护已启用 · 仅开放只读查看，请挂 P 档驻车后操作",
                            tone = p.cautionText,
                            background = p.cautionSoft,
                            actionLabel = "已挂 P 档解锁",
                            onAction = { viewModel.toggleDrivingLock(false) },
                            modifier = Modifier.padding(horizontal = 20.dp, vertical = 6.dp),
                        )
                    }
                    if (state.privilegeChannel == PrivilegeChannel.READONLY_2606) {
                        StatusBanner(
                            text = "当前为 2606+ 重启只读态：车机环境、存储分析与脱敏导出正常；写入操作已转为预演保护。",
                            tone = p.cautionText,
                            background = p.cautionSoft,
                            actionLabel = "重连 Shizuku",
                            onAction = { viewModel.setPrivilegeChannel(PrivilegeChannel.SHIZUKU) },
                            modifier = Modifier.padding(horizontal = 20.dp, vertical = 6.dp),
                        )
                    }
                    if (state.powerLossBannerVisible) {
                        StatusBanner(
                            text = "检测到上次锁车意外断电中断事务（WAL INTERRUPTED），请选择断点续行或原子回滚。",
                            tone = p.dangerText,
                            background = p.dangerSoft,
                            actionLabel = "断点续执行",
                            onAction = { viewModel.resolvePowerLoss(resume = true) },
                            modifier = Modifier.padding(horizontal = 20.dp, vertical = 6.dp),
                        )
                    }
                    state.statusNotice?.let { notice ->
                        StatusBanner(
                            text = notice,
                            tone = p.accentText,
                            background = p.accentSoft,
                            actionLabel = "关闭",
                            onAction = viewModel::clearNotice,
                            modifier = Modifier.padding(horizontal = 20.dp, vertical = 6.dp),
                        )
                    }

                    // Active Screen Area (with >= 64dp bottom inset clearance for BYD HVAC dock)
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth()
                            .padding(bottom = 64.dp),
                    ) {
                        when (state.activeView) {
                            CockpitView.OVERVIEW -> OverviewScreen(state, viewModel, activity)
                            CockpitView.VEHICLE_ENV -> VehicleEnvScreen(state, viewModel)
                            CockpitView.APP_GOVERNANCE -> AppGovernanceScreen(state, viewModel, activity)
                            CockpitView.DIAGNOSTICS -> DiagnosticsScreen(state, viewModel)
                            CockpitView.SPEED_DISPLAY -> SpeedDisplayScreen(state, viewModel)
                            CockpitView.OTA_LAN -> OtaLanScreen(state, viewModel)
                            CockpitView.AUDIT_LOGS -> AuditLogsScreen(state, viewModel)
                            CockpitView.VERSION_CHANGELOG -> VersionChangelogScreen(state, viewModel)
                        }
                    }
                }
            }
        }

        // Driver-near bottom-left 8s Undo Toast
        state.undoToast?.let { toast ->
            UndoToast(
                toast = toast,
                onUndo = viewModel::triggerUndoFromToast,
                onDismiss = viewModel::dismissUndoToast,
                modifier = Modifier
                    .align(Alignment.BottomStart)
                    .padding(start = if (isFullWidth) 256.dp else 16.dp, bottom = 72.dp, end = 16.dp),
            )
        }
    }

    // Global Modals
    state.dryRunRequest?.let { req ->
        DryRunConfirmDialog(
            request = req,
            uxMode = state.uxMode,
            onDismiss = viewModel::dismissDryRun,
            onConfirm = viewModel::confirmDryRun,
        )
    }

    if (state.whatsNewReleases.isNotEmpty()) {
        WhatsNewModal(
            releases = state.whatsNewReleases,
            uxMode = state.uxMode,
            onViewAllHistory = {
                viewModel.acknowledgeWhatsNew()
                viewModel.selectView(CockpitView.VERSION_CHANGELOG)
            },
            onAcknowledge = viewModel::acknowledgeWhatsNew,
        )
    }

    if (state.pairingWizardOpen) {
        PairingWizardModal(
            onOpenWirelessDebugSettings = {
                val outcome = SafeIntentLauncher.launchDeveloperWirelessDebugging(activity)
                viewModel.postNotice("开发者选项跳转：$outcome")
            },
            onPairedSuccess = { pin ->
                viewModel.setPairingWizardOpen(false)
                viewModel.setPrivilegeChannel(PrivilegeChannel.WIRELESS_ADB)
                viewModel.postNotice("已提交 6 位配对码（$pin）并切换至 Rust 无线 ADB 通道")
            },
            onDismiss = { viewModel.setPairingWizardOpen(false) },
        )
    }
}

@Composable
private fun ZeroScrollLeftRail(
    state: DiLinkOptUiState,
    railWidth: Dp,
    compactWidth: Boolean,
    compactHeight: Boolean,
    onToggleDrivingLock: () -> Unit,
    onSelectView: (CockpitView) -> Unit,
) {
    val p = LocalCockpitPalette.current
    val lockHeight = if (compactHeight) 56.dp else 68.dp
    val navHeight = if (compactHeight) 52.dp else 60.dp
    val bottomPinHeight = if (compactHeight) 52.dp else 56.dp
    val navGap = if (compactHeight) 2.dp else 4.dp

    val disabledCount = state.apps.count { it.isDisabled }
    val auditCount = state.auditEntries.size

    Column(
        modifier = Modifier
            .width(railWidth)
            .fillMaxHeight()
            .background(p.bgSurface)
            .border(width = 1.dp, color = p.border)
            .padding(horizontal = 8.dp, vertical = 8.dp),
    ) {
        // 1. Top-pinned Driving Safety Lock (68dp / 56dp compact)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(lockHeight)
                .clip(RoundedCornerShape(6.dp))
                .background(if (state.isDrivingLocked) p.cautionSoft else p.bgSubtle)
                .border(
                    1.dp,
                    if (state.isDrivingLocked) p.caution else p.borderStrong,
                    RoundedCornerShape(6.dp),
                )
                .clickable(onClick = onToggleDrivingLock)
                .padding(horizontal = if (compactWidth) 8.dp else 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = if (compactWidth) Arrangement.Center else Arrangement.SpaceBetween,
        ) {
            if (!compactWidth) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (state.isDrivingLocked) "行车只读已锁" else "驻车可操作（P档）",
                        color = if (state.isDrivingLocked) p.cautionText else p.textPrimary,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = if (state.isDrivingLocked) "点击挂P档解锁" else "点击开启行车锁",
                        color = if (state.isDrivingLocked) p.cautionText else p.textMuted,
                        fontSize = 14.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            Icon(
                painter = painterResource(if (state.isDrivingLocked) R.drawable.ic_lock else R.drawable.ic_lock_open),
                contentDescription = "行车只读防误触锁",
                tint = if (state.isDrivingLocked) p.cautionText else p.textPrimary,
                modifier = Modifier.size(20.dp),
            )
        }

        Spacer(Modifier.height(6.dp))
        HorizontalDivider(color = p.border)
        Spacer(Modifier.height(6.dp))

        // 2..8. 7 Core Nav Views (ZERO vertical scroll!)
        Column(
            verticalArrangement = Arrangement.spacedBy(navGap),
            modifier = Modifier.fillMaxWidth(),
        ) {
            CORE_NAV_ITEMS.forEach { item ->
                val selected = state.activeView == item.view
                val badge = when (item.view) {
                    CockpitView.APP_GOVERNANCE -> disabledCount.toString()
                    CockpitView.AUDIT_LOGS -> auditCount.toString()
                    else -> null
                }
                RailButton(
                    iconRes = item.iconRes,
                    label = if (compactWidth) item.shortLabel else item.label,
                    badge = if (compactWidth) null else badge,
                    selected = selected,
                    compactWidth = compactWidth,
                    height = navHeight,
                    onClick = { onSelectView(item.view) },
                )
            }
        }

        Spacer(Modifier.weight(1f))
        HorizontalDivider(color = p.border)
        Spacer(Modifier.height(6.dp))

        // 9. Bottom-pinned Version & Changelog Entry (56dp / 52dp compact)
        RailButton(
            iconRes = R.drawable.ic_nav_version,
            label = if (compactWidth) "版本" else "版本与更新",
            badge = if (compactWidth) null else "v${BuildConfig.VERSION_NAME}",
            selected = state.activeView == CockpitView.VERSION_CHANGELOG,
            compactWidth = compactWidth,
            height = bottomPinHeight,
            onClick = { onSelectView(CockpitView.VERSION_CHANGELOG) },
        )
    }
}

@Composable
private fun RailButton(
    iconRes: Int,
    label: String,
    badge: String?,
    selected: Boolean,
    compactWidth: Boolean,
    height: Dp,
    onClick: () -> Unit,
) {
    val p = LocalCockpitPalette.current
    val bg = if (selected) p.accentSoft else Color.Transparent
    val fg = if (selected) p.textPrimary else p.textMuted

    if (compactWidth) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .height(height)
                .clip(RoundedCornerShape(6.dp))
                .background(bg)
                .clickable(onClick = onClick),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = label,
                tint = if (selected) p.accentText else p.textMuted,
                modifier = Modifier.size(20.dp),
            )
            Text(label, color = fg, fontSize = 14.sp, maxLines = 1)
        }
    } else {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(height)
                .clip(RoundedCornerShape(6.dp))
                .background(bg)
                .clickable(onClick = onClick)
                .padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (selected) {
                Box(
                    modifier = Modifier
                        .width(3.dp)
                        .height(26.dp)
                        .clip(RoundedCornerShape(2.dp))
                        .background(p.accent),
                )
            }
            Icon(
                painter = painterResource(iconRes),
                contentDescription = null,
                tint = if (selected) p.accentText else p.textMuted,
                modifier = Modifier.size(20.dp),
            )
            Text(
                text = label,
                color = fg,
                fontSize = 16.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            if (badge != null) {
                Text(badge, color = p.textMuted, fontSize = 14.sp)
            }
        }
    }
}

@Composable
private fun CockpitTopBar(
    state: DiLinkOptUiState,
    compact: Boolean,
    onSelectUxMode: (UxMode) -> Unit,
    onOpenWizard: () -> Unit,
    onCyclePrivilege: () -> Unit,
    onSelectNightMode: (Boolean) -> Unit,
) {
    val p = LocalCockpitPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 72.dp)
            .background(p.bgSurface)
            .border(width = 1.dp, color = p.border)
            .padding(horizontal = 20.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        // Brand cleanly located in top-left of right workspace (0 vertical rail waste)
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.weight(1f, fill = false),
        ) {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(6.dp))
                    .background(p.accentSoft),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_brand_shield),
                    contentDescription = null,
                    tint = p.accentText,
                    modifier = Modifier.size(20.dp),
                )
            }
            Text(
                text = "DiLinkOpt 宋享清风",
                color = p.textPrimary,
                fontSize = if (compact) 18.sp else 22.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            SegmentedControl(
                options = persistentListOf(UxMode.PLAIN to "简明白话", UxMode.GEEK to "极客透视"),
                selected = state.uxMode,
                onSelect = onSelectUxMode,
            )
            OutlinedButton(
                onClick = onOpenWizard,
                border = BorderStroke(1.dp, p.borderStrong),
                shape = RoundedCornerShape(6.dp),
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Text("免电脑连接向导", color = p.textPrimary, fontSize = 14.sp)
            }
            OutlinedButton(
                onClick = onCyclePrivilege,
                border = BorderStroke(
                    1.dp,
                    if (state.privilegeChannel == PrivilegeChannel.READONLY_2606) p.caution else p.safe,
                ),
                shape = RoundedCornerShape(6.dp),
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Text(
                    text = if (state.uxMode == UxMode.PLAIN) {
                        state.privilegeChannel.labelPlain
                    } else {
                        state.privilegeChannel.labelGeek
                    },
                    color = if (state.privilegeChannel == PrivilegeChannel.READONLY_2606) p.cautionText else p.safeText,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
            SegmentedControl(
                options = persistentListOf(true to "夜", false to "昼"),
                selected = state.isNightMode,
                onSelect = onSelectNightMode,
            )
        }
    }
}

@Composable
private fun NarrowSplitScreenMode(
    state: DiLinkOptUiState,
    viewModel: DiLinkOptViewModel,
) {
    val p = LocalCockpitPalette.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(p.bgCanvas)
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text("DiLinkOpt 宋享清风 · 1/3 窄分屏模式", color = p.textPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text(
            "当前窗口宽度 < 600dp，已自动切换为无线配对精简视图；展开至全屏或 2/3 分屏即可使用全部 7+1 座舱治理功能。",
            color = p.textMuted,
            fontSize = 15.sp,
        )
        StatusBanner(
            text = "权限通道：${state.privilegeChannel.labelPlain} · 行车锁：${if (state.isDrivingLocked) "已锁定" else "P档可操作"}",
            tone = p.accentText,
            background = p.accentSoft,
        )
        Button(
            onClick = { viewModel.setPairingWizardOpen(true) },
            colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
            shape = RoundedCornerShape(6.dp),
            modifier = Modifier.fillMaxWidth().heightIn(min = 64.dp),
        ) {
            Text("打开 6 位码分屏大键盘配对", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}
