package io.dilinkopt.car.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
import io.dilinkopt.car.ui.components.SegmentedControl
import io.dilinkopt.car.ui.model.AuditEntryUi
import io.dilinkopt.car.ui.model.AuditStatus
import io.dilinkopt.car.ui.model.DiLinkOptUiState
import io.dilinkopt.car.ui.model.UxMode
import io.dilinkopt.car.ui.theme.LocalCockpitPalette
import io.dilinkopt.car.ui.theme.MonoCodeStyle
import io.dilinkopt.car.ui.viewmodel.DiLinkOptViewModel
import kotlinx.collections.immutable.persistentListOf

/**
 * Industrial Menu B: Operation Audit & Bounded Ring-Buffer Logs.
 * Matches the EXACT approved 3-Band Console architecture from docs/03-ui-prototype-preview.html:
 * - Tab A: 3-Band Hash-Chained Audit Ledger (Status Band + 48dp Filter Dock + 42%/58% Master-Detail)
 * - Tab B: 3-Band Automotive Ring-Buffer Log Console (Quota Band + 2-Row Filter Dock + High-Contrast Stream)
 */
@Composable
fun AuditLogsScreen(
    state: DiLinkOptUiState,
    viewModel: DiLinkOptViewModel,
) {
    val p = LocalCockpitPalette.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("操作审计与日志", color = p.textPrimary, fontSize = 28.sp, fontWeight = FontWeight.Bold)
                Text(
                    text = if (state.uxMode == UxMode.PLAIN) {
                        "每笔修改带防篡改指纹留档，支持按条精准撤销与 7 类隐私脱敏导出。"
                    } else {
                        "Append-Only SQLite WAL audit_ledger (SHA-256 chain) · 3x5 MiB bounded ring-buffer (<256 KB reverse pread)"
                    },
                    color = p.textMuted,
                    fontSize = 14.sp,
                )
            }
            Button(
                onClick = { viewModel.postNotice("已生成 7 类 PII 脱敏黑匣子导出包（含 redaction_receipt.json + SHA256SUMS.txt）") },
                colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                shape = RoundedCornerShape(6.dp),
                modifier = Modifier.heightIn(min = 52.dp),
            ) {
                Text("极速导出脱敏黑匣子", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            }
        }

        SegmentedControl(
            options = persistentListOf(
                0 to "防篡改操作审计总账（SHA-256 哈希链）",
                1 to "有界滚动日志与极速导出（3×5 MiB 环缓）",
            ),
            selected = state.auditSubTab,
            onSelect = viewModel::selectAuditSubTab,
            modifier = Modifier.fillMaxWidth(),
        )

        if (state.auditSubTab == 0) {
            ThreeBandAuditLedgerConsole(
                state = state,
                viewModel = viewModel,
                modifier = Modifier.weight(1f),
            )
        } else {
            ThreeBandRingLogConsole(
                state = state,
                viewModel = viewModel,
                modifier = Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun ThreeBandAuditLedgerConsole(
    state: DiLinkOptUiState,
    viewModel: DiLinkOptViewModel,
    modifier: Modifier = Modifier,
) {
    val p = LocalCockpitPalette.current
    val filteredEntries = remember(state.auditEntries, state.auditSearchQuery, state.auditStatusFilter) {
        val q = state.auditSearchQuery.trim().lowercase()
        state.auditEntries.filter { entry ->
            val matchStatus = state.auditStatusFilter == null || entry.status == state.auditStatusFilter
            val matchQuery = q.isEmpty() ||
                entry.titlePlain.lowercase().contains(q) ||
                entry.target.lowercase().contains(q) ||
                entry.actionType.lowercase().contains(q)
            matchStatus && matchQuery
        }
    }
    val selectedEntry = filteredEntries.firstOrNull { it.auditId == state.selectedAuditId }
        ?: filteredEntries.firstOrNull()

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(p.bgSurface)
            .border(1.dp, p.border, RoundedCornerShape(10.dp)),
    ) {
        // Band 1: Compact Hash-Chain Integrity Header Strip
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f),
            ) {
                Text("防篡改操作审计账本", color = p.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Text(
                    text = state.chainVerifyBanner,
                    color = if (state.chainIntact) p.safeText else p.dangerText,
                    fontSize = 14.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("显示 ${filteredEntries.size} / ${state.auditEntries.size} 条", color = p.textMuted, fontSize = 14.sp)
                OutlinedButton(
                    onClick = viewModel::verifyAuditChainNow,
                    border = BorderStroke(1.dp, p.accent),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 48.dp),
                ) {
                    Text("校验哈希链", color = p.accentText, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
        HorizontalDivider(color = p.border)

        // Band 2: Equal-Height 48dp Search & Status Filter Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(p.bgCanvas)
                .padding(horizontal = 20.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedTextField(
                value = state.auditSearchQuery,
                onValueChange = viewModel::updateAuditSearch,
                placeholder = { Text("按操作、应用或包名检索", fontSize = 14.sp) },
                singleLine = true,
                modifier = Modifier.weight(1f),
            )
            SegmentedControl(
                options = persistentListOf(
                    null to "全部",
                    AuditStatus.VERIFIED to "已核验",
                    AuditStatus.ROLLED_BACK to "已回滚",
                    AuditStatus.FAILED_ISOLATED to "失败",
                ),
                selected = state.auditStatusFilter,
                onSelect = viewModel::selectAuditStatusFilter,
            )
            OutlinedButton(
                onClick = viewModel::resetAuditFilters,
                enabled = state.auditSearchQuery.isNotEmpty() || state.auditStatusFilter != null,
                border = BorderStroke(1.dp, p.borderStrong),
                shape = RoundedCornerShape(6.dp),
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Text("重置", color = p.textPrimary, fontSize = 14.sp)
            }
        }
        HorizontalDivider(color = p.border)

        // Band 3: Asymmetric 42% / 58% Master-Detail Workspace
        Row(modifier = Modifier.weight(1f).fillMaxWidth()) {
            LazyColumn(
                modifier = Modifier
                    .weight(0.42f)
                    .fillMaxHeight()
                    .border(width = 1.dp, color = p.border),
            ) {
                items(
                    items = filteredEntries,
                    key = { it.auditId },
                    contentType = { it.status },
                ) { entry ->
                    val selected = entry.auditId == selectedEntry?.auditId
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 68.dp)
                            .background(if (selected) p.accentSoft else p.bgSurface)
                            .clickable { viewModel.selectAuditEntry(entry.auditId) }
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = "#${entry.seqNo} ${entry.titlePlain}",
                                color = p.textPrimary,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(entry.timestampText, color = p.textMuted, fontSize = 14.sp)
                        }
                        Text(
                            text = "${entry.status.labelPlain} · ${if (state.uxMode == UxMode.PLAIN) entry.afterPlain else entry.target}",
                            color = p.textMuted,
                            fontSize = 14.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    HorizontalDivider(color = p.border)
                }
            }

            Column(
                modifier = Modifier
                    .weight(0.58f)
                    .fillMaxHeight()
                    .verticalScroll(rememberScrollState())
                    .padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                if (selectedEntry == null) {
                    Text("无匹配的审计记录", color = p.textMuted, fontSize = 16.sp)
                } else {
                    AuditEntryDetailPane(
                        entry = selectedEntry,
                        uxMode = state.uxMode,
                        drivingLocked = state.isDrivingLocked,
                        onRollback = { viewModel.rollbackSingleAuditEntry(selectedEntry.auditId) },
                    )
                }
            }
        }
    }
}

@Composable
private fun AuditEntryDetailPane(
    entry: AuditEntryUi,
    uxMode: UxMode,
    drivingLocked: Boolean,
    onRollback: () -> Unit,
) {
    val p = LocalCockpitPalette.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text("#${entry.seqNo} ${entry.titlePlain}", color = p.textPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
            Text("${entry.timestampText} · ${entry.status.labelPlain} · active_uid=${entry.activeUid}", color = p.textMuted, fontSize = 14.sp)
        }
        if (entry.rollbackCmd != null) {
            Button(
                onClick = onRollback,
                enabled = !drivingLocked,
                colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                shape = RoundedCornerShape(6.dp),
                modifier = Modifier.heightIn(min = 52.dp),
            ) {
                Text("撤销此项操作", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }

    // Before / After Structured Diff Strip
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(p.bgCanvas)
            .border(1.dp, p.border, RoundedCornerShape(8.dp)),
    ) {
        Column(modifier = Modifier.weight(1f).padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("操作前（Before）", color = p.textMuted, fontSize = 14.sp)
            Text(
                text = if (uxMode == UxMode.PLAIN) entry.beforePlain else entry.beforeJson,
                style = if (uxMode == UxMode.GEEK) MonoCodeStyle else androidx.compose.ui.text.TextStyle(fontSize = 15.sp),
                color = p.textPrimary,
            )
        }
        Column(modifier = Modifier.weight(1f).padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("操作后（After）", color = p.textMuted, fontSize = 14.sp)
            Text(
                text = if (uxMode == UxMode.PLAIN) entry.afterPlain else entry.afterJson,
                style = if (uxMode == UxMode.GEEK) MonoCodeStyle else androidx.compose.ui.text.TextStyle(fontSize = 15.sp),
                color = p.safeText,
            )
        }
    }

    if (uxMode == UxMode.GEEK) {
        Text("执行指令摘要", color = p.textMuted, fontSize = 14.sp)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(6.dp))
                .background(p.bgCode)
                .border(1.dp, p.border, RoundedCornerShape(6.dp))
                .padding(12.dp),
        ) {
            Text(entry.commandSummary, style = MonoCodeStyle, color = p.accentText)
        }

        Text("SHA-256 防篡改哈希链指纹", color = p.textMuted, fontSize = 14.sp)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(6.dp))
                .background(p.bgCode)
                .border(1.dp, p.border, RoundedCornerShape(6.dp))
                .padding(12.dp),
        ) {
            Text(
                "prev_hash:  ${entry.prevHash}\nentry_hash: ${entry.entryHash}",
                style = MonoCodeStyle,
                color = p.safeText,
            )
        }
    }
}

@Composable
private fun ThreeBandRingLogConsole(
    state: DiLinkOptUiState,
    viewModel: DiLinkOptViewModel,
    modifier: Modifier = Modifier,
) {
    val p = LocalCockpitPalette.current
    val filteredLogs = remember(state.ringLogs, state.logSearchQuery, state.logLevelFilter, state.logModuleFilter) {
        val q = state.logSearchQuery.trim().lowercase()
        state.ringLogs.filter { item ->
            val okLevel = state.logLevelFilter == "ALL" || item.level == state.logLevelFilter
            val okMod = state.logModuleFilter == "ALL" || item.module == state.logModuleFilter
            val okQuery = q.isEmpty() || item.message.lowercase().contains(q) || item.module.lowercase().contains(q)
            okLevel && okMod && okQuery
        }
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(p.bgSurface)
            .border(1.dp, p.border, RoundedCornerShape(10.dp)),
    ) {
        // Band 1: Compact Quota & Status Strip
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("有界环形日志", color = p.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Box(
                    modifier = Modifier
                        .width(100.dp)
                        .height(7.dp)
                        .clip(RoundedCornerShape(4.dp))
                        .background(p.bgSubtle),
                ) {
                    Box(modifier = Modifier.fillMaxWidth(0.16f).height(7.dp).background(p.accent))
                }
                Text("2.4 / 15.0 MiB · 写前 7 类 PII 脱敏", color = p.textMuted, fontSize = 14.sp)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("显示 ${filteredLogs.size} / ${state.ringLogs.size} 条", color = p.textMuted, fontSize = 14.sp)
                OutlinedButton(
                    onClick = viewModel::toggleLogStreamPaused,
                    border = BorderStroke(1.dp, p.borderStrong),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 48.dp),
                ) {
                    Text(if (state.logStreamPaused) "恢复实时滚动" else "暂停实时滚动", color = p.textPrimary, fontSize = 14.sp)
                }
            }
        }
        HorizontalDivider(color = p.border)

        // Band 2: Clean 2-Row Filter & Search Dock
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(p.bgCanvas)
                .padding(horizontal = 20.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = state.logSearchQuery,
                    onValueChange = viewModel::updateLogSearch,
                    placeholder = { Text("按关键词或模块检索脱敏日志", fontSize = 14.sp) },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                SegmentedControl(
                    options = persistentListOf(
                        "ALL" to "全部",
                        "ERROR" to "ERROR",
                        "WARN" to "WARN",
                        "INFO" to "INFO",
                        "DEBUG" to "DEBUG",
                    ),
                    selected = state.logLevelFilter,
                    onSelect = viewModel::selectLogLevelFilter,
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("模块", color = p.textMuted, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                SegmentedControl(
                    options = persistentListOf(
                        "ALL" to "全部",
                        "core" to "core",
                        "shizuku" to "shizuku",
                        "audit" to "audit",
                        "diag" to "diag",
                        "cleaner" to "cleaner",
                        "lan" to "lan",
                        "adb" to "adb",
                    ),
                    selected = state.logModuleFilter,
                    onSelect = viewModel::selectLogModuleFilter,
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(
                    onClick = viewModel::resetLogFilters,
                    enabled = state.logSearchQuery.isNotEmpty() || state.logLevelFilter != "ALL" || state.logModuleFilter != "ALL",
                    border = BorderStroke(1.dp, p.borderStrong),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 48.dp),
                ) {
                    Text("重置", color = p.textPrimary, fontSize = 14.sp)
                }
            }
        }
        HorizontalDivider(color = p.border)

        // Band 3: High-Contrast Monospace Log Stream
        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .background(p.bgCode)
                .padding(horizontal = 20.dp, vertical = 8.dp),
        ) {
            items(
                items = filteredLogs,
                key = { it.id },
                contentType = { it.level },
            ) { log ->
                val lvlColor = when (log.level) {
                    "ERROR" -> p.dangerText
                    "WARN" -> p.cautionText
                    "DEBUG" -> p.textMuted
                    else -> p.accentText
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    Text(log.timestamp, style = MonoCodeStyle, color = p.textMuted, modifier = Modifier.width(74.dp))
                    Text(log.level, style = MonoCodeStyle, color = lvlColor, fontWeight = FontWeight.Bold, modifier = Modifier.width(56.dp))
                    Text("[${log.module}]", style = MonoCodeStyle, color = p.safeText, modifier = Modifier.width(86.dp))
                    Text(log.message, style = MonoCodeStyle, color = p.textPrimary, modifier = Modifier.weight(1f))
                }
                HorizontalDivider(color = p.border)
            }
        }
    }
}
