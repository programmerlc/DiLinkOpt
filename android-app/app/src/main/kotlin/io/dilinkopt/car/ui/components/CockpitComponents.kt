package io.dilinkopt.car.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.waitForUpOrCancellation
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.dilinkopt.car.R
import io.dilinkopt.car.ui.model.ChangelogReleaseUi
import io.dilinkopt.car.ui.model.DryRunRequestUi
import io.dilinkopt.car.ui.model.UndoToastUi
import io.dilinkopt.car.ui.model.UxMode
import io.dilinkopt.car.ui.theme.LocalCockpitPalette
import io.dilinkopt.car.ui.theme.MonoCodeStyle
import kotlinx.collections.immutable.ImmutableList
import kotlinx.coroutines.launch

/**
 * Flat industrial section surface: 1dp border, 0 elevation (ZERO shadowElevation on scrolling items).
 */
@Composable
fun SectionSurface(
    modifier: Modifier = Modifier,
    padding: Dp = 18.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val p = LocalCockpitPalette.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(p.bgSurface)
            .border(1.dp, p.border, RoundedCornerShape(10.dp))
            .padding(padding),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        content = content,
    )
}

@Composable
fun StatusBanner(
    text: String,
    tone: Color,
    background: Color,
    modifier: Modifier = Modifier,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(background)
            .border(1.dp, tone.copy(alpha = 0.45f), RoundedCornerShape(8.dp))
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = text,
            color = tone,
            fontSize = 14.sp,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.weight(1f),
        )
        if (actionLabel != null && onAction != null) {
            Spacer(Modifier.width(12.dp))
            OutlinedButton(
                onClick = onAction,
                border = BorderStroke(1.dp, tone),
                shape = RoundedCornerShape(6.dp),
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Text(actionLabel, color = tone, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
fun <T> SegmentedControl(
    options: ImmutableList<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    minHeight: Dp = 48.dp,
) {
    val p = LocalCockpitPalette.current
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(6.dp))
            .background(p.bgSubtle)
            .border(1.dp, p.border, RoundedCornerShape(6.dp))
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(3.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        options.forEach { (value, label) ->
            val isSelected = value == selected
            Box(
                modifier = Modifier
                    .heightIn(min = minHeight - 6.dp)
                    .clip(RoundedCornerShape(5.dp))
                    .background(if (isSelected) p.bgSurface else Color.Transparent)
                    .border(
                        width = if (isSelected) 1.dp else 0.dp,
                        color = if (isSelected) p.borderStrong else Color.Transparent,
                        shape = RoundedCornerShape(5.dp),
                    )
                    .clickable { onSelect(value) }
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = label,
                    color = if (isSelected) p.accentText else p.textMuted,
                    fontSize = 14.sp,
                    fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
fun KeyValueRow(
    keyText: String,
    valueText: String,
    subNote: String? = null,
    valueColor: Color? = null,
    modifier: Modifier = Modifier,
) {
    val p = LocalCockpitPalette.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            text = keyText,
            color = p.textMuted,
            fontSize = 14.sp,
            modifier = Modifier.weight(0.42f),
        )
        Spacer(Modifier.width(12.dp))
        Column(modifier = Modifier.weight(0.58f)) {
            Text(
                text = valueText,
                color = valueColor ?: p.textPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium,
            )
            if (!subNote.isNullOrBlank()) {
                Text(
                    text = subNote,
                    color = p.textMuted,
                    fontSize = 14.sp,
                )
            }
        }
    }
}

/**
 * ISO-15005 automotive 1.5s Hold-to-Confirm radial ring button.
 * Progress is read strictly inside `drawBehind` -> ZERO recompositions while holding!
 */
@Composable
fun HoldToConfirmButton(
    label: String,
    enabled: Boolean,
    holdDurationMs: Int = 1500,
    onConfirmed: () -> Unit,
    modifier: Modifier = Modifier,
    dangerStyle: Boolean = true,
) {
    val p = LocalCockpitPalette.current
    val scope = rememberCoroutineScope()
    val progress = remember { Animatable(0f) }

    val bgColor = when {
        !enabled -> p.bgSubtle
        dangerStyle -> p.dangerSolid
        else -> p.accent
    }
    val fgColor = when {
        !enabled -> p.textMuted
        dangerStyle -> p.dangerOn
        else -> p.accentOn
    }
    val ringTrack = fgColor.copy(alpha = 0.25f)

    Row(
        modifier = modifier
            .heightIn(min = 56.dp)
            .clip(RoundedCornerShape(6.dp))
            .background(bgColor)
            .pointerInput(enabled, holdDurationMs) {
                if (!enabled) return@pointerInput
                awaitEachGesture {
                    awaitFirstDown(requireUnconsumed = false)
                    val holdJob = scope.launch {
                        progress.snapTo(0f)
                        progress.animateTo(
                            targetValue = 1f,
                            animationSpec = tween(durationMillis = holdDurationMs, easing = LinearEasing),
                        )
                        if (progress.value >= 0.99f) {
                            onConfirmed()
                            progress.snapTo(0f)
                        }
                    }
                    waitForUpOrCancellation()
                    if (holdJob.isActive) {
                        holdJob.cancel()
                        scope.launch { progress.snapTo(0f) }
                    }
                }
            }
            .padding(horizontal = 18.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Radial progress ring drawn purely in DrawScope (drawBehind) -> 0 recompositions
        Box(
            modifier = Modifier
                .size(26.dp)
                .drawBehind {
                    val strokePx = 3.dp.toPx()
                    val inset = strokePx / 2f
                    val arcSize = Size(size.width - strokePx, size.height - strokePx)
                    val topLeft = Offset(inset, inset)
                    drawArc(
                        color = ringTrack,
                        startAngle = 0f,
                        sweepAngle = 360f,
                        useCenter = false,
                        topLeft = topLeft,
                        size = arcSize,
                        style = Stroke(width = strokePx, cap = StrokeCap.Round),
                    )
                    val sweep = progress.value * 360f
                    if (sweep > 0f) {
                        drawArc(
                            color = fgColor,
                            startAngle = -90f,
                            sweepAngle = sweep,
                            useCenter = false,
                            topLeft = topLeft,
                            size = arcSize,
                            style = Stroke(width = strokePx, cap = StrokeCap.Round),
                        )
                    }
                },
        )
        Text(
            text = label,
            color = fgColor,
            fontSize = 16.sp,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

/**
 * 8-second driver-near Undo Toast anchored bottom-left for immediate zero-regret reversal.
 */
@Composable
fun UndoToast(
    toast: UndoToastUi,
    onUndo: () -> Unit,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val p = LocalCockpitPalette.current
    Column(
        modifier = modifier
            .widthIn(max = 560.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(p.bgSurface)
            .border(1.dp, p.accent, RoundedCornerShape(8.dp))
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = "${toast.message}（${toast.secondsRemaining}s）",
                color = p.textPrimary,
                fontSize = 15.sp,
                modifier = Modifier.weight(1f),
            )
            Button(
                onClick = onUndo,
                colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                shape = RoundedCornerShape(6.dp),
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Icon(painterResource(R.drawable.ic_undo), contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("一键撤销", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            }
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, p.borderStrong),
                shape = RoundedCornerShape(6.dp),
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Text("忽略", color = p.textMuted, fontSize = 14.sp)
            }
        }
        // Countdown strip
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(4.dp)
                .clip(RoundedCornerShape(2.dp))
                .background(p.bgSubtle),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth(fraction = (toast.secondsRemaining / 8f).coerceIn(0f, 1f))
                    .height(4.dp)
                    .background(p.accent),
            )
        }
    }
}

@Composable
fun DryRunConfirmDialog(
    request: DryRunRequestUi,
    uxMode: UxMode,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    val p = LocalCockpitPalette.current
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Column(
            modifier = Modifier
                .widthIn(min = 420.dp, max = 680.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(p.bgSurface)
                .border(1.dp, p.borderStrong, RoundedCornerShape(10.dp))
                .padding(22.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(request.title, color = p.textPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
            Text(request.summaryPlain, color = p.textPrimary, fontSize = 16.sp)

            if (uxMode == UxMode.GEEK) {
                Text("将执行的底层白名单指令", color = p.textMuted, fontSize = 14.sp)
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(6.dp))
                        .background(p.bgCode)
                        .border(1.dp, p.border, RoundedCornerShape(6.dp))
                        .padding(12.dp),
                ) {
                    Text(request.commandGeek, style = MonoCodeStyle, color = p.accentText)
                }
            }

            Text("对应回滚凭证（POSIX 原子写入 rollback.txt）", color = p.textMuted, fontSize = 14.sp)
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(6.dp))
                    .background(p.bgCode)
                    .border(1.dp, p.border, RoundedCornerShape(6.dp))
                    .padding(12.dp),
            ) {
                Text(request.rollbackCommand, style = MonoCodeStyle, color = p.safeText)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedButton(
                    onClick = onDismiss,
                    border = BorderStroke(1.dp, p.borderStrong),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("取消", color = p.textPrimary, fontSize = 16.sp)
                }
                Spacer(Modifier.width(12.dp))
                Button(
                    onClick = onConfirm,
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 52.dp),
                ) {
                    Text("确认执行并留档", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
fun WhatsNewModal(
    releases: ImmutableList<ChangelogReleaseUi>,
    uxMode: UxMode,
    onViewAllHistory: () -> Unit,
    onAcknowledge: () -> Unit,
) {
    val p = LocalCockpitPalette.current
    Dialog(
        onDismissRequest = onAcknowledge,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Column(
            modifier = Modifier
                .widthIn(min = 460.dp, max = 760.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(p.bgSurface)
                .border(1.dp, p.accent, RoundedCornerShape(10.dp))
                .padding(22.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = "本次更新内容（已合并 ${releases.size} 个版本）",
                color = p.textPrimary,
                fontSize = 22.sp,
                fontWeight = FontWeight.Bold,
            )
            Column(
                modifier = Modifier
                    .heightIn(max = 380.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                releases.forEach { rel ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(p.bgSubtle)
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "v${rel.versionName} · ${if (uxMode == UxMode.PLAIN) rel.titlePlain else rel.titleGeek}",
                            color = p.accentText,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                        )
                        rel.items.forEach { item ->
                            val tag = when (item.category) {
                                "feat" -> "【新功能】"
                                "opt" -> "【优化】"
                                else -> "【安全修复】"
                            }
                            Text(
                                text = "$tag ${if (uxMode == UxMode.PLAIN) item.plain else item.geek}",
                                color = p.textPrimary,
                                fontSize = 15.sp,
                            )
                        }
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
            ) {
                OutlinedButton(
                    onClick = onViewAllHistory,
                    border = BorderStroke(1.dp, p.borderStrong),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 56.dp),
                ) {
                    Text("查看全部历史版本", color = p.textPrimary, fontSize = 15.sp)
                }
                Spacer(Modifier.width(12.dp))
                Button(
                    onClick = onAcknowledge,
                    colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                    shape = RoundedCornerShape(6.dp),
                    modifier = Modifier.heightIn(min = 56.dp),
                ) {
                    Text("知道了，开始体验", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

/**
 * Split-screen 6-digit zero-friction pairing wizard modal with large driver-friendly keypad.
 */
@Composable
fun PairingWizardModal(
    onOpenWirelessDebugSettings: () -> Unit,
    onPairedSuccess: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val p = LocalCockpitPalette.current
    var pinDigits by remember { mutableStateOf("") }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Column(
            modifier = Modifier
                .widthIn(min = 500.dp, max = 820.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(p.bgSurface)
                .border(1.dp, p.borderStrong, RoundedCornerShape(10.dp))
                .padding(22.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("免电脑 6 位码分屏配对向导", color = p.textPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                OutlinedButton(
                    onClick = onDismiss,
                    border = BorderStroke(1.dp, p.borderStrong),
                    modifier = Modifier.heightIn(min = 48.dp),
                ) {
                    Text("关闭", color = p.textMuted, fontSize = 14.sp)
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                // Left half: guidance & NsdManager auto-port discovery
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(8.dp))
                        .background(p.bgSubtle)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text("步骤 1：左屏打开系统「无线调试」", color = p.accentText, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                    Text(
                        "支持 DiLink 1/3 + 2/3 分屏同框：NsdManager 自动发现本地无线调试端口，无需记忆 IP 与端口号。",
                        color = p.textMuted,
                        fontSize = 14.sp,
                    )
                    OutlinedButton(
                        onClick = onOpenWirelessDebugSettings,
                        border = BorderStroke(1.dp, p.accent),
                        shape = RoundedCornerShape(6.dp),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp),
                    ) {
                        Text("安全直达系统开发者选项", color = p.accentText, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    }
                    Text(
                        "回退方案：若系统未开启分屏，也可通过顶部通知栏直接回复 6 位配对码。",
                        color = p.textMuted,
                        fontSize = 14.sp,
                    )
                }

                // Right half: 76dp driver-friendly numeric keypad
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(8.dp))
                        .background(p.bgCanvas)
                        .border(1.dp, p.border, RoundedCornerShape(8.dp))
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text("步骤 2：输入 6 位配对码", color = p.textPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        repeat(6) { idx ->
                            val ch = pinDigits.getOrNull(idx)?.toString() ?: "·"
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .height(52.dp)
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(p.bgSurface)
                                    .border(1.dp, if (idx == pinDigits.length) p.accent else p.borderStrong, RoundedCornerShape(6.dp)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(ch, color = p.textPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }

                    val rows = listOf(
                        listOf("1", "2", "3"),
                        listOf("4", "5", "6"),
                        listOf("7", "8", "9"),
                        listOf("清空", "0", "退格"),
                    )
                    rows.forEach { rowKeys ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            rowKeys.forEach { key ->
                                Box(
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(64.dp)
                                        .clip(RoundedCornerShape(6.dp))
                                        .background(p.bgSurface)
                                        .border(1.dp, p.borderStrong, RoundedCornerShape(6.dp))
                                        .clickable {
                                            when (key) {
                                                "清空" -> pinDigits = ""
                                                "退格" -> if (pinDigits.isNotEmpty()) pinDigits = pinDigits.dropLast(1)
                                                else -> if (pinDigits.length < 6) pinDigits += key
                                            }
                                        },
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(key, color = p.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }

                    Button(
                        onClick = { onPairedSuccess(pinDigits) },
                        enabled = pinDigits.length == 6,
                        colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.accentOn),
                        shape = RoundedCornerShape(6.dp),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp),
                    ) {
                        Text("立即执行 SPAKE2 无线配对", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}
