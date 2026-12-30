# DiLinkOpt（宋享清风）— 比亚迪车机 Rust 核心极致性能与工业级座舱系统优化规格书（v3.2 实车稳定性红队加固定稿）

> **文档状态**：`v3.2 Red-Team Hardened Final — 通过 5 轮实车稳定性与极致性能红队审计并完成全部 6 项 P0/P1 加固，待终审后即刻编码`  
> **基准车型**：2026 款比亚迪宋 Ultra EV 605 超越款（DiLink 100 智能座舱高阶版 + UI 7.0，联发科 6nm D100 / MT8673 `arm64-v8a`，Android 13/14+，15.6 寸旋转/横屏 `1920×1080 @ 240dpi` 纯触控，严格免 Root，2606+/2609+ 固件重启自动关闭 ADB）  
> **已锁定基线**：产品名 **DiLinkOpt（宋享清风）** ｜ 包名 **`io.dilinkopt.car`** ｜ 协议 **`MIT OR Apache-2.0`**（Clean-Room）｜ 工具链 **`D:\SystemCache\DevCache`** 已验通  
> **关联文档**：
> - 开源社区 Top 25 推荐榜单与工业级源码审计：[01-opensource-leaderboard-and-source-audit.md](file:///d:/Local_Repository/Projects/Others/byd/docs/01-opensource-leaderboard-and-source-audit.md)
> - 15.6 寸零滚动车规 HMI 交互高保真原型（v3.1 双模 7+1 视图）：[03-ui-prototype-preview.html](file:///d:/Local_Repository/Projects/Others/byd/docs/03-ui-prototype-preview.html)
> - 宋 Ultra EV 开源替代车机软件生态调研：[byd-song-ultra-ev-2026-opensource-car-apps-report.md](file:///d:/Local_Repository/Projects/Others/byd/byd-song-ultra-ev-2026-opensource-car-apps-report.md)

---

## 0. 一页纸车主白话总览（1 分钟看懂 DiLinkOpt v3.2）

### 0.1 这款软件解决什么痛点？

新车车机硬件强悍，但日常用车常遇六大痛点：**商业预装后台偷跑吃内存与 5G 流量**、**营销推送烦人又怕误关导航提醒**、**重复音乐/旧安装包堆满空间**、**导航播报后音乐不恢复不知谁占了声音**、**每次官方 OTA 后 `DiPlay`/`MusicFree`/`LX-N-MUSIC-PLUS` 掉保活且装包要插拔 U 盘**、**车友群流传脚本担心投毒误杀车控**。

**DiLinkOpt（宋享清风）** 把极致压榨的 10-Crate Rust 系统内核藏在幕后，在 15.6 寸中控屏上做成**零滚动一瞥即达、普通车主 3 秒上手、极客可一键透视底层**的终极工业级座舱管家：
- **极致轻快、后台绝对零开销**：采用 Android 15+ 16KB 页对齐未压缩直连 `mmap` 封装，Release 单包诚实控在 **`5.8 – 8.0 MB`**（`/data` 免二次解压省闪存），剥离隐形 AndroidX 启动税后冷启动 **`< 150 ms`**，二次打开应用列表 **`< 25 ms`**，退后台 **`0.0% CPU / 0 MB 内存`**。
- **零 Root、断电不坏账、防篡改可追溯**：不改只读系统分区，不伤 `dm-verity` 与整车质保；空调、360 影像、仪表与小迪语音全部物理上锁；SQLite WAL 两阶段事务 + 4 步原子 `rollback.txt` 免疫锁车突发断电；每一步写操作均记入 **SHA-256 哈希链防篡改审计总账**，随时校验完整性、按条回滚或 3 秒扫码导出脱敏黑匣子日志。
- **2606+ 重启关 ADB 依然省心 + 丝滑自升级**：核心停用与优化一次生效、重启持久；平时零权限打开即可查看 **「车机环境总览」**、跑健康分、查空间与 5G 流量、扫码传包；固定包名与不可变签名保障版本无缝升级，升级后首次驻车启动自动展示跨版合并的「本次更新内容」，并预留左栏常驻离线「版本与更新」中心。

### 0.2 车主核心疑问直答：停用冻结到底能不能清内存与磁盘空间？

| 冻结档位 | 车机白话名称 | 能否清运行内存（RAM）？ | 能否释放磁盘空间（`/data`）？ | 账号数据是否保留？ | 适用对象与实话说明 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Tier A（默认首选）** | **无损停用（保数据）** | ✅ **100% 彻底清零**（强停进程且阻断自启） | ⚪ 仅可另清缓存；不删本体 | ✅ **100% 保留账号与本地数据** | **所有商业预装与第三方应用**。随时 1 秒启用，支持 8 秒防后悔一键撤销。 |
| **Tier B（深度瘦身）** | **深度瘦身冻结（清空间）** | ✅ **100% 彻底清零** | ✅ **大幅释放 `/data` 空间**（卸载 `/data/app` 中数百 MB 更新包与 OAT 机器码 + 清缓存） | ⚠️ **可能重置该应用本地数据**（先强制备份更新版 APK + SHA-256，再 1.5s 按住确认） | **严格限定于已更新过的出厂系统预装应用**（`FLAG_SYSTEM && FLAG_UPDATED_SYSTEM_APP`）。**实话科普**：只读 `/system` 分区的出厂原始本体在免 Root 下不可且绝不应物理删除（保护 `dm-verity` 与官方 OTA 100% 通过）。 |

### 0.3 「简明白话（默认） vs 极客透视（一键切换）」与 18 项零术语词典

顶栏常驻 **`[ 简明白话 | 极客透视 ]`** 分段开关：默认隐藏一切英文包名、UID、Shell 命令、AXML/DEX 分项、ELF 与哈希值，只展示中文软件名、红绿灯安全等级与量化收益；切换极客透视立即展开底层证据、`--user <active_uid>` 命令明细、SHA-256 链指纹与 `rollback.txt` 全文。

| 底层技术原词（极客模式可见） | 简明模式大白话文案 | 一句话解释 |
| :--- | :--- | :--- |
| `forceStop + pm disable-user`（Tier A） | **无损停用（保数据）** | 立刻清零内存禁止自启，账号数据全保留，随时 1 秒启用 |
| `pm uninstall <sys_upd> + disable-user`（Tier B） | **深度瘦身冻结（清空间）** | 退回系统预装出厂版清掉膨胀更新包再停用，释放存储空间 |
| `appops RUN_ANY_IN_BACKGROUND + WAKE_LOCK ignore` | **驻车省电静默（重启持久）** | 桌面图标照常保留点开即用，退出后禁止后台偷跑与唤醒 |
| `am set-standby-bucket restricted` | **本次会话深度休眠（加力项）** | 进一步压制后台任务，重启后可能复位（以实车复测为准） |
| `dumpsys notification` + `ACTION_CHANNEL_NOTIFICATION_SETTINGS` | **广告通知一键直达静音** | 精准标出营销推送频道，点一下直达关闭，不误伤导航和音乐 |
| `BYD-Redline` 硬编码与静态三保险 | **车控核心 · 已自动上锁** | 关系空调、360 影像、仪表与驾驶安全，默认锁定防误操作 |
| `Dry-Run` 事务预演 | **操作前效果预览** | 先看清改了啥、省多少内存空间，确认后才执行 |
| `OTA 全维度还原` + `Snapshot Diff` | **官方升级前一键回厂 / 升级对比** | OTA 前 3 秒恢复原厂防失败，升级后一眼看清变动并重放优化 |
| `Cached Apps Freezer` | **系统原生深度省电冻结** | 开启 Android 官方底层冻结机制，闲置后台挂起零耗电 |
| `AOT speed-profile` 预编译 | **常用软件驻车加速** | 停车温度凉快时提前优化高德/音乐冷启动，滑动更跟手 |
| `0.5x` 动画缩放倍率 | **界面切换提速（轻快档）** | 缩短打开软件和切页动画等待，15.6 寸触控更干脆 |
| `NetworkStatsManager` / `dumpsys netstats` | **谁在偷跑车机 5G 流量？** | 免 VPN 按流量排行，揪出后台狂吃车载 5G 流量的软件 |
| `dumpsys alarm` / `batterystats` | **谁在后台偷偷唤醒车机？** | 找出频繁吵醒芯片导致发烫卡顿的后台应用 |
| `dumpsys audio` / `media_session` | **音频焦点实时医生** | 查清导航播报完音乐为何不恢复、谁占了方向盘切歌键 |
| `arm64-v8a` / `armeabi-v7a` / `16KB` | **64 位原生流畅 / 老旧 32 位** | 新车机是纯 64 位芯片，老旧 32 位包偏耗电且未来可能不兼容 |
| `wm density` + 15s Rust Watchdog | **屏幕缩放（15 秒自动防呆还原）** | 调节大屏字体密度，15 秒不点确认自动恢复原厂大小 |
| `hyper 1` + `fast_qr` 局域网投递盒 | **手机扫码免装传包** | 手机浏览器扫码即传安装包、下载报告与黑匣子，关页 0 占用 |
| `audit_ledger` SHA-256 哈希链 + 环形日志 | **操作留痕可校验 · 一键撤销** | 每笔修改带防篡改指纹留档，支持按条精准撤销与脱敏导出 |

### 0.4 100 分可溯源健康卡、4 大一键情景包与 3 步分屏配对向导

1. **100 分可溯源健康评分卡（5 维公开加权 + 点击直入修复队列）**：流畅与内存（25 分）、存储与残留（20 分）、温控与热状态（15 分）、5G 流量与唤醒卫生（20 分）、OTA 护航与备份完整度（20 分）；点击任意扣分维度展开实据，勾选 `Safe` 项合并为单一原子 Dry-Run 修复队列。
2. **4 张车主场景一键情景包**：**提车极简瘦身** / **日常通勤丝滑** / **驻车露营省电** / **官方 OTA 回厂**（均附量化收益预览与回滚保证）。
3. **零摩擦「3 步上手向导 + 6 位码分屏配对」**：第 1 步零权即用（车机环境/存储/查重/扫码）；第 2 步 1 次开启 `GET_USAGE_STATS` 永久解锁每应用空间细分与免 VPN 5G 流量；第 3 步三级零切屏配对（DiLink 分屏同框 + `NsdManager` 自动抓端口 + 右半屏 `76dp` 大键盘 → 通知栏 `RemoteInput` 6 位码直回 → LAN CLI 兜底）。

---

## 1. 绑定架构基线与永久拒绝清单（Explicit Non-Goals）

### 1.1 v3.2 已锁定终极工业与实车红队基线总表

| 维度 | v3.2 实车红队加固锁定基线 | 核心工程依据 |
| :--- | :--- | :--- |
| **产品与协议** | **DiLinkOpt（宋享清风）** / `io.dilinkopt.car` / **`MIT OR Apache-2.0`**（Clean-Room） | `cargo-deny`（`deny.toml`）CI 硬拒任何 GPL/AGPL/LGPL/BUSL 传递依赖 |
| **10-Crate 架构** | 极薄 Compose APK（`UniFFI 0.33.0` + `JNA 5.18.1/5.19.1`）+ 同源 `dilinkopt-cli` + 按需扫码单页 Web 控制台 | 新增 ~180 行纯 Rust `crates/dilinkopt-log`（`+18–35 KB` 替代 `+450 KB–1.1 MB` `tracing-subscriber`） |
| **FFI 异常安全** | `cdylib` Release 强制 **`panic = "unwind"`** + UniFFI `catch_unwind` + Tokio `JoinError` 隔离 | 杜绝 `panic = "abort"` 绕过 `catch_unwind` 导致畸形 APK 触发 `SIGABRT` 闪退 |
| **STR/AVM 实车抗毁** | `CLOCK_BOOTTIME` 看门狗 + `ACTION_SCREEN_ON` STR 僵尸清淤 + `activeTransactionCount == 0` 保护解绑 + `2s pingUserService()` 心跳 + 2PC WAL + Append-Only `audit_ledger` | 免疫锁车 STR 休眠停表、360° AVM 抢占腰斩事务、2609+ `HELPER_DOWN` 假活与突发断电 |
| **车规零滚动 HMI** | 左轨 9 元素精算 **`600 dp <= 656 dp`**（`1.20x` DPI 下 `520 dp`）+ **三档宽度断点（`>=840 / 600–840 / <600 dp`）** + `configChanges` 接管旋转/分屏/密度 + `safeLaunchIntent()` | 100% 适配 UI 7.0 全屏、旋转竖屏与 `1/3 + 2/3` 分屏，杜绝 OEM 设置页跳转闪退 |
| **极致性能与诚实预算** | `useLegacyPackaging = false`（未压缩 16KB 直连 `mmap`）下 Release APK **`5.8 – 8.0 MB`**（目标 `<= 8.0 MB`，硬顶 `<= 9.5 MB`）；剔除 AndroidX 隐形启动器后冷启 **`< 150 ms`**；二次列表 **`< 25 ms`**；单 APK 峰值 **`< 500 KB`**；日志分页 **`< 256 KB`**；前台 **`40–65 MB PSS`**；空转/后台 **`0.0% CPU / 0 MB`** | 尾 64 KiB EOCD `pread` + `[u8; 8192]` 0 分配 + 剥离 `EmojiCompatInitializer`/`ProcessLifecycleInitializer` + `@Immutable` 映射 + 消双层 GPU 过绘 |

### 1.2 永久架构禁区（Explicit Non-Goals — 18 条铁律）

1. **禁止 `PLAY_AUDIO deny` + `MediaProjection` 假独立音量 / 软件重混**（永久静音与破坏原车多声道 DSP）。
2. **禁止独占 `VpnService` 防火墙**（冲突 CarPlay/T-Box 且有 TUN 内存税）。
3. **禁止 Device Owner / `Dhizuku`**（比亚迪车联网账号/多用户冲突与不可逆锁定）。
4. **禁止无障碍服务（`AccessibilityService`）自动点击清理、自动滑动压测与后台常驻保活**。
5. **禁止 Root / Magisk / Xposed / `/system` 只读分区修改 / CAN 总线写帧**。
6. **禁止对外暴露任何 `exported="true"` Shell 中继 `ContentProvider` 或任意字符串命令执行接口**。
7. **禁止替换 UI 7.0 原厂桌面、禁止 `policy_control` 隐藏底部空调 Dock、禁止 `overlay_display_devices` 虚拟浮窗、禁止修改物理分辨率 `wm size`**。
8. **禁止使用 `device_config set_sync_disabled_for_tests persistent`**。
9. **禁止免 Root 虚假承诺备份 `/data/data` 私有应用数据，禁止未探测直接依赖跨包 `INotificationManager.updateNotificationChannelForPackage`（按核验预计会抛 `SecurityException`，需实车探针确认）**。
10. **禁止在 `dilinkopt-ffi` (`cdylib`) Release 使用 `panic = "abort"`**（会废掉 UniFFI `catch_unwind`）。
11. **禁止在车机 UI 出现连续拖拽精细 `Slider`**（违背 ISO 15005，统一使用阶梯分段选择器或大号步进器）。
12. **禁止默认开启 `settings put global adb_allowed_connection_time 0` 或明文 `127.0.0.1:5555` 长期监听**。
13. **禁止使用 `memmap2`（`mmap`）解析 APK/文件**：车机 USB OTG / TF 卡松动或截断文件会触发不可捕获的内核 **`SIGBUS`** 直接崩溃，统一使用 `FileExt::read_at`（`pread`）。
14. **禁止链接参数 `--build-id=none`**：仅省 ~36 字节却彻底破坏实车 tombstone 崩溃堆栈符号化，强制改用确定性 **`-Wl,--build-id=sha1`**。
15. **禁止调用 `HardwarePropertiesManager` 与盲读被 Android 13/14 SELinux 封锁的 `/sys/class/thermal/*`、`/sys/block/zram0/mm_stat`、`/sys/fs/selinux/enforce`、`/proc/stat`（零权态）**，严禁编造假 CPU/温度数值。
16. **禁止引入 `tracing-subscriber` / `tracing-appender`（`+450 KB–1.1 MB`）与 `material-icons-extended`（`+10 MB`）**，防止包体失控。
17. **禁止申请 `android.permission.CAMERA` 或调用 `CameraManager.openCamera()`**：防触碰比亚迪虚拟环视相机 HAL 引发 `bmmcameraserver` 崩溃循环与仪表 DMS 报警（`BYDMate #552` 实车证伪）。
18. **禁止在 15.6" Mali GPU 界面使用 `Modifier.blur()` / `RenderEffect`、滚动列表卡片 `shadowElevation > 0` 或盲目叠加双层全屏窗口背景**，禁止使用不含 16KB 完整修复或退化的 `JNA 5.15.0`/`5.16.0`/`5.19.0`。

---

## 2. 总体系统架构与核心状态机

### 2.1 10-Crate Rust Core + 极薄 Compose HMI 分层架构图

```mermaid
flowchart TB
    subgraph Clients["三端表现层 (Thin Clients)"]
        APK["车机原生 APK: Kotlin + Compose (15.6 寸 600dp 零滚动左轨, 35 枚静态矢量, Startup Profile)"]
        WEB["手机浏览器扫码控制台 (内嵌离线单页 HTML, 手机端零安装)"]
        CLI["桌面同源工具: dilinkopt-cli (无线 ADB / 离线审计 / 验链 / rollback 救砖)"]
    end

    subgraph AndroidBridge["Android 极薄适配层 (Kotlin)"]
        UNI["UniFFI 0.33.0 (panic=unwind + 32条分页 + CancelHandle + DrivingLock + JNA>=5.15)"]
        SHIZ["Shizuku / Porter UserService (daemon=false, version=VERSION_CODE, linkToDeath 熔断)"]
        PLAT["零权与持久适配器: ADPF PowerManager / AudioManager / MediaStore.Downloads / 8MB 混合图标管线"]
    end

    subgraph RustCore["平台无关 Rust Core Workspace (10 Crates, Scudo, 2-Worker Tokio, cargo-deny)"]
        CORE["dilinkopt-core: 2PC 断电事务 / 两档冻结 / 4情景包 / 15s DPI 看门狗 / 生态自愈 / 自升级校验"]
        AUD["dilinkopt-audit: 尾64KiB EOCD pread + AXML/DEX/ELF16KB/SigBlock42 + BYD-Redline + 防投毒"]
        CLN["dilinkopt-cleaner: 自研 3 级查重 (walkdir+blake3) / FileSieve 永久豁免 / Treemap"]
        DIAG["dilinkopt-diag: [u8;8192] 0分配遥测 + dumpsys 解析 + 7类 PII 脱敏 + 诊断树 + 压测实验室"]
        LOG["dilinkopt-log: ~180行纯 Rust 3x5MiB 原子环形日志 + 64KiB 倒序分页 (<256KB RAM)"]
        LAN["dilinkopt-lan: 按需 hyper 1.13 + fast_qr SVG + if-addrs (关页即停 0 MB)"]
        ADB["dilinkopt-adb: AdbTransport Trait (libadb 0.10.0 STLS+SPAKE2 / adb_client 4.0.1 备选)"]
        STO["dilinkopt-storage: SQLite WAL (FULL, user_version 迁移) + Append-Only audit_ledger + 4步原子 rollback"]
    end

    subgraph TargetOS["2026 宋 Ultra EV / DiLink 100 (Android 13/14+, MT8673)"]
        RO["零权与持久只读层: ADPF / MediaDrm / MediaCodec / StorageStats / NetworkStats / SigningCerts"]
        RW["维护期持久化系统层: pm disable-user / Settings.Global / appops / dex2oat / wm density / PackageInstaller"]
    end

    APK --> UNI
    APK --> PLAT
    WEB <--> LAN
    UNI <--> CORE
    UNI -. "反向注入受限回调" .-> SHIZ
    UNI -. "零权平台快照" .-> PLAT
    CLI --> CORE
    CLI --> ADB
    CORE --> AUD
    CORE --> CLN
    CORE --> DIAG
    CORE --> LOG
    CORE --> LAN
    CORE --> STO
    CORE --> ADB
    SHIZ --> RW
    ADB --> RW
    AUD --> RO
    CLN --> RO
    DIAG --> RO
    PLAT --> RO
```

### 2.2 车辆断电抗损两阶段事务状态机（2PC + 不可变审计追加）

```mermaid
stateDiagram-v2
    [*] --> PENDING: 1. Dry-Run 确认后落盘批次与完整清单 (SQLite WAL FULL fsync)
    PENDING --> EXECUTING: 2. 标记 EXECUTING 并 4 步原子写预备 rollback.txt (含父目录 fsync)
    EXECUTING --> VERIFIED: 3. 执行成功并回读实机一致 -> 追加 Append-Only audit_ledger 哈希链
    EXECUTING --> FAILED_ISOLATED: 4. 返回结构化错误 (单包隔离, 追加 FAILED 审计记录)
    EXECUTING --> INTERRUPTED: 5. 锁车突发断电或进程死亡 (下次冷启动由 Recovery 探测)
    INTERRUPTED --> RECONCILED_VERIFIED: 启动只读回读实机已生效 -> 补齐状态并追加 RECONCILED 链记录
    INTERRUPTED --> PENDING: 启动只读回读实机未生效 -> 提供一键续跑剩余项
    VERIFIED --> ROLLED_BACK: 触发 8s 撤销条 / 单条审计回滚 / OTA 回厂 -> 追加 ROLLBACK_SINGLE 链记录
```

### 2.3 三层非 AAOS 行车互锁与 15 秒 DPI 独立看门狗时序图

```mermaid
sequenceDiagram
    actor Driver as 车主 (左驾近手热区)
    participant UI as Compose HMI (68dp 锁 / 1.5s 蓄力环)
    participant Gate as Rust DrivingLock (AtomicBool)
    participant Timer as Rust 15s 看门狗 (CLOCK_BOOTTIME 截止)
    participant DB as SQLite WAL + 原子 rollback.txt + audit_ledger
    participant Priv as UserService / libadb

    Driver->>UI: 选择缩放档位 [0.85x / 1.0x / 1.20x] 并 1.5s 按住确认「已挂 P 挡」
    UI->>Gate: apply_dpi_with_watchdog(target_dpi, parked_attested=true)
    Gate->>Gate: 校验 driving_lock_active == false 且 target_dpi 在 [0.85x, 1.20x] 内
    Gate->>DB: 写原厂 DPI + 持久化 deadline_boottime_ms + 4 步原子写 wm density reset 至 rollback.txt
    Gate->>Priv: 下发 wm density <target_dpi>
    Gate->>Timer: 启动独立 15 秒硬定时器 (锚定 CLOCK_BOOTTIME, 免疫 BYD STR 休眠停表)
    Timer-->>UI: 返回 confirm_token 与剩余秒数
    Note over UI: 即使 Activity 因 DPI/AVM 重建或进 STR 休眠, 唤醒/恢复均按 CLOCK_BOOTTIME 校验
    alt 15 秒内车主点击「画面正常，保留缩放」
        Driver->>UI: 点击确认
        UI->>Timer: confirm_dpi(confirm_token)
        Timer->>DB: 取消定时器并追加 VERIFIED 链记录
    else 超时 15 秒未确认、STR 唤醒已过截止期或 UI 崩溃
        Timer->>Priv: 无条件强制执行 wm density reset
        Timer->>DB: 追加 AUTO_REVERTED 链记录
    end
```

---

## 3. 全量功能规格（基础底座 + 6 大旗舰能力 + 丝滑自升级 + 2 大工业级新菜单）

### 3.1 基础五大核心底座（全部继承 `#9` / `#30` / `#42` 核验护栏）

1. **两档直观冻结与四级风险治理**：
   - 分层规则 `MODEL:song_ultra_ev` (3) > `ROM:dilink100:2606` (2) > `BRAND:byd/SOC:mt8673` (1) > 外部导入 UAD (0)；**未知 ≠ 安全**；`BYD-Redline` 前缀锁 + APK 静态三保险（`sharedUserId="android.uid.system"`、`android:persistent`/`FLAG_PERSISTENT`、平台同签名）物理锁定，解锁需专家模式 + `UNLOCK-REDLINE` + 1.5s 按住确认。
   - **动态用户解析**：严禁硬编码 `--user 0`，全部经 `am get-current-user` 动态解析 `active_uid`（兼容 `user 0` / Android 14 `user 10`）。
   - **Tier A 无损停用（保数据）**：`am force-stop --user <uid> <pkg>` + `pm disable-user --user <uid> <pkg>`（严禁 `pm clear`，配 8s 撤销条）。
   - **Tier B 深度瘦身冻结（清 `/data` 空间）**：严控 `FLAG_SYSTEM && FLAG_UPDATED_SYSTEM_APP`；强制 APK/Split 备份 + SHA-256 校验 → 写账本与 `rollback.txt` → 1.5s 蓄力确认 → 退回出厂版清 `/data/app` 更新与缓存 → `forceStop + disable-user`；明示 `/system` 只读不删以保 OTA。
   - **广告通知一键直达静音**：`dumpsys notification --noredact` + Rust `channel_policy::classify()`（车机安全 `SKIP` 词表）+ **0 权限 1 键直达 `Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS`** + 可选商业包整包静音（`POST_NOTIFICATION ignore`）；不直接依赖 UID 2000 `updateNotificationChannelForPackage`（按核验预计会抛 `SecurityException`，需实车探针确认）。
   - **驻车省电静默（不隐藏图标）**：以跨重启持久的 `cmd appops set --user <uid> <pkg> RUN_ANY_IN_BACKGROUND ignore` + `WAKE_LOCK ignore` 为主干，叠加 `am set-standby-bucket --user <uid> <pkg> restricted` 为会话加力（诚实标注：**重启后可能复位，以实车 `am get-standby-bucket` 复测为准**）。
   - **已改动总账 & 零权离线成分透视**：尾 64 KiB EOCD `pread` + 自研 ~180 行零拷贝 AXML + ~150 行流式 DEX `string_ids` + 按需 ELF64 16KB 页对齐 + Apache-2.0 `LibChecker-Rules` 精简 `.so` 子集（~40 KB + `NOTICE`）。
2. **存储大户、Rust 3 级闪电查重与 5G/唤醒/音频诊断**：
   - 依托跨重启持久 `GET_USAGE_STATS` 调用 `StorageStatsManager` 与 `NetworkStatsManager`（`subscriberId = null`，动态 `getPackageUid()`），免 VPN 输出每应用体积细分与 5G 流量排行；Shizuku 活跃时叠加 `dumpsys netstats/alarm/batterystats/meminfo/audio/media_session`（按需 `< 1.2s`）。
   - 自研 ~150 行 `walkdir 3.1.1` + `blake3 1.8.9` 3 级查重 + 智能保留仲裁 + TF 卡/U 盘多卷 + `FileSieve` 永久豁免（`Emergency`/`Lock`/`Event`/`Sentry`/`byd`/`autonavi`/`amap`/`.indexeddb.leveldb`/`DiLinkOpt`）。
   - **音频焦点医生**：解析 `Audio Focus stack entries` 与 `MediaButtonSession`，提供安全 `forceStop` / `TAKE_AUDIO_FOCUS` 复位（严禁 `PLAY_AUDIO deny`）。
3. **流畅提速与 15s 独立看门狗 DPI**：`0.5x`/`0.75x`/`1.0x` 动效步进器 + `settings put global cached_apps_freezer enabled` + 驻车温控 AOT（`speed-profile`，SoC `< 55°C`、`/data > 15%`、执行期每 5s 查温 `> 58°C` 熔断、`-m speed` 需充电且 `<= 5` 包、`--reset` 回滚）+ 15s 独立看门狗 DPI（限幅 `[0.85x, 1.20x]`，禁 `wm size`，写前落盘 `wm density reset`）+ 实验性 Chain 3（探针门控，`UID >= 10000` 且锁定共用 `sharedUserId` 包，重启复位）。
4. **OTA 护航、可视化时光机、手机扫码传包与全格式安装**：`dilinkopt-lan`（`hyper 1.13.1` + `fast_qr 0.15.0` SVG + `if-addrs 0.16.0`，临时 Token + 6 位 PIN，流式缓冲 `< 4 MB`，关页即 `drop` 0 MB 后台）+ 可视化系统时光机（任意两快照 `< 50 ms` Diff 与差量回放）+ `.apk/.apks/.xapk/.apkm` 零临时拷贝流式安装（`AssetFileDescriptor`、`SDK_INT >= 34` 门控 `0x01000000`、降级 `0x00000080 | 0x00100000`、异常必 `session.abandon()`、装后可选自动清包）+ 宋 Ultra EV 开源好软清单 `Obtainium` JSON 导出。

### 3.2 6 大工业级车机旗舰能力（全部免 Root / 0 MB 后台）

| 旗舰能力 | 核心价值与免 Root 精确实现 | 诚实边界与安全护栏 |
| :--- | :--- | :--- |
| **① 优化前后量化对比实验室（Benchmark Lab）** | 固化 Before/After 同设备实测入库：① `/proc/meminfo` RAM/ZRAM；② UID 2000 `am start -W -S --user <uid>` 3 轮冷启动中位数；③ `dumpsys gfxinfo reset` → **15s 引导手滑（零无障碍）** → 解析 `Janky frames %` 与 P50–P99 | 样本 `< 20` 帧诚实标「非 HWUI 管线，不计掉帧率」绝不造假 `0%`；显式并列动效倍率剥离 0.5x 干扰；驻车限定且禁测前台导航/通话 |
| **② 比亚迪开源生态一键保活与 OTA 复活（Auto-Healer）** | 覆盖 `DiPlay`/`MusicFree`/`LX-N-MUSIC-PLUS`/`PiliPlus`/`BYDMate`/`Home Assistant`/`LocalSend`/`Obtainium`；冷启动感知 `persist.sys.version` 变化浮出复活卡：修 `deviceidle` + `appops` + `TAKE_AUDIO_FOCUS` + **`com.netease.cloudmusic.iot` 小迪语音签名冲突诊断** + 1 键直达 `com.byd.appstartmanagement/.frame.AppStartManagement` | 诚实说明原厂自启库为比亚迪私有，需配合直达原厂页复核「允许自启」与多任务加锁 |
| **③ 评分卡可溯源诊断树 + 统一事务修复队列** | 每个扣分项携带 `ScoreDeductionItem` 证据链；跨维度勾选 `Safe` 项去重合并为**单一原子 Dry-Run 事务队列**执行并记入 `audit_ledger` + `rollback.txt` | 绝不将 `BYD-Redline` 排入自动队列；`Caution` 默认不勾选 |
| **④ 自动脱敏黑匣子导出（已集成至 §3.5 审计中心）** | 汇总验机单、硬件快照、审计链、环形日志、`rollback.txt`、`logcat -d -b crash` + `events(am_anr/am_proc_died)`，经 7 类 Rust PII 脱敏 + `SHA256SUMS.txt` 打包 `.zip` | 诚实规避 Android 13/14 SELinux 对 `/data/anr` 与 `dropbox` 的 UID 2000 拦截，2s 软探针后在 `manifest.json` 标 `restricted_by_android13_selinux_uid2000` |
| **⑤ 防投毒车友会配方交换（`.dilinkopt.json`）** | 纯声明式操作（**绝无 Shell 字符串**）+ `canonical_sha256` 验签 + 跨车型/SoC/固件预警 + **本机 `BYD-Redline` 三保险强制清洗防火墙**自动剥离高危车控/系统包 | 即使哈希合法也强制清洗，100% 免疫车友群投毒脚本 |
| **⑥ 已装第三方软件供应链与签名卫士** | 混合 `PackageManager.GET_SIGNING_CERTIFICATES` + 尾 64 KiB `pread` 纯 Rust `APK Sig Block 42`（预装前扫 Inbox），预警 `testkey`/`FLAG_DEBUGGABLE`、公开密钥（如 `DiPlay-CN`）、隐藏 `BIND_ACCESSIBILITY_SERVICE`、`REQUEST_INSTALL_PACKAGES`、32 位与 `targetSdk < 28` | 已装包若 `/data/app` 受阻自动平滑回退 `PackageManager` 权威签名数据 |

### 3.3 丝滑无缝版本升级、多源错峰容灾、首次启动 What's New 与离线历史版本中心

1. **无缝自升级、防进程自杀 3 阶段协议与零丢失迁移**：
   - **不可变正式签名与零丢失迁移**：固定包名 `io.dilinkopt.car` + 不可变 Release Keystore；SQLite `PRAGMA user_version` 单向前进事务迁移（迁移前 4 步原子生成 `.pre_upgrade_vN.bak` 热备份，失败自动回滚恢复，保障 `ota_snapshots`/`audit_ledger`/`txn_batches` 零丢失）；`byd_dilink100_rules.json` 与 `.dilinkopt.json` 向后兼容 `schema_version`；绑定 `UserServiceArgs.version(BuildConfig.VERSION_CODE)` 覆盖升级后强制销毁旧 `app_process` 重载新版 `.so`。
   - **防自升级进程自杀竞态协议（化解 `SIGKILL` 杀宿主进程难题）**：① **提交前围栏**：校验签名与哈希通过后立即关闭 LAN 监听与采样、执行 **`PRAGMA wal_checkpoint(TRUNCATE)`** 刷空 WAL 并在 `app_meta` 写入 `pending_self_upgrade`；② **`system_server` 异步托管提交**：Shizuku 态经 **`ShizukuBinderWrapper(IPackageInstaller)`** 直接向 `system_server` 提交 `Session.commit(statusIntentSender)` 并立即返回（**严禁阻塞在 `daemon(false)` `UserService` 内，避免宿主被 `SIGKILL` 同步拉死 `UserService`！**；异常回退 `IShizukuService.newProcess` 静态命令数组），状态回调必须使用 **Manifest 静态注册 `SelfUpdateStatusReceiver`**；③ **升级后冷启动和解**：静态 `MY_PACKAGE_REPLACED` 接收器仅做轻量通知，**严禁在 `onReceive()` 内初始化 Rust/SQLite 或重绑 Shizuku**；下次冷启动统一和解 `pending_self_upgrade`、清理临时安装包、完成迁移、追加 `SELF_UPGRADE` 链记录、复核 `GET_USAGE_STATS` 并弹 What's New。
2. **三源错峰并发容灾与 Obtainium 镜像重写策略（国内 5G 友好、零信任防投毒）**：
   - **用户可配置三源优先级链**：① **优先级 1**：GitHub 官方仓库（`https://github.com/<owner>/<repo>`）；② **优先级 2**：用户自定义 GitHub 镜像前缀（如自建 Cloudflare Worker 或用户手动填入的 `https://gh-proxy.org/`，**强制 `https://` 校验，代码中严禁硬编码不可信第三方公共代理 URL**）；③ **优先级 3**：Gitee 官方仓库（`https://gitee.com/<owner>/<repo>`）。支持策略切换：**`标准优先级（GitHub优先·错峰并发）`（默认）** / **`国内5G极速（镜像优先）`** / **`严格串行`**。
   - **错峰并发容灾（Staggered Happy-Eyeballs，杜绝 30s 串行干等）**：`t = 0ms` 探测 GitHub 官方（硬超时 `2.5s`）；`t = 1.2s` 若仍未返回则并行拉起用户镜像（硬超时 `3.0s`）；`t = 2.4s` 若仍未返回则并行拉起 Gitee 官方（硬超时 `3.0s`）。任一高优先级源返回有效 `HTTP 200` 合法 JSON 立即胜出，并通过 `CancellationToken` 取消低优先级请求（自动拦截代理 HTML 报错页与劫持页）。
   - **三源全失效结构化诊断**：最坏总等待 **`<= 5.5s`**；若三个源全部失败，返回逐源精确诊断（如 `GitHub: timeout` / `用户镜像: HTTP 502 或非 JSON 劫持页` / `Gitee: 404`），并给出 1 键动作：**「修改镜像配置」 / 「改用手机扫码快传更新」 / 「重试」**。
   - **零信任下载校验与 Obtainium JSON 动态重写**：无论哪个源胜出（GitHub / 用户镜像 / Gitee / 手机扫码推包），Rust 强制校验 **ZIP 魔数 `PK\x03\x04` + 锁定发布签名证书 SHA-256 + `SHA256SUMS`** 后才允许安装；导出 **Obtainium 追更配置 JSON**（`apps[]` 含 `id`、`url` 与转义 `additionalSettings` 内置 `arm64-v8a` 过滤与签名校验）时，自动按三源实测胜出源动态重写每款开源软件的 `url` / 镜像前缀（全部不可达时明示逐应用报错提示）。
3. **升级后首次启动自动展示「本次更新内容（What's New）」**：`app_meta.last_seen_version_code` 精确分流——全新安装（`0`）直入 3 步向导不弹更新框；覆盖升级（`current > last_seen`）弹非阻塞 15.6" What's New（按「新增功能 / 体验优化 / 安全与修复」分组，跟随简明/极客双模，**跨多版本自动按倒序合并全部中间版本更新记录**）；**行车锁开启时自动推迟至驻车后展示**；点击「知道了」落盘永不重弹。
4. **左轨底部常驻菜单「版本与更新」**：展示当前 App / Rust Core / 规则库版本、锁定证书指纹摘要、迁移健康态、**三源镜像配置与测速区**、1 键检查更新/扫码升级，以及 **100% 离线内置 `assets/changelog_zh.json`** 全量历史时间轴（支持 `全部 / 新功能 / 优化 / 安全修复` 筛选与双模切换）。

---

### 3.4 工业级新菜单 A —「车机环境总览（Vehicle Environment & Hardware Telemetry）」

> **全局零写死铁律（Zero-Hardcoding Mandate）**：本菜单正式升格并吸收原「提车 5 分钟一键验机单」。**全部车机参数与指标（车型、SoC、CPU 核频、GPU、RAM/ZRAM、存储/TF/OTG、温控、分辨率/DPI/刷新率、Widevine/硬解、DiLink 固件/MCU/vbmeta/槽位/active_uid/SELinux，以及天神之眼/激光雷达智驾域）必须 100% 由车机实际运行环境动态探针读取**（`Build.*`、`SystemProperties`、`/proc`、`/sys`、`Display.Mode`、`MediaDrm`、`MediaCodecList`、`CameraManager`、`SensorManager`、`PowerManager`、`StatFs`、`StorageManager`、`PackageManager` 与 UID 2000 `dumpsys`）。**严禁将任何官方宣传册静态参数或写死的车型数字作为设备指标展示！** 所有采集项严格执行三态契约 `Available | Degraded | Restricted`（含 `UnexposedIsolatedEcu`），**0 次 `EACCES`/`SecurityException` 崩溃、0 个伪造或硬编码数值、0 个 PII 属性读取**。

#### (1) Android 13/14 七大硬件、智驾域与系统可读性权威矩阵

| 域 | 核心采集指标 | 零权限 (`untrusted_app`) | Shizuku / ADB (`UID 2000`) | Android 13/14 SELinux 实证与优雅降级策略 |
| :--- | :--- | :---: | :---: | :--- |
| **A. SoC / CPU / GPU / Vulkan** | `Build.SOC_MODEL`、`ro.board.platform`、`/proc/cpuinfo` 簇拓扑、`cpuinfo_min/max_freq`、`Os.sysconf(_SC_PAGESIZE)`（4KB/16KB 页）、`EGL14` 后台 `1×1` PBuffer GPU/GLES 3.2、Vulkan 硬件版本；实时频率（软探 `scaling_cur_freq`）与全局 CPU 负载（`/proc/stat`） | ✅ 静态拓扑/页大小/GPU/Vulkan；⚠️ `scaling_cur_freq` 视 DAC；❌ `/proc/stat` 受禁 | ✅ 解锁 `/proc/stat` 全局 CPU 负载与 `dumpsys cpuinfo` | 零权绝不读 `/proc/stat` 或 `cpuinfo_cur_freq`，严禁编造假 CPU%；未授权时展示簇配置 + 热余量压力条并标注「激活 Shizuku 解锁实时负载」 |
| **B. 内存 / ZRAM / 存储与外设卷** | `ActivityManager.MemoryInfo` + `/proc/meminfo` 物理 RAM；ZRAM 压缩比；`StorageStatsManager` 标称容量 + `StatFs("/data")`；`StorageManager.getStorageVolumes()` + `/proc/self/mounts` 识别行车记录仪 TF 卡（exFAT/FAT32）与扶手箱 USB OTG | ✅ RAM、存储、外设卷容量；⚠️ 仅逻辑 Swap | ✅ **`dumpsys meminfo`** 精确解析 `ZRAM` 物理占用与压缩比 + `df -T` | **严禁直读被封锁的 `/sys/block/zram0/mm_stat` 与 `/proc/swaps`**；UID 2000 统一经 `dumpsys meminfo` 安全获取 ZRAM 压缩比 |
| **C. 热管理 / 运行时长与深度休眠** | 官方 ADPF **`PowerManager.getCurrentThermalStatus()`** + **`getThermalHeadroom(10)`（内置 `10.5s` 节流防 `NaN`）**；精确 SoC 温度 °C；`elapsedRealtime` vs `uptimeMillis` 计算锁车深度休眠占比；`BOOT_COUNT` + `boot_id` | ✅ ADPF 热节流态、10s 热余量、休眠占比；❌ `sysfs_thermal` 受禁 | ✅ **`dumpsys thermalservice`** 读取 HAL 精确 °C | **永久禁用 `HardwarePropertiesManager`**（需 Device Owner/`DEVICE_POWER`）；**自动剔除虚拟电池恒定 `25.0°C` / `<=0°C` 假值**；零权清晰显示 ADPF 热余量并诚实标注精确 °C 需 UID 2000 |
| **D. 15.6" 显示 / DRM / 硬解与蓝牙音频** | 物理分辨率/逻辑 dp/当前 DPI/刷新率/HDR；`MediaDrm` Widevine L1/L3（`try/finally close()`）；`MediaCodecList` 硬件解码矩阵（`AV1`/`HEVC`/`H.264`/`VP9`）；音频路由与蓝牙 A2DP 编码 | ✅ 屏参、Widevine、硬解矩阵、**零权 `AudioManager.getDevices()`**（绝不弹 `BLUETOOTH_CONNECT`！） | ✅ `dumpsys bluetooth_manager` 解析完整 A2DP 编码（SBC/AAC/LDAC/LHDC） | 绝不为查蓝牙编码向车主索要危险权限 `BLUETOOTH_CONNECT` |
| **E. 比亚迪 DiLink 11 项无 PII 属性与安全基线** | `ro.build.display.id`、`ro.build.version.incremental`、`ro.build.version.security_patch`、`ro.board.platform`、`ro.soc.model`、`ro.product.model`、`persist.sys.version`、`persist.sys.mcu_version`、`ro.boot.vbmeta.device_state`、`ro.boot.slot_suffix`、`ro.boot.verifiedbootstate` + `/proc/self/attr/current` + `2606+` 策略 + `active_uid` | ✅ 前 6 项 + `/proc/self/attr/current`；⚠️ 后 5 项视 OEM `property_contexts` | ✅ `getprop` 补全全部 11 项 + `getenforce` + `am get-current-user` | **代码级 PII 硬拒绝正则**严禁读取 `serialno\|vin\|imei\|iccid\|imsi\|mac\|btaddr\|meid\|udid\|android_id`；严禁零权读 `/sys/fs/selinux/enforce` |
| **F. 10 项运行时能力探测矩阵（`< 120 ms`）** | 并发探测 `active_uid`、`privilege_channel`、`policy_2606_adb_reset`、`usage_stats_access`、`cached_apps_freezer`、`chain3_net_control`、`byd_autostart_page`、`gfxinfo_available`、`bypass_low_target_sdk`、`car_ux_restrictions` | 零权项直接判定 | UID 2000 项完整探测 | 单探针 `800 ms` 硬超时；不支持特性在全站 UI 优雅隐藏或灰显说明 |
| **G. 天神之眼激光雷达与智驾域动态探测** *(以天神之眼 B / DiPilot 300 选装实车为目标验证基准，严禁写死参数)* | **100% 实机运行环境动态探针**：<br>① **非 PII 智驾固件属性动态扫描**：检索 `SystemProperties`（`ro.byd.*` / `persist.sys.*` 中匹配 `adas`/`dipilot`/`lidar`/`mcu` 且通过 PII 拒绝表的键），未命中则如实显示 `当前固件未透出`；<br>② **车机侧智驾与环视关联包实读**：`PackageManager` 动态探测 `com.ts.car.someip.service`（中科创达 SOME/IP 网关）、`com.byd.avm`（全景环视）、`com.byd.adas*` / `com.byd.apa*` / `com.byd.pilot*` 的实际安装态、`versionName`/`versionCode` 与 **`BYD-Redline` 物理锁态**（0 冻结 / 0 卸载 / 0 CAN 写帧）；<br>③ **Android 可见摄像头与传感器只读元数据**：`CameraManager.getCameraIdList()`（**严禁申请 `CAMERA` 权限、严禁调用 `openCamera()`**，外包 `500 ms` 异步超时 + `try/catch(Throwable)` 隔离防 `BYDMate #552` `bmmcameraserver` DMS 故障）与 `SensorManager.getSensorList(TYPE_ALL)` 实时读取向 Android 暴露的逻辑摄像头数与车载传感器类型；<br>④ **独立安全域控硬件项诚实状态**：任何未由车机 OS/系统属性透出的外部 ASIL 智驾 ECU 硬件参数（如车顶激光雷达线数、探测距离、点云/转速/温控、Orin-X 等外部算力芯片 TOPS/负载、毫米波/超声波雷达实时读数），**一律不得从宣传册写死**，必须如实渲染为 **`系统未透出（独立安全域隔离）`** | ✅ 零权动态探测 `PackageManager` 关联包与版本、`CameraManager`/`SensorManager` 实读、`BYD-Redline` 锁态；未透出域控项诚实标 `系统未透出（独立安全域隔离）` | ✅ 仅补充 UID 2000 只读 `getprop` 动态扫描与关联包运行态核验；**严禁触碰或干预任何 ADAS 进程** | **零写死与域控隔离铁律**：外部激光雷达与智驾域控运行于独立 ASIL 安全隔离 ECU（非 Android MT8673 进程空间）；正式版仅当车机固件实际透出属性时才显示实测值，否则严格标 `unexposed_isolated_ecu`，严守零 ADAS 干预与零 CAN 写帧底线 |

#### (2) 一键脱敏硬件与验机规格单导出
顶部一键生成双格式 **Markdown（`vehicle_env_<ts>.md`）+ 规范 JSON（`vehicle_env_<ts>.json`，每项明确携带 `"source": "runtime_probe"` 或 `"status": "unexposed_isolated_ecu"`、`payload_sha256` 与 `unavailable_reasons[]`，绝无写死宣传参数）**，覆盖上述 A–G 全部 7 大域，强制过 7 类 PII 脱敏并支持 §3.5 三通道极速导出。

---

### 3.5 工业级新菜单 B —「操作审计与日志（Operation Audit & Logs）」

采用页内清洁双分段切换：**Tab A「防篡改操作审计总账」** 与 **Tab B「有界滚动日志与极速导出」**：

#### (1) Tab A — 不可变哈希链操作审计总账（`audit_ledger` SQLite WAL）
- **读写分离防破坏**：可变 2PC 中间态留存 `txn_operations`；`audit_ledger`（17 列完整结构见 §6）设 SQLite **`BEFORE UPDATE` / `BEFORE DELETE` 拒绝触发器**，严格 Append-Only 不可篡改。
- **确定性创世哈希与防碰撞规范链**：
  - `GENESIS_HASH = hex(SHA-256("DILINKOPT_AUDIT_GENESIS_V1|io.dilinkopt.car"))`；
  - 采用长度前缀规范编码 `<byte_len>:<utf8_bytes>|` 依次拼接 16 字段（含 `seq_no` 与 `prev_hash`）求 `SHA-256` 存入 `entry_hash`，在 `BEGIN IMMEDIATE` 事务内单调递增落盘（`synchronous=FULL`）。
- **流式 O(1) 内存一键验链 `verify_audit_chain()`**：每批 `256` 行流式核验连续性（防删行 `SEQUENCE_GAP`）、前驱链（防插队）与重算哈希（防篡改），10,000 条 `< 40 ms`、峰值 RAM `< 512 KB`。
- **双模结构化 Diff 与行车锁门控单条回滚**：简明模式读人话 Before/After，极客模式看完整 JSON Diff + 命令 + 哈希指纹；点击单条「撤销此项操作」受 Rust `DrivingLock` 门控并回读验证，最终向 `audit_ledger` 追加新的 `ROLLBACK_SINGLE` 链记录。

#### (2) Tab B — 纯 Rust 有界环形日志引擎（`crates/dilinkopt-log`）
- **极致轻量零 `tracing` 膨胀**：~180 行纯 Rust（`+18–35 KB`，比 `tracing-subscriber` 省 95%），应用私有 `<filesDir>/logs/` 严格硬顶 **`3 × 5 MiB = 15 MiB`**（`dilinkopt.0..2.jsonl`，单条 `<= 8 KiB`）。
- **写前 7 类 PII 硬清洗 + POSIX 原子轮转**：任何日志落盘前强制经 `regex-lite` 7 类 PII 清洗（VIN / 手机号 / MAC / SSID / 公网 IP / GPS / 凭证与硬件唯一码）；`ERROR`/`WARN` 立即 `flush`，达 `5 MiB` 执行 `sync_data -> unlink(2) -> rename(1->2) -> rename(0->1) -> open(0) -> dir.sync_all()`；断电尾行半截自动跳过不崩。
- **4 级 × 8 模块过滤与 `< 256 KB` 倒序分页**：级别（`ERROR`/`WARN`/`INFO`/`DEBUG`）× 模块（`core`/`adb`/`shizuku`/`audit`/`cleaner`/`diag`/`lan`/`upgrade`）；`read_log_page()` 以 **`64 KiB` 倒序 `pread` 分块** 配合 `LogCursor { file_gen, byte_offset, file_inode }`（`inode` 防轮转错位、单次 `2 MiB` 扫描上限 `< 80 ms`、峰值 RAM **`< 256 KB`**）。

#### (3) 3 预设 × 3 通道极速导出矩阵
- **3 大预设**（全部强制过 7 类 PII 脱敏并弹出脱敏计数回执）：
  1. **审计总账（CSV + JSON）**：CSV 强制加 **UTF-8 BOM（`\u{FEFF}`）** 兼容中文 Excel/WPS，并实施 **CSV 公式注入防线**（`= / + / - / @ / \t / \r` 开头单元格前补 `'`）；JSON 附全链校验结果；
  2. **最新运行日志（JSONL / TXT）**：按当前筛选或全量 15 MiB 环缓流式导出；
  3. **支持黑匣子 `.zip`（流式 Deflate `< 4 MB` RAM）**：含 9 项标准证据——`manifest.json`（含受限项诚实清单）、`hardware_snapshot.json/.md`、`audit_ledger.json/.csv`、`logs/dilinkopt.0..2.jsonl`、`system/logcat_crash.txt`（零权降级自身 `HistoricalProcessExitReasons`）、`system/logcat_events_anr.txt`、`rollback.txt`、`redaction_receipt.json`、`SHA256SUMS.txt`（全文件流式 SHA-256 清单）。
- **3 大极速通道（全部 0 MB 后台）**：
  1. **手机扫码 LAN 瞬传（首选）**：复用 `dilinkopt-lan` 临时 128-bit Token + 6 位 PIN + SVG 二维码，流式下载完关页即 `drop`；
  2. **零权限原子保存至 `Download/DiLinkOpt/exports/`**：Android 13/14 调用 **`MediaStore.Downloads`**（`RELATIVE_PATH = "Download/DiLinkOpt/exports"`，`IS_PENDING = 1 -> write+fsync -> IS_PENDING = 0`，免 `MANAGE_EXTERNAL_STORAGE`）；
  3. **Android `FileProvider` 系统分享**：写入应用私有 `cacheDir/exports/`（自动滚动仅留最近 3 份 / `<= 30 MB`），经 `exported="false"` 的 `FileProvider` 一键分享给 LocalSend/蓝牙。

---

## 4. 极致性能、流畅度、供应链与二进制瘦身工程（v3.1 核心突破）

### 4.1 10-Crate Rust Workspace 与链接器极致配置

新增 `crates/dilinkopt-log` 形成 **10 个高内聚精简 Crates**（`audit`, `cleaner`, `diag`, `log`, `lan`, `adb`, `storage`, `core`, `ffi`, `cli`）。

```toml
# 根 Cargo.toml 工业级 Lint 与 Release 配置
[workspace.package]
license = "MIT OR Apache-2.0"
edition = "2024"

[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
indexing_slicing = "deny"
arithmetic_side_effects = "warn"
mem_forget = "deny"
todo = "deny"
unimplemented = "deny"

[profile.release]
opt-level = "z"
lto = "fat"
codegen-units = 1
panic = "unwind"                   # CRITICAL: 保留 unwinding 表保障 UniFFI catch_unwind 拦截意外 panic!
strip = "symbols"
```

- **`.cargo/config.toml`（Android `aarch64-linux-android` 极限瘦身 + 16KB 对齐 + 可复现构建）**：
  ```toml
  [target.aarch64-linux-android]
  rustflags = [
      "-C", "link-arg=-Wl,--gc-sections",
      "-C", "link-arg=-Wl,--icf=safe",
      "-C", "link-arg=-Wl,-z,max-page-size=16384",
      "-C", "link-arg=-Wl,--build-id=sha1",      # 100% 确定性可复现 + 支持 Tombstone 符号化 (严禁 --build-id=none!)
      "--remap-path-prefix=D:\\Local_Repository\\Projects\\Others\\byd=/src/dilinkopt",
      "--remap-path-prefix=D:\\SystemCache\\DevCache\\cargo=/cargo",
  ]
  ```
- **供应链门禁（`deny.toml`）**：CI 首步 `cargo deny check`，许可白名单严格限定 `MIT`/`Apache-2.0`/`BSD-2/3`/`ISC`/`Zlib`/`Unicode-3.0`/`MPL-2.0`（仅 `uniffi`），显式 `deny`：**`openssl-sys`、`czkawka_core`、`tikv-jemallocator`、`memmap2`、`tracing-subscriber`、`tracing-appender`**。
- **JNA 16KB 真修复硬锁定与 R8 防崩规则**：经 `jna/CHANGES.md` 核验，`5.15.0`/`5.16.0` 均不含完整 Android 16KB 修复、`5.19.0` 存在旧版 Android 退化；强制锁定 **`net.java.dev.jna:jna:5.18.1@aar`（或 `5.19.1@aar`，严禁 `5.15.0`/`5.16.0`/`5.19.0`）**；`proguard-rules.pro` 显式配置 `-keep class com.sun.jna.** { *; }`、`-keep class * implements com.sun.jna.** { *; }`、`-keep class uniffi.dilinkopt_ffi.** { *; }`；CI 解压 APK 后对 `lib/arm64-v8a/*.so` 全量执行 `readelf -l` 验证 `Align == 0x4000`。
- **Android 13/14 Manifest 权限与启动税清理**：
  - 显式声明 **`QUERY_ALL_PACKAGES`** + `<queries>`（列明 `com.byd.appstartmanagement`、`com.ts.car.someip.service`、`com.byd.avm` 与 `ACTION_MAIN/LAUNCHER`），保障 Android 13/14 全量可见比亚迪预装包与智驾包；
  - 全部外部/系统页面跳转（`com.byd.appstartmanagement`、`ACTION_CHANNEL_NOTIFICATION_SETTINGS`、`ACTION_USAGE_ACCESS_SETTINGS`、无线调试设置）强制统一走 **`safeLaunchIntent()`**，捕获 `ActivityNotFoundException | SecurityException` 并逐级回退至应用详情页与中文路径指引（0 闪退）；
  - 通过 `tools:node="remove"` 在 `InitializationProvider` 剔除无用 AndroidX 隐形启动器 **`EmojiCompatInitializer`** 与 **`ProcessLifecycleInitializer`**（冷启动直接削减 **`40 – 100 ms`**！）。

### 4.2 五大极致性能与帧率工程纪律

1. **尾部 64 KiB EOCD + `FileExt::read_at`（`pread`）APK/签名定点解析**：
   - 复用固定 `[u8; 65_568]` 缓冲区一次尾读定位 EOCD → `read_at` 定点提取紧贴 Central Directory 之前的 `APK Sig Block 42`（上限 `2 MiB`）→ `64 KiB` 滑动窗口遍历 CD 仅提取 `AndroidManifest.xml` / `classes.dex` / `.so` 头，彻底跳过上万冗余资源条目；**单 APK 峰值堆 `< 500 KB`（5–15× 提速），0 `SIGBUS` 风险**。
2. **零堆分配 `/proc` & `/sys` 采样 + `0.0%` 后台 CPU 硬门控**：
   - `TelemetrySampler` 复用单个 `[u8; 8192]` 栈/结构缓冲 + 手写纯字节 ASCII 整数解析（**0 heap allocs/tick**，单次 `< 120 µs`）；遇到 `EACCES` 一次性标记 `PermDenied` 永不再轮询；
   - Kotlin 端全量禁用普通 `collectAsState()`，强制 **`collectAsStateWithLifecycle(minActiveState = Lifecycle.State.STARTED)`** + **`SharingStarted.WhileSubscribed(stopTimeoutMillis = 0)`**，切后台瞬间触发 `CancelHandle` 停采样，实现严格 **`0.0%` 空转/后台 CPU**。
3. **Compose 60/120Hz 帧纪律、UniFFI `@Immutable` 映射与 Mali GPU 零过绘**：
   - 所有 `LazyColumn` 强制 `key` + `contentType` + `derivedStateOf`（蓄力环进度在 `drawBehind`/`graphicsLayer` 读取，0 重组）；**强制在 ViewModel 层将 UniFFI 生成的 `kotlin.collections.List<T>` 映射为 `@Immutable` UI 模型 + `ImmutableList`**，配合 Strong Skipping 达成 Compose Compiler Reports 真正 **`0 Unstable`**；
   - 消除 15.6" Mali GPU 全屏双层过绘（切回主主题后 `window.setBackgroundDrawable(null)` / `windowBackground="@null"`），**严禁 `Modifier.blur()` / `RenderEffect` 与滚动卡片 `shadowElevation > 0`**；
   - AGP 8.3+ 正式启用 `baselineProfile { dexLayoutOptimization = true }`（+22–48 KB 换冷启再提速 15–30%、首滑掉帧降 40–60%）；仅在 `debugImplementation`/`benchmarkImplementation` 引入 `JankStats`（Release 0 增量）。
4. **混合图标解码管线（`RGB_565` 透明坑精准避雷）**：
   - 固定 `8 MB` App 级 `LruCache<String, ImageBitmap>`（`onTrimMemory` 降容至 `2 MB`）+ `limitedParallelism(3)` + `produceState` 滑出取消；
   - **仅对纯不透明旧图标**（`drawable !is AdaptiveIconDrawable && drawable.opacity == PixelFormat.OPAQUE`）使用 **`Bitmap.Config.RGB_565`**（`18 KB`/张省 50% 内存）；**所有 `AdaptiveIconDrawable` 与透明图标严格保持 `Bitmap.Config.ARGB_8888`**（`36 KB`/张，杜绝昼夜切换圆角黑块）。
5. **Gradle 资源与图标极致瘦身 + 冷启动 `< 150 ms` / 二次打开 `< 25 ms`**：
   - `androidResources { localeFilters += listOf("zh", "en") }`（`-180~350 KB`）、`packaging.resources.excludes` 剔除 `kotlin/**` 与 `DebugProbesKt.bin`（`-150~300 KB`；合规 `NOTICE.txt` 放 `assets/`）、R8 Full Mode（`-80~150 KB`）、**仅手选 ~35 枚静态 XML Vector Drawable（`< 15 KB`，严禁 `material-icons-extended` 与 `material-icons-core`）**；
   - `Application.onCreate()` 空壳 + Startup Profile + 懒加载 `.so`/Tokio + Debug `StrictMode.penaltyDeath()` → 冷启动 **`< 150 ms`**；SQLite `apk_audit_cache` 联合指纹命中 → 二次打开应用列表 **`< 25 ms`**。

### 4.3 断电抗损、STR 休眠/AVM 抢占韧性与 Shizuku 容错（红队加固）

- **POSIX 4 步原子写 `rollback.txt`**：头部 `# SHA256` → 写 `.tmp.<uuid>` → `tmp.sync_all()` → 留 `.bak` 并原子 `rename` → **父目录 `dir.sync_all()`**；冷启动 `< 20 ms` `PRAGMA quick_check(1)` + 断电残余 `EXECUTING` 只读 Reconcile 与一键续跑/回滚。
- **BYD STR 休眠清淤 & 360° AVM 事务保护**：
  - 监听 `ACTION_SCREEN_ON` + `ConnectivityManager.NetworkCallback`，检测到 STR 唤醒（`elapsedRealtime` 跃变 `> 30 s`）立即拆除半开僵尸 `libadb` TLS 与 `hyper` LAN 连接；双端均开 TCP Keepalive（`idle=15s, interval=5s, count=3`），`dilinkopt-lan` 在 `onStop()` 立即 `drop` 监听 + `300s` `CLOCK_BOOTTIME` 空闲硬超时；
  - DPI 看门狗锚定 **`CLOCK_BOOTTIME`**（绝不单用会在 STR 停表的 `CLOCK_MONOTONIC`）并持久化 `deadline_boottime_ms`；
  - **`onStop()` 10 秒延迟 `unbindUserService` 强制门控于 `activeTransactionCount == 0 && !dpiWatchdogActive`**（`DiLinkOptEngine` 与 `UserService` 挂靠 `Application` 作用域），彻底防止 360° AVM 全屏抢占 `> 10s` 腰斩运行中的冻结/AOT 事务！事务归零后自动 `destroy()` 恢复 `0 MB`。
- **2609+ `HELPER_DOWN` 活体心跳与 `linkToDeath` 退避熔断**：每次写批次前先做 **`2s pingUserService()`** 端到端心跳（防 `BYDMate #473/#568` 假绿灯），超时或 `DeadObjectException` 自动回退 `IShizukuService.newProcess`（静态白名单数组）或 `libadb` STLS；`IBinder.DeathRecipient` 退避重连 `250ms -> 500ms -> 1000ms`，60s 崩 3 次即熔断降级 `ReadOnlyDegraded` + Sticky 监听。
- **三态幂等与 4 级超时**：`ReadOnlyRetryable`（`5s`，退避重试 ≤2x）、`WriteIdempotent`（`30s`/`pm` `60s`，先回读再最多重放 1x）、`WriteOnceOnly`（`60s`/AOT `180s`，严禁盲目重试；AOT 每 5s 查温 `> 58°C` 熔断）。

### 4.4 v3.2 诚实资源预算总表（校准 `useLegacyPackaging = false` 未压缩 `.so` 口径）

| 预算维度 | v3.2 实测口径目标 | 硬天花板 / 透明构成说明 |
| :--- | :---: | :--- |
| **Release APK（单 ABI `arm64-v8a`，`useLegacyPackaging = false`）** | **`5.8 – 8.0 MB`** | **目标 `<= 8.0 MB`，硬顶 `<= 9.5 MB`**（Android 15+ 16KB 直连 `mmap` 要求 `.so` 在 APK 内不压缩：`libdilinkopt_core.so` 未压缩 `<= 4.8 MB` + `libjnidispatch.so` `0.14 MB` + R8 Full `classes*.dex` `1.9–2.6 MB` + 精简 `res`/`assets`/Startup Profile `0.45–0.65 MB`；免 `/data` 解压反省车机闪存与加速 `dlopen`） |
| **冷启动时间（TTFD）** | **`< 150 ms`** | 剔除 `EmojiCompatInitializer`/`ProcessLifecycleInitializer`（`-40–100 ms`）+ Startup Profile DEX 重排 + 懒加载 `.so`/2-Worker Tokio |
| **二次打开应用列表** | **`< 25 ms`** | SQLite `apk_audit_cache` 增量指纹零文件 I/O 命中 |
| **单 APK 审计峰值堆 / 日志分页峰值** | **`< 500 KB` / `< 256 KB`** | 尾 64 KiB EOCD `pread` 复用缓冲 / `64 KiB` 倒序 `pread` 分块 |
| **前台稳态内存（15.6" 2.5K）** | **`40 – 65 MB PSS`** | 固定 8 MB 混合图标 LRU + 32 条/页 FFI 游标（`< 120 KB`）+ 流式上传 `< 4 MB` |
| **空转 / 退后台开销** | **`0.0% CPU / 0 MB RAM`** | `collectAsStateWithLifecycle(STARTED)` + `WhileSubscribed(0)` + 事务归零即 `destroy()` + 关页 `drop` |

---

## 5. UniFFI 0.33.0 终极契约与强类型 `UserService` AIDL

### 5.1 Rust -> Kotlin UniFFI 核心导出方法（`crates/dilinkopt-ffi/src/lib.rs`）

沿用 v3.0 生产契约（`PackagePage` 32 条/页、`CancelHandle(CancellationToken)`、结构化 `EngineError`、`set_driving_lock`、两档冻结、6 大旗舰接口与 4 个自升级/What's New 接口），v3.1 新增 Pillar 1 与 Pillar 2 强类型导出接口：

```rust
#[uniffi::export(async_runtime = "tokio")]
impl DiLinkOptEngine {
    // --- 新增 Pillar 1: 车机环境总览 ---
    pub async fn collect_vehicle_environment(
        &self,
        platform_snapshot: PlatformEnvSnapshot,
        cancel: Arc<CancelHandle>,
    ) -> Result<VehicleEnvironmentReport, EngineError>;
    pub async fn export_vehicle_env_spec(
        &self,
        report: VehicleEnvironmentReport,
        channel: ExportChannel, // LanQr | PublicDownloads | ShareCache
    ) -> Result<ExportReceipt, EngineError>;

    // --- 新增 Pillar 2: 防篡改操作审计总账与有界环形日志 ---
    pub fn query_audit_ledger(&self, filter: AuditQueryFilter) -> Result<AuditPage, EngineError>;
    pub fn diff_audit_entry(&self, audit_id: String) -> Result<Vec<AuditDiffField>, EngineError>;
    pub fn verify_audit_chain(&self) -> Result<AuditChainVerification, EngineError>;
    pub async fn rollback_single_audit_entry(&self, audit_id: String, dry_run: bool) -> Result<SingleRollbackResult, EngineError>;
    pub fn read_log_page(
        &self,
        cursor: Option<LogCursor>,
        level_mask: u8,
        module_mask: u16,
        keyword: Option<String>,
        limit: u32,
    ) -> Result<LogPage, EngineError>;
    pub async fn export_audit_or_logs(
        &self,
        preset: ExportPreset,   // AuditCsvJson | LogsJsonlTxt | FullBlackboxZip
        channel: ExportChannel, // LanQr | PublicDownloads | ShareCache
        log_filter: Option<LogExportFilter>,
        cancel: Arc<CancelHandle>,
    ) -> Result<ExportReceipt, EngineError>;

    // --- 多源错峰容灾与 Obtainium 镜像重写 ---
    pub async fn resolve_release_source(
        &self,
        repo_spec: ReleaseRepoSpec,     // github_url, gitee_url, user_mirror_prefixes (https only), policy
        cancel: Arc<CancelHandle>,
    ) -> Result<ReleaseSourceResolution, EngineError>; // 胜出源或三源逐项失败诊断

    pub async fn export_obtainium_config(
        &self,
        policy: UpdateSourcePolicy,     // StaggeredGithubFirst | MirrorFirst5G | StrictSequential
        out_path: String,
        cancel: Arc<CancelHandle>,
    ) -> Result<ObtainiumExportResult, EngineError>;
}
```

### 5.2 Shizuku `IDiLinkOptUserService.aidl` 白名单增补

保持 `UserServiceArgs.daemon(false).version(BuildConfig.VERSION_CODE)` 与严禁 `exec(String)` 铁律，在既有 `dumpReadOnlyDiagnostics(int dumpKindEnum)` 枚举中增补 4 个只读项（全部 2 秒软超时、零用户输入拼接）：
- `THERMAL_SERVICE`（`dumpsys thermalservice`）、`MEMINFO_SUMMARY`（`dumpsys meminfo --short`）、`BLUETOOTH_A2DP_CODEC`（`dumpsys bluetooth_manager` A2DP 段）、`ENV_RESTRICTED_PROPS`（11 项无 PII `getprop` 白名单子集 + `getenforce` + `/proc/stat` 双采样 + `df -T`）。

---

## 6. SQLite WAL 不可变审计总账 DDL 与 `rollback.txt` 规范

在既有表（`device_boot_log`、`txn_batches`、`txn_operations`、`stock_baseline`、`aot_compile_state`、`ota_snapshots`、`ota_snapshot_packages`、`apk_audit_cache`、`benchmark_runs`、`app_meta` [含 `update_github_mirrors_json`、`update_source_policy`、`last_seen_version_code`]）基础上，经 `PRAGMA user_version` 单向前进迁移增补 17 列不可变 **`audit_ledger`**：

```sql
CREATE TABLE IF NOT EXISTS audit_ledger (
    audit_id          TEXT    PRIMARY KEY,                 -- UUIDv7
    seq_no            INTEGER NOT NULL UNIQUE,             -- BEGIN IMMEDIATE 严格单调递增 1,2,3...
    ts_utc_ms         INTEGER NOT NULL,
    session_id        TEXT    NOT NULL,
    actor_mode        TEXT    NOT NULL CHECK (actor_mode IN ('PLAIN_UI','GEEK_UI','SCENARIO_PACK','CLI','AUTO_WATCHDOG','POWER_RECOVERY')),
    action_type       TEXT    NOT NULL CHECK (action_type IN (
                          'TIER_A_DISABLE','TIER_B_DEBLOAT','ENABLE_RESTORE','APPOPS_SET','STANDBY_BUCKET',
                          'SETTINGS_PUT','WM_DENSITY','AOT_COMPILE','CLEANER_DELETE','APK_INSTALL',
                          'OTA_RESTORE','ECOSYSTEM_HEAL','CLUB_PROFILE_APPLY','ROLLBACK_SINGLE',
                          'EXPORT_BLACKBOX','SELF_UPGRADE','CHAIN_VERIFY'
                      )),
    target            TEXT    NOT NULL,
    privilege_channel TEXT    NOT NULL CHECK (privilege_channel IN ('ZERO_PERM','SHIZUKU_UID2000','LIBADB_UID2000','CLI_ADB')),
    active_uid        INTEGER NOT NULL,
    command_summary   TEXT    NOT NULL,
    before_json       TEXT    NOT NULL,
    after_json        TEXT    NOT NULL,
    verify_status     TEXT    NOT NULL CHECK (verify_status IN ('VERIFIED','FAILED_ISOLATED','INTERRUPTED','RECONCILED_VERIFIED','ROLLED_BACK','AUTO_REVERTED','DRY_RUN_ONLY')),
    duration_ms       INTEGER NOT NULL CHECK (duration_ms >= 0),
    rollback_cmd      TEXT,
    prev_hash         TEXT    NOT NULL CHECK (length(prev_hash) = 64),
    entry_hash        TEXT    NOT NULL CHECK (length(entry_hash) = 64)
);

CREATE TRIGGER IF NOT EXISTS trg_audit_ledger_no_update BEFORE UPDATE ON audit_ledger
BEGIN SELECT RAISE(ABORT, 'E_AUDIT_IMMUTABLE: audit_ledger is append-only'); END;

CREATE TRIGGER IF NOT EXISTS trg_audit_ledger_no_delete BEFORE DELETE ON audit_ledger
BEGIN SELECT RAISE(ABORT, 'E_AUDIT_IMMUTABLE: audit_ledger cannot be deleted row-by-row'); END;

CREATE INDEX IF NOT EXISTS idx_audit_ts_seq    ON audit_ledger (ts_utc_ms DESC, seq_no DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action_ts ON audit_ledger (action_type, ts_utc_ms DESC);
CREATE INDEX IF NOT EXISTS idx_audit_target_ts ON audit_ledger (target, ts_utc_ms DESC);
CREATE INDEX IF NOT EXISTS idx_audit_status_ts ON audit_ledger (verify_status, ts_utc_ms DESC);
CREATE INDEX IF NOT EXISTS idx_audit_session   ON audit_ledger (session_id, seq_no ASC);
```

**POSIX 4 步原子写 `rollback.txt` 范例**（`/sdcard/Download/DiLinkOpt/rollback.txt`）：
```text
# DiLinkOpt Rollback Journal v3.1
# SHA256: <canonical-body-sha256>
# 示例 active_uid=0；实际按 am get-current-user 填充 (兼容 Android 14 user 10)
# ActiveUser: 0 | Vehicle: song_ultra_ev_605 | BootId: 8c4e...

wm density reset
settings put global window_animation_scale 1.0
settings put global transition_animation_scale 1.0
settings put global animator_duration_scale 1.0
settings put global cached_apps_freezer default
pm enable --user 0 com.qiyi.video
cmd appops set --user 0 com.ximalaya.ting.android.car RUN_ANY_IN_BACKGROUND allow
cmd appops set --user 0 com.ximalaya.ting.android.car WAKE_LOCK default
dumpsys deviceidle whitelist -com.musicfree.app
```

---

## 7. 15.6 寸 `1920×1080@240dpi` 零滚动车规 HMI 设计规范（对齐原型 v3.1）

完整交互演示见 [03-ui-prototype-preview.html](file:///d:/Local_Repository/Projects/Others/byd/docs/03-ui-prototype-preview.html)。严格执行 AAOS / ISO 15005 / NHTSA 与 `gemini-frontend-design` 双重纪律：

1. **视觉与排版令牌（WCAG AA `>= 4.5:1`）**：夜间座舱深墨（`#0D1014`/`#151A21`/`#F2F5F8`/`#0EA5A8`/`#22D3EE`）+ 白天冷岩白（`#F4F6F8`/`#FFFFFF`/`#111827`/`#0F766E`），语义色仅限真实状态（安全 `#10B981` / 谨慎 `#F59E0B` / 红线 `#EF4444`）；严格 3 级正文字号（`--fs-sm: 14sp` / `--fs-body: 16sp` / `--fs-h: 22sp` + `--fs-kpi: 28–32sp`，**彻底禁止 `< 14sp`**，`tabular-nums`）；零营销 Hero、零眉毛标签、零装饰徽章、零嵌套卡片笼、零连续 `Slider`、零 `transition: all`。
2. **精确物理毫米左轨零滚动预算（`1920×1080 @ 240dpi`，`1 dp = 0.270 mm`，扣 `64 dp` 空调 Dock 可用 `656 dp`）**：
   - **将品牌标识（`DiLinkOpt 宋享清风`）干净移入右侧工作区顶栏最左侧**（与 `[简明白话 | 极客透视]`、`免电脑连接向导`、权限态、`[夜 | 昼]` 单行对齐，0 垂直浪费）。
   - 左轨宽 `240 dp`（按钮净宽 `224 dp = 60.5 mm`）完整承载全部 **9 个核心触控元素**，**总高 `600 dp <= 656 dp`（100% 零纵向滚动！）**：
     - 顶部留白 `8 dp` + **一键「行车只读防误触锁」 `68 dp` (`18.4 × 60.5 mm`)** + 分割 `8 dp`
     - **7 大核心导航项 `7 × 60 dp` (`16.2 × 60.5 mm`，均超越 ISO 15005 `15 mm` 标准)** + `6 × 4 dp` 间距：
       1. `座舱总览`（`<=4` 主 KPI + 可点击钻取 100 分健康卡/修复队列 + 断电自愈条 + 4 情景包 + 生态复活卡）
       2. `车机环境`（**NEW**：A–G 7 大 100% 实机动态探针域 [含天神之眼激光雷达/智驾域动态探测与未透出诚实降级，零写死] + 10 项能力矩阵 + 一键导出脱敏 MD/JSON 规格单）
       3. `应用治理`（主从双栏 + 两档冻结 Tier B 1.5s 蓄力环 + 省电静默 + 广告通知直达 + 供应链签名卫士 + 红线专家锁）
       4. `存储诊断`（4 分段子页签：存储与查重/TF卡 · 5G 流量与唤醒 · 音频焦点医生 · 量化压测实验室）
       5. `流畅显示`（动效步进器 + Cached Freezer + 温控 AOT + 白名单 + `[0.85x, 1.20x]` 15s 看门狗 DPI）
       6. `OTA与快传`（可视化系统时光机 + 手机扫码传包 + 防投毒车友会配方 + `rollback.txt` + **「装包助手与开源好软推荐」联动三源镜像动态重写导出 `Obtainium` JSON**）
       7. `操作审计`（**NEW**：Tab A 防篡改 SHA-256 哈希链总账/校验/Diff/单条回滚 · Tab B 15 MiB 环形日志/筛选/3×3 极速导出）
     - 弹性间隔 `>= 8 dp` + **底部常驻「版本与更新」 `56 dp` (`15.1 × 60.5 mm`)**（内置统一「Obtainium 与更新源配置」面板：用户自定义 `https://` GitHub 镜像、三源容灾策略切换、三源连通性测速与全失效诊断卡片 + 离线历史更新日志）+ 底部安全距 `8 dp` = **`600 dp`**。
   - **`1.20x` DPI 与旋转/分屏三维防爆保护（`BoxWithConstraints` + `configChanges`）**：
     - `MainActivity` 声明 `android:configChanges="orientation|screenSize|screenLayout|smallestScreenSize|keyboardHidden|locale|layoutDirection|uiMode|density"`，旋转屏、UI 7.0 `1/3+2/3` 分屏与 DPI 调试零重建闪屏；
     - **高度维度**：当 `maxHeight < 600 dp`（`1.20x` 放大后可用 `536 dp`），自动切入紧凑档（`56 dp` 行车锁 + `7 × 52 dp` 导航 + `52 dp` 版本入口 = **`520 dp <= 536 dp`**，物理尺寸仍达 `16.8 mm`，100% 零滚动）；
     - **宽度三档断点**：`>= 840 dp`（全屏横屏 / 2/3 宽分屏）显示完整 `240 dp` 左轨 + 右侧主从双栏；`600–840 dp`（旋转竖屏）折叠为 `84 dp` 图标+短字左轨 + 单栏；`< 600 dp`（1/3 窄分屏，如配对期）切入窄分屏精简态（核心状态 + 6 位配对大键盘，提示展开至全屏/2/3 分屏操作治理）。

---

## 8. 已就绪工具链与 5 阶段工业级 CI/实车验收门禁

### 8.1 开发环境（`D:\SystemCache\DevCache` 实测就绪）
- 统一激活脚本 `D:\SystemCache\DevCache\env.ps1`：`rustc/cargo 1.101.0`（`stable-x86_64-pc-windows-gnu` + `aarch64-linux-android`）、`cargo-ndk 4.1.2`（大写 **`-P 31`**）、Eclipse Temurin JDK `17.0.21.1+2`、Android SDK 35、NDK r27c（`27.2.12479018`）、Gradle 缓存均已隔离落盘 `D:` 并完成冒烟验通。

### 8.2 4 层测试金字塔、CI 防退化棘轮与 5 阶段验收标准

| 阶段 | 核心交付物 | 自动化 / CI 棘轮 / 实车硬通过门槛（Pass Criteria） |
| :--- | :--- | :--- |
| **Phase 1：Rust 纯逻辑内核与 Fuzz 门禁** | `dilinkopt-audit`、`cleaner`、`diag`、`log`、`storage` | 1. `cargo deny check` 0 违规（硬拒 GPL/`memmap2`/`tracing-subscriber`/`czkawka_core`）；`cargo clippy --workspace --all-targets -- -D warnings` 0 警告；<br>2. `cargo test --workspace` 全绿：尾 64 KiB EOCD `pread`（`< 500 KB` 峰值）与 `proptest` 512 轮畸形解析、0-alloc `[u8; 8192]` 遥测、`audit_ledger` **`BEFORE UPDATE/DELETE` 不可变触发器与 `verify_audit_chain()` 篡改/删行检测**、`dilinkopt-log` **`15 MiB` 硬顶轮转与 `64 KiB` 倒序分页**、`PRAGMA user_version` 热备份迁移/回滚、7 类 PII 脱敏与锁定证书验签。 |
| **Phase 2：双模 ADB、扫码盒、看门狗与 CLI** | `dilinkopt-adb`、`lan`、`core`、`cli` | 1. Mock `AdbTransport` 全流程：动态 `active_uid`（`0`/`10`）、Tier A/B 门禁、15s DPI 看门狗回弹、行车锁 `AtomicBool` 拦截、2PC 断电恢复器、单条审计回滚追加新链记录；<br>2. `dilinkopt-lan` 流式传 100 MB 堆 `< 6 MB`，自动识别新版 `io.dilinkopt.car` 自升级包，关页即释放端口。 |
| **Phase 3：UniFFI `unwind` 与 `arm64-v8a` 构建** | `dilinkopt-ffi`、`libdilinkopt_core.so`、Kotlin 绑定 | 1. `cargo ndk -t arm64-v8a -P 31 build --release` 编出；验证 `panic = "unwind"` 拦截测试 panic 为结构化 `EngineError` 而不 `SIGABRT`；<br>2. **CI 全量 `.so` 16KB 门禁**：对 APK 内**所有 `.so`（含 `libdilinkopt_core.so` 与 `libjnidispatch.so`）** 执行 `readelf -l` 确认 `Align == 0x4000`、存在确定性 `BuildID[sha1]` 且无 `jemalloc`。 |
| **Phase 4：7+1 车规 HMI、Baseline Profile 与 Robolectric** | `android-app` 全 7+1 视图 + `UserService` + `baselineprofile` | 1. **APK 体积与清单棘轮**：`useLegacyPackaging = false` 下 `./gradlew assembleRelease` 产物 **目标 `<= 8.0 MB`（`> 8.0 MB` 警告，`> 9.5 MB` 硬顶阻断，`libdilinkopt_core.so <= 4.8 MB`）**；`aapt2` 核验含 `QUERY_ALL_PACKAGES`、零 `BIND_ACCESSIBILITY_SERVICE`、零 `CAMERA`、零 `exported="true"` Provider、**零 `EmojiCompatInitializer`/`ProcessLifecycleInitializer`**；**CI/Code-Review 强制门禁**：`dilinkopt-diag` 与 `EnvViewModel` 零写死车型参数常量；<br>2. **L2 Robolectric + Compose UI + Turbine（300+ 用例）** + Compose Compiler Reports（`@Immutable` 映射后核心列表 **`0 Unstable`**）：覆盖左轨 `600 dp`/`520 dp` **0 纵向滚动**与 `>=840`/`600–840`/`<600 dp` 三档宽度断点、360° AVM 抢占不腰斩活跃事务、SELinux 受限与 `safeLaunchIntent` 降级、What's New 跨版合并与行车锁推迟、`StrictMode` 0 主线程 I/O；Macrobenchmark 验证冷启 **`< 150 ms`**、二次列表 **`< 25 ms`**、`P99 < 16.6 ms`。 |
| **Phase 5：2026 宋 Ultra EV 实车安全验收（7 项实车固件黑盒闭环）** | 实车回归清单与量化压测报告 | **仅能在真实 2026 宋 Ultra EV 605 超越款验证的 7 项固件黑盒（全部实测闭环后方可发正式版）**：<br>① UI 7.0 首次侧载与无 Shizuku 零权自升级拦截策略；<br>② MT8673 固件 `property_contexts` 11 项属性与 Domain G 智驾域实读范围（确认未透出项如实标 `unexposed_isolated_ecu`、0 `EACCES`）；<br>③ 真实 `active_uid`（`0` vs `10`）、`GET_USAGE_STATS` / `am set-standby-bucket` / `appops` 跨 2606+/2609+ 重启留存率，及 `updateNotificationChannelForPackage` 探针与已更新系统包 `pm uninstall` 退版行为；<br>④ `com.byd.appstartmanagement` 与 `ACTION_CHANNEL_NOTIFICATION_SETTINGS` 实机组件名与 `safeLaunchIntent()` 回退验证；<br>⑤ `wm density` `[0.85x, 1.20x]` 与原厂空调 Dock / 360° AVM / 分屏合成器兼容性及 15s `CLOCK_BOOTTIME` 看门狗在 AVM/STR 下的准时回弹；<br>⑥ 高德导航 + 360° AVM 并发下 BYD LMK 对活跃 `UserService` 的留存与 `2s pingUserService()` 退避自愈；<br>⑦ MT8673 实机 TTFD `< 150 ms`、`JankStats` P99 `< 16.6 ms`、扫码原位自升级 `v1.0 -> v1.1`（零丢快照/首启弹 What's New）、`audit_ledger` 全链 0 篡改与退出 5s 后 **`0.0% CPU / 0 MB RAM`**。 |

---

## 9. 终审确认与启动编码（v3.2 Final Sign-Off）

### 已锁定基线（无需重复确认）
- ✅ **产品与协议**：**DiLinkOpt（宋享清风）** / `io.dilinkopt.car` / **`MIT OR Apache-2.0`**（`cargo-deny` 强门禁）
- ✅ **开发工具链**：**`D:\SystemCache\DevCache`** 已完成 Rust `1.101.0` + `cargo-ndk 4.1.2` + JDK 17 + SDK 35 + NDK r27c 实测验通

### 仅待您最终拍板的 2 项确认（回复「确认开写」立即启动 Phase 1 编码）
- [ ] **确认项 1 — v3.2 零滚动车规 HMI 与两大新工业菜单**：请预览配套高保真原型 [03-ui-prototype-preview.html](file:///d:/Local_Repository/Projects/Others/byd/docs/03-ui-prototype-preview.html)，确认认可 **600 dp 零滚动左轨 + 三档宽度分屏/旋转断点**、100% 动态零写死的 **「车机环境总览（含 Domain G 智驾域）」**、**「操作审计与日志（哈希链 + 15 MiB 环形日志 + 3×3 导出）」** 及三源错峰镜像容灾体验？
- [ ] **确认项 2 — v3.2 实车红队加固与诚实性能预算**：确认采纳 6 项实车红队补丁（`CLOCK_BOOTTIME` STR 看门狗 + AVM 事务保护解绑、防自杀 3 阶段自升级、`JNA 5.18.1/5.19.1` 16KB 真修复、`QUERY_ALL_PACKAGES` + `safeLaunchIntent()`、`2s` 心跳 + 禁 `CAMERA`、剔除隐形 AndroidX 启动器 + `@Immutable` + 零过绘）以及诚实未压缩 `.so` 预算（**`5.8–8.0 MB` APK [硬顶 `9.5 MB`] / `< 150 ms` 冷启 / `< 25 ms` 二次列表 / `0.0%` 空转 CPU / `0 MB` 后台**），立即开写代码？
