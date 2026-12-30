# DiLinkOpt（宋享清风）

> **以 Rust 2024 为核心、面向 2026 款比亚迪宋 Ultra EV 605 超越版（DiLink 100 / UI 7.0）打造的工业级、轻量化、免 Root 车机系统优化应用与同源 CLI 工具**

[![CI](https://github.com/programmerlc/DiLinkOpt/actions/workflows/ci.yml/badge.svg)](https://github.com/programmerlc/DiLinkOpt/actions/workflows/ci.yml)
[![Release](https://github.com/programmerlc/DiLinkOpt/actions/workflows/release.yml/badge.svg)](https://github.com/programmerlc/DiLinkOpt/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-0EA5A8.svg)](./LICENSE-MIT)
[![Rust 2024](https://img.shields.io/badge/Rust-Edition%202024-orange.svg)](./Cargo.toml)
[![Android arm64-v8a](https://img.shields.io/badge/Android-13%2B%20arm64--v8a%20%7C%2016KB%20Page-10B981.svg)](./android-app/app/build.gradle.kts)

---

## 为什么做 DiLinkOpt（宋享清风）？

通用安卓精简/优化工具（如手机端 `UAD-NG`、`MineApp`、`ShizuTools` 等）直接装到比亚迪 DiLink 100 车机上普遍存在五大痛点：
1. **社区规则零覆盖比亚迪**：`uad_lists.json`（5,425 条）中 `com.byd.*` / `com.dilink.*` 条目数为 **0**，且将联发科温控/加密/工程模式误标为可安全删除；
2. **破坏性操作隐患**：部分工具停用时附带 `pm clear` 清空数据，或通过 `PLAY_AUDIO deny` 实现假调音导致车机重启后永久无声；
3. **不适配 2026 新固件约束**：2606+ 固件冷重启自动关闭无线 ADB，且 Android 14 车机活跃用户可能为 `user 10` 而非硬编码的 `user 0`；
4. **工程黑话过多、不适合 15.6 寸车机触控**：满屏包名与命令行、原生小下拉框、缺少行车防误触护栏；
5. **常驻后台吃内存**：违背车机工具“用完即走、0 后台驻留”的本分。

**DiLinkOpt（宋享清风）** 采用 **10-Crate 纯 Rust 核心 + UniFFI 0.33.0 + 极薄 Jetpack Compose 15.6 寸车规 HMI** 架构，严格做到 **100% 免 Root、100% 开源可审计（Clean-Room `MIT OR Apache-2.0`）、后台 0 MB 常驻、全指标 100% 实机动态采集零写死**。

---

## 实测工业级核心指标（v3.2.0）

| 指标维度 | 实测 / 架构基线 | 说明 |
| :--- | :---: | :--- |
| **Release APK 体积（`arm64-v8a`）** | **`5.624 MB`** | `useLegacyPackaging = false` 全量 `.so` 未压缩直连 `mmap`，单 `classes.dex`（`2.238 MB`），`resources.arsc` 仅 `10 KB` |
| **Rust 原生库 `libdilinkopt_ffi.so`** | **`3.147 MB`** | 含 `rusqlite` WAL、`libadb` TLS/SPAKE2、`hyper 1`、`fast_qr`、`blake3 NEON`、`uniffi 0.33` 与 `panic = "unwind"` |
| **Android 15+ 16KB 内存页对齐** | **100% PASS** | APK 内全部 3 个 `.so`（含 `jna 5.18.1`）`LOAD` 段全部 `Align 0x4000`，通过 `zipalign -c -P 16 4` |
| **性能与内存预算** | **`<150 ms` 冷启 / `0 MB` 后台** | 移除 `EmojiCompat`/`ProcessLifecycle` 隐藏冷启税；二次打开列表 `<25 ms`；切后台/熄屏严格 `0.0% CPU / 0 MB RAM` |
| **安全与隐私铁律** | **零高危权限 / 零写死** | 零 Root、零 `CAMERA`、零 `BIND_ACCESSIBILITY_SERVICE`、零 `exported="true"` Provider、零 `jemalloc`、零硬编码车型参数 |
| **测试与代码门禁** | **86 项测试 + 2,056+ 模糊用例** | Rust `66/66` + Android `20/20` 全绿，`cargo clippy --all-targets -- -D warnings` 0 警告，`unsafe_code = "forbid"` |

---

## 八大 15.6 寸车规 HMI 视图与核心功能

全界面遵循 **15.6 寸 `1920×1080@240dpi` 零滚动左轨（`600 dp <= 656 dp`）**、昼夜自动跟随、**「简明白话（默认）/ 极客透视」**一键切换、左侧顶部 `68dp` **「行车只读防误触锁」**、高危操作 **1.5 秒长按蓄力环** 与 **8 秒左下角一键撤销条**：

1. **座舱总览与一键方案**：100 分可溯源 5 维健康评分卡（点击扣分项直入统一修复队列）、4 大一键场景包（提车极简瘦身 / 日常通勤丝滑 / 驻车露营省电 / 官方 OTA 回厂）、**比亚迪开源生态一键保活与 OTA 复活**（自动排查 `com.netease.cloudmusic.iot` 小迪语音包名冲突）及断电中断自动恢复条。
2. **车机环境总览（100% 零写死动态采集）**：按 Android 13/14 SELinux 边界实测采集 7 大域（SoC/CPU/GPU/Vulkan 与页大小、RAM/ZRAM/TF 卡/USB OTG、ADPF 热余量与深睡时长、15.6" 显示/Widevine/4K 硬解矩阵与免权音频路由、11 项无 PII DiLink 固件属性、`10` 项 `<120 ms` 运行时能力矩阵、以及**天神之眼激光雷达与智驾域动态探测**——系统未透出之独立 ASIL 域控硬件一律如实显示「系统未透出（独立安全域隔离）」，绝不硬编码宣传参数），支持一键导出脱敏 Markdown / JSON 报告。
3. **应用治理与两档冻结**：4 级风险分级（`Safe` / `Caution` / `SystemCore` / `BYD-Redline` 三保险物理锁）；**两档直观冻结**（Tier A 无损停用 100% 释放内存保数据 / Tier B 仅限已更新系统应用先备份再退回出厂版释放 `/data` 空间）；跨重启持久的「驻车省电静默」（`AppOps` 骨干 + 会话级 `standby-bucket`）、广告通知一键直达系统渠道开关、尾 `64 KiB` EOCD `pread` 离线成分与供应链签名卫士。
4. **存储与深度诊断**：每应用存储拆解 + 纯 Rust 3 级 `walkdir + blake3` 闪电查重/大文件/空目录清理（永久豁免高德地图、哨兵/记录仪录像与 `.indexeddb.leveldb`）、免 VPN 5G 流量大户与唤醒耗电排行、车载音频焦点实时医生（严禁 `PLAY_AUDIO deny`），以及 **优化前后量化压测对比实验室（Benchmark Lab）**。
5. **流畅提速与显示**：`0.5x`/`0.75x`/`1.0x` 动效步进器、`cached_apps_freezer` 开关、驻车低温（`<55°C`）AOT `speed-profile` 编译、导航/听歌免杀白名单，以及 **安全屏幕缩放（DPI `[0.85x, 1.20x]`，禁 `wm size`）+ 锚定 `CLOCK_BOOTTIME` 的 15 秒独立防黑屏看门狗**。
6. **OTA 护航与手机快传**：可视化系统时光机（任意两快照对比与重放）、4 步 POSIX 原子 `rollback.txt`、**手机扫码免装传包（纯 Rust `hyper 1` + SVG 二维码 + 6 位 PIN，关页即停 0 MB 后台）**、防投毒车友会配方导入导出（`.dilinkopt.json` 经本机红线防火墙强制清洗），以及**装包助手（`.apk/.apks/.xapk` 流式兼容安装）与开源好软推荐（Obtainium 追更导出）**。
7. **操作审计与日志**：三段式工作台——**Tab A 不可变 SHA-256 哈希链审计总账**（SQLite WAL + `BEFORE UPDATE/DELETE` 触发器 + O(1) 内存流式验链 + 单条回滚）；**Tab B `3×5 MiB` 有界环形滚动日志**（写前 7 类 PII 自动脱敏 + `<256 KB` 倒序分页 + 三预设×三通道极速导出，含 UTF-8 BOM 防注入 CSV 与流式黑匣子 `.zip`）。
8. **版本与更新中心**：支持**三源错峰并发容灾（GitHub 官方 → 用户自定义 `https://` 镜像 → Gitee 官方，最慢 `<= 5.5s`）**与 Obtainium 镜像动态重写、3 阶段防自杀丝滑自升级（`wal_checkpoint(TRUNCATE)` → `system_server` 异步提交 → 冷启和解）、升级后首次驻车自动合并展示 **What's New** 弹窗，以及 100% 离线可查的历史版本更新记录时间轴。

---

## 系统分层架构

```mermaid
flowchart TB
    subgraph Android["Android 15.6 寸车机端 (Kotlin 2.0 + Jetpack Compose · arm64-v8a)"]
        UI["8 视图零滚动 HMI (昼夜双模 / 简明与极客双视角 / 行车锁 / 1.5s 蓄力环)"]
        Bridge["平台薄桥接 (Shizuku UserService / SelfUpdate / Zero-Hardcoding Env / 混合图标管线)"]
    end

    subgraph FFI["UniFFI 0.33.0 安全桥接层 (panic=unwind · 2-Worker Tokio · JNA 5.18.1)"]
        API["FfiDiLinkOptEngine + PrivilegeShellCallback + FfiCancelHandle"]
    end

    subgraph Rust["10-Crate 纯 Rust 核心工作区 (unsafe_code=forbid · MIT OR Apache-2.0)"]
        Core["dilinkopt-core (编排 / 行车锁 / CLOCK_BOOTTIME 看门狗 / 生态自愈)"]
        Audit["dilinkopt-audit (4级规则 / 尾64KiB pread AXML·DEX·ELF·SigBlock42)"]
        Clean["dilinkopt-cleaner (walkdir+blake3 3级查重 / FileSieve 永久豁免)"]
        Diag["dilinkopt-diag (0堆/proc / dumpsys解析 / 零写死环境 / 黑匣子打包)"]
        Store["dilinkopt-storage (2PC WAL / SHA-256 不可变审计链 / 4步原子 rollback)"]
        Log["dilinkopt-log (3x5MiB 环形日志 / 7类PII脱敏 / 64KiB 倒序分页)"]
        Adb["dilinkopt-adb (PackageId注入防线 / libadb STLS / 三源错峰容灾)"]
        Lan["dilinkopt-lan (hyper 1 + fast_qr SVG 扫码投递盒)"]
        Cli["dilinkopt-cli (同源电脑端无线调试与体检 CLI)"]
    end

    UI <--> Bridge
    Bridge <--> API
    API <--> Core
    Core --> Audit & Clean & Diag & Store & Log & Adb & Lan
    Cli --> Core
```

---

## 文档导航

| 文档 | 说明 |
| :--- | :--- |
| **[安装文档.md](./安装文档.md)** | 车机端三种安装方式、免电脑 6 位码分屏授权、Obtainium 三源追更、以及开发者从源码构建与自动签名指南 |
| **[使用手册.md](./使用手册.md)** | 提车 3 分钟上手、8 大视图逐页图解、官方 OTA 前后标准 SOP、CLI 命令行参考与 `rollback.txt` 救砖手册 |
| **[docs/02-requirements-and-design-spec.md](./docs/02-requirements-and-design-spec.md)** | v3.2 工业级需求与架构设计说明书（含红队加固细节、SQLite DDL、UniFFI 契约与 Phase 1–5 验收标准） |
| **[docs/01-opensource-leaderboard-and-source-audit.md](./docs/01-opensource-leaderboard-and-source-audit.md)** | GitHub Top 25 车机/安卓系统优化开源项目榜单与一手源码深度审计报告 |
| **[docs/03-ui-prototype-preview.html](./docs/03-ui-prototype-preview.html)** | 100% 离线可双击交互的 15.6 寸座舱 HMI 高保真原型预览 |

---

## 快速构建与发布

### 1. 直接安装预编译包
前往本仓库 **[GitHub Releases](https://github.com/programmerlc/DiLinkOpt/releases)** 下载最新 `DiLinkOpt-v*-arm64.apk` 及对应 `SHA256SUMS.txt`（详细上车步骤见 [安装文档.md](./安装文档.md)）。

### 2. 本地一键全量构建（Rust 测试 + `arm64-v8a` `.so` + UniFFI + Release APK + 16KB/权限门禁）

```powershell
# Windows (自动探测 D:\SystemCache\DevCache\env.ps1)
pwsh -ExecutionPolicy Bypass -File .\scripts\build-all.ps1

# Linux / macOS
chmod +x ./scripts/build-all.sh && ./scripts/build-all.sh
```

### 3. 一键打标并触发 GitHub Actions 全自动发布

```powershell
# Windows：校验版本与更新日志、本地预检构建、打 v3.2.0 Tag 并推送触发自动 Release
pwsh -ExecutionPolicy Bypass -File .\scripts\release.ps1 -Version 3.2.0 -Push

# Linux / macOS
./scripts/release.sh 3.2.0 --push
```

---

## 开源许可与安全声明

- 本项目核心代码采用 **`MIT OR Apache-2.0`** 双许可开源（详见 [LICENSE-MIT](./LICENSE-MIT) 与 [LICENSE-APACHE](./LICENSE-APACHE)）；内置精简 `.so` SDK 识别规则子集遵循 Apache-2.0 并在 [NOTICE](./NOTICE) 中完整致谢。
- **车规安全声明**：本工具严格运行于免 Root 用户态，绝不触碰只读系统分区、绝不干预 ADAS 智驾域控、绝不发送底层 CAN 写帧。请在 **P 档驻车** 状态下执行系统维护操作，并务必在官方整车大版本 OTA 升级前使用首页「官方 OTA 前一键全量还原」功能恢复出厂状态。
