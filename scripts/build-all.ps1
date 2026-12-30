#!/usr/bin/env pwsh
<#
.SYNOPSIS
    DiLinkOpt（宋享清风）Windows 一键全量构建与工业级质量门禁脚本
.DESCRIPTION
    依次完成：
    1. 自动加载 D:\SystemCache\DevCache\env.ps1（若存在）
    2. Rust 全量 Clippy (-D warnings) + 单元测试 + CLI Release 编译
    3. Android arm64-v8a NDK 交叉编译 libdilinkopt_ffi.so + 生成 UniFFI Kotlin 绑定
    4. NDK llvm-readelf / llvm-nm 校验 16KB 页对齐、SHA-1 Build-ID 与零 jemalloc
    5. Gradle 单元测试 + assembleDebug + assembleRelease（支持环境变量自动正式签名）
    6. zipalign -c -P 16 4 与 aapt2 Manifest 权限安全门禁校验
    7. 归集所有成品至 dist/ 并生成 SHA256SUMS.txt
#>
[CmdletBinding()]
param(
    [switch]$SkipRustTests,
    [switch]$SkipAndroidTests,
    [string]$Version = "3.2.0"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$DistDir  = Join-Path $RepoRoot "dist"

function Write-Step([string]$Msg) {
    Write-Host "`n==> $Msg" -ForegroundColor Cyan
}

# 1. Load isolated Windows DevCache toolchain if available
$DevCacheEnv = "D:\SystemCache\DevCache\env.ps1"
if (Test-Path $DevCacheEnv) {
    Write-Step "加载隔离工具链环境: $DevCacheEnv"
    . $DevCacheEnv
}

Push-Location $RepoRoot
try {
    Write-Step "核验基础工具链版本"
    & rustc --version
    & cargo --version
    & cargo ndk --version
    & java -version

    if (-not $SkipRustTests) {
        Write-Step "运行 Rust 全仓 Clippy (-D warnings) 与单元测试"
        & cargo clippy --workspace --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw "cargo clippy 失败" }
        & cargo test --workspace
        if ($LASTEXITCODE -ne 0) { throw "cargo test 失败" }
    }

    Write-Step "编译同源命令行工具 dilinkopt-cli (Release)"
    & cargo build --release -p dilinkopt-cli
    if ($LASTEXITCODE -ne 0) { throw "dilinkopt-cli 编译失败" }

    Write-Step "交叉编译 Android arm64-v8a libdilinkopt_ffi.so (API 31, android-full)"
    $JniOutDir = Join-Path $RepoRoot "android-app\app\src\main\jniLibs"
    New-Item -ItemType Directory -Force -Path $JniOutDir | Out-Null
    & cargo ndk -t arm64-v8a -P 31 -o $JniOutDir build --release --lib -p dilinkopt-ffi --features android-full
    if ($LASTEXITCODE -ne 0) { throw "cargo ndk 编译失败" }

    $SoPath = Join-Path $JniOutDir "arm64-v8a\libdilinkopt_ffi.so"
    if (-not (Test-Path $SoPath)) { throw "未找到编出的 $SoPath" }
    $SoSizeMb = [Math]::Round((Get-Item $SoPath).Length / 1MB, 3)
    Write-Host "已编出 libdilinkopt_ffi.so: $SoSizeMb MB" -ForegroundColor Green
    if ($SoSizeMb -gt 4.8) { throw "libdilinkopt_ffi.so ($SoSizeMb MB) 超出 4.8 MB 硬预算" }

    Write-Step "校验 libdilinkopt_ffi.so 16KB 页对齐、Build-ID 与零 jemalloc"
    $NdkBin = Join-Path $env:ANDROID_NDK_HOME "toolchains\llvm\prebuilt\windows-x86_64\bin"
    $ReadElf = Join-Path $NdkBin "llvm-readelf.exe"
    $LlvmNm  = Join-Path $NdkBin "llvm-nm.exe"
    if (Test-Path $ReadElf) {
        $LoadLines = (& $ReadElf -l $SoPath) | Select-String "LOAD"
        foreach ($line in $LoadLines) {
            if ($line.Line -notmatch "0x4000") {
                throw "ELF 16KB 页对齐失败: $($line.Line)"
            }
        }
        $Notes = (& $ReadElf -n $SoPath) -join "`n"
        if ($Notes -notmatch "NT_GNU_BUILD_ID") { throw "缺少确定性 NT_GNU_BUILD_ID" }
        $JemallocHits = (& $LlvmNm -D $SoPath) | Select-String -SimpleMatch "jemalloc"
        if ($JemallocHits) { throw "检测到禁止的 jemalloc 符号" }
        Write-Host "ELF 16KB 页对齐 / Build-ID / 零 jemalloc 全部 PASS" -ForegroundColor Green
    }

    Write-Step "生成 UniFFI 0.33.0 Kotlin 绑定"
    & cargo build -p dilinkopt-ffi --lib
    if ($LASTEXITCODE -ne 0) { throw "host cdylib 构建失败" }
    $HostCdylib = if ($env:CARGO_TARGET_DIR) {
        Join-Path $env:CARGO_TARGET_DIR "debug\dilinkopt_ffi.dll"
    } else {
        Join-Path $RepoRoot "target\debug\dilinkopt_ffi.dll"
    }
    $KotlinOut = Join-Path $RepoRoot "android-app\app\src\main\kotlin"
    & cargo run -p dilinkopt-ffi --bin uniffi-bindgen -- generate --library $HostCdylib --language kotlin --out-dir $KotlinOut
    if ($LASTEXITCODE -ne 0) { throw "uniffi-bindgen 生成失败" }

    Write-Step "构建 Android 15.6 寸车机端 APK (Debug + Release)"
    Push-Location (Join-Path $RepoRoot "android-app")
    try {
        $GradleTasks = @("assembleDebug", "assembleRelease")
        if (-not $SkipAndroidTests) {
            $GradleTasks = @("testDebugUnitTest") + $GradleTasks
        }
        & .\gradlew.bat @GradleTasks --no-daemon
        if ($LASTEXITCODE -ne 0) { throw "Gradle 构建失败" }
    } finally {
        Pop-Location
    }

    $ReleaseDir = Join-Path $RepoRoot "android-app\app\build\outputs\apk\release"
    $SignedApk   = Join-Path $ReleaseDir "app-release.apk"
    $UnsignedApk = Join-Path $ReleaseDir "app-release-unsigned.apk"
    $DebugApk    = Join-Path $RepoRoot "android-app\app\build\outputs\apk\debug\app-debug.apk"
    $FinalReleaseSrc = if (Test-Path $SignedApk) { $SignedApk } else { $UnsignedApk }
    $IsSigned = Test-Path $SignedApk
    if (-not (Test-Path $FinalReleaseSrc)) { throw "未找到 Release APK 产物" }

    $ApkSizeMb = [Math]::Round((Get-Item $FinalReleaseSrc).Length / 1MB, 3)
    Write-Host "已编出 Release APK: $ApkSizeMb MB (已正式签名=$IsSigned)" -ForegroundColor Green
    if ($ApkSizeMb -gt 9.5) { throw "Release APK ($ApkSizeMb MB) 超出 9.5 MB 硬天花板" }

    Write-Step "运行 zipalign -c -P 16 4 与 aapt2 Manifest 安全门禁"
    $BuildTools = Join-Path $env:ANDROID_HOME "build-tools\35.0.0"
    $ZipAlign = Join-Path $BuildTools "zipalign.exe"
    $Aapt2    = Join-Path $BuildTools "aapt2.exe"
    if (Test-Path $ZipAlign) {
        & $ZipAlign -c -P 16 4 $FinalReleaseSrc
        if ($LASTEXITCODE -ne 0) { throw "zipalign 16KB 页对齐校验失败" }
    }
    if (Test-Path $Aapt2) {
        $Perms = (& $Aapt2 dump permissions $FinalReleaseSrc) -join "`n"
        if ($Perms -notmatch "QUERY_ALL_PACKAGES") { throw "Manifest 缺少 QUERY_ALL_PACKAGES" }
        if ($Perms -match "android\.permission\.CAMERA") { throw "Manifest 违规包含 CAMERA 权限" }
        if ($Perms -match "BIND_ACCESSIBILITY_SERVICE") { throw "Manifest 违规包含无障碍权限" }
        $Xml = (& $Aapt2 dump xmltree $FinalReleaseSrc --file AndroidManifest.xml) -join "`n"
        if ($Xml -match "EmojiCompatInitializer|ProcessLifecycleInitializer") {
            throw "Manifest 仍残留禁止的 AndroidX 隐藏启动器"
        }
        Write-Host "zipalign 16KB 与 aapt2 权限安全门禁全部 PASS" -ForegroundColor Green
    }

    Write-Step "归集发布产物至 dist/ 并生成 SHA256SUMS.txt"
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
    $ReleaseName = if ($IsSigned) { "DiLinkOpt-v$Version-arm64.apk" } else { "DiLinkOpt-v$Version-arm64-unsigned.apk" }
    Copy-Item -Force $FinalReleaseSrc (Join-Path $DistDir $ReleaseName)
    if (Test-Path $DebugApk) {
        Copy-Item -Force $DebugApk (Join-Path $DistDir "DiLinkOpt-v$Version-arm64-debug.apk")
    }
    $CliExe = if ($env:CARGO_TARGET_DIR) {
        Join-Path $env:CARGO_TARGET_DIR "release\dilinkopt-cli.exe"
    } else {
        Join-Path $RepoRoot "target\release\dilinkopt-cli.exe"
    }
    if (Test-Path $CliExe) {
        Copy-Item -Force $CliExe (Join-Path $DistDir "dilinkopt-cli-v$Version-windows-x86_64.exe")
    }

    $SumLines = Get-ChildItem -Path $DistDir -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | Sort-Object Name | ForEach-Object {
        $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$h  $($_.Name)"
    }
    Set-Content -Path (Join-Path $DistDir "SHA256SUMS.txt") -Value ($SumLines -join "`n") -Encoding utf8NoBOM

    Write-Host "`n构建与验收全部完成！成品清单:" -ForegroundColor Green
    Get-ChildItem -Path $DistDir -File | Format-Table Name, @{Label="Size(MB)";Expression={[Math]::Round($_.Length/1MB,3)}} -AutoSize
} finally {
    Pop-Location
}
