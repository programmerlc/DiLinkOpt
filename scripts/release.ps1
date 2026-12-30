#!/usr/bin/env pwsh
<#
.SYNOPSIS
    DiLinkOpt（宋享清风）自动化版本校验、本地预检与打标发布脚本 (Windows)
.EXAMPLE
    pwsh -File .\scripts\release.ps1 -Version 3.2.0
    pwsh -File .\scripts\release.ps1 -Version 3.2.0 -Push
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,
    [switch]$SkipBuild,
    [switch]$Push
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$TagName  = "v$Version"

Push-Location $RepoRoot
try {
    # 1. Verify version alignment across Gradle & offline changelog_zh.json
    $GradleText = Get-Content (Join-Path $RepoRoot "android-app\app\build.gradle.kts") -Raw
    if ($GradleText -notmatch "versionName\s*=\s*`"$Version`"") {
        throw "android-app/app/build.gradle.kts 中的 versionName 与 $Version 不一致，请先同步更新"
    }

    $Changelog = Get-Content (Join-Path $RepoRoot "android-app\app\src\main\assets\changelog_zh.json") -Raw | ConvertFrom-Json
    $RelEntry = $Changelog.releases | Where-Object { $_.version_name -eq $Version } | Select-Object -First 1
    if (-not $RelEntry) {
        throw "assets/changelog_zh.json 中缺少版本 $Version 的更新记录条目"
    }

    Write-Host "版本对齐校验 PASS: $TagName ($($RelEntry.title_plain))" -ForegroundColor Green

    # 2. Run full build & quality gates unless skipped
    if (-not $SkipBuild) {
        & (Join-Path $PSScriptRoot "build-all.ps1") -Version $Version
    }

    # 3. Generate Markdown Release Notes into dist/RELEASE_NOTES.md
    $DistDir = Join-Path $RepoRoot "dist"
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
    $Notes = @(
        "## DiLinkOpt（宋享清风）$TagName",
        "",
        "> **$($RelEntry.title_plain)** (``$($RelEntry.release_date)``)",
        "",
        "### 本次更新亮点"
    )
    foreach ($item in $RelEntry.items) {
        $cat = switch ($item.category) {
            "feat" { "[新功能]" }
            "opt"  { "[优化]" }
            "sec"  { "[安全与修复]" }
            default { "[变更]" }
        }
        $Notes += "- **$cat** $($item.plain)"
        $Notes += "  - *极客细节*: ``$($item.geek)``"
    }
    Set-Content -Path (Join-Path $DistDir "RELEASE_NOTES.md") -Value ($Notes -join "`n") -Encoding utf8NoBOM

    # 4. Create annotated tag if not already present
    $ExistingTag = & git tag -l $TagName
    if (-not $ExistingTag) {
        & git tag -a $TagName -m "Release ${TagName}: $($RelEntry.title_plain)"
        if ($LASTEXITCODE -ne 0) { throw "创建 Git Tag $TagName 失败" }
        Write-Host "已创建 Annotated Tag: $TagName" -ForegroundColor Green
    } else {
        Write-Host "Tag $TagName 已存在，跳过重复创建" -ForegroundColor Yellow
    }

    if ($Push) {
        Write-Host "正在推送 main 分支与标签 $TagName 以触发 GitHub Actions 全自动发布..." -ForegroundColor Cyan
        & git push origin main
        if ($LASTEXITCODE -ne 0) { throw "推送 main 失败" }
        & git push origin $TagName
        if ($LASTEXITCODE -ne 0) { throw "推送标签 $TagName 失败" }
        Write-Host "已触发 GitHub Actions Release 流水线！" -ForegroundColor Green
    } else {
        Write-Host "预检完成！执行 'git push origin main && git push origin $TagName' 即可触发 GitHub Actions 自动发布。" -ForegroundColor Cyan
    }
} finally {
    Pop-Location
}
