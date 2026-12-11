#requires -Version 7.0
<#
  Copy the current PUBLIC release to the Windows Desktop.

  Layout:
    Desktop\KeyLens 最新版\            current public zip/exe/checksums/instructions
    Desktop\KeyLens 版本存档\<version>-<timestamp>\  immutable historical copy
    Desktop\KeyLens-最新版.exe         direct double-click copy
    Desktop\KeyLens-最新版.zip         direct zip copy
    Desktop\KeyLens 官网.url           public landing page shortcut

  This script intentionally copies only the public build (no reference samples).
  The private build remains in dist/ and must not be placed on a shared desktop.
#>
param(
    [string]$Downloads = "",
    [string]$Version = "1.0.0",
    [string]$Label = "public"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Downloads) { $Downloads = Join-Path $Root "site\downloads" }
if (-not (Test-Path -LiteralPath $Downloads)) { throw "Downloads directory not found: $Downloads" }

# Prefer the shell-known Desktop; fall back to the two common locations used here.
$Desktop = [Environment]::GetFolderPath("Desktop")
if (-not $Desktop -or -not (Test-Path -LiteralPath $Desktop)) {
    foreach ($candidate in @("D:\Users\$env:USERNAME\Desktop", "C:\Users\$env:USERNAME\Desktop")) {
        if (Test-Path -LiteralPath $candidate) { $Desktop = $candidate; break }
    }
}
if (-not $Desktop -or -not (Test-Path -LiteralPath $Desktop)) {
    throw "Desktop directory not found"
}

$zip = Get-ChildItem -LiteralPath $Downloads -Filter "KeyLens-windows-x64-public.zip" -File -ErrorAction SilentlyContinue | Select-Object -First 1
$exe = Get-ChildItem -LiteralPath $Downloads -Filter "KeyLens-portable-public.exe" -File -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $zip -or -not $exe) {
    throw "Public release files not found in $Downloads. Run build_public.ps1 first."
}
$sums = Join-Path $Downloads "SHA256SUMS.txt"
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$versionDir = Join-Path $Desktop "KeyLens 版本存档\$Version-$stamp"
$latestDir = Join-Path $Desktop "KeyLens 最新版"

New-Item -ItemType Directory -Force -Path $versionDir, $latestDir | Out-Null
$files = @($zip.FullName, $exe.FullName)
if (Test-Path -LiteralPath $sums) { $files += $sums }
foreach ($f in $files) {
    Copy-Item -LiteralPath $f -Destination $versionDir -Force
    Copy-Item -LiteralPath $f -Destination $latestDir -Force
}
# Direct desktop copies for double-click convenience.
Copy-Item -LiteralPath $exe.FullName -Destination (Join-Path $Desktop "KeyLens-最新版.exe") -Force
Copy-Item -LiteralPath $zip.FullName -Destination (Join-Path $Desktop "KeyLens-最新版.zip") -Force

$info = @(
    "KeyLens $Version · public build",
    "构建时间：$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')",
    "公开页面：https://kazaf080726.github.io/KeyLens/",
    "说明：公开版不包含参考样本；请把自己的参考目录放到 exe 同级。",
    "",
    "SHA-256："
) + (Get-Content -LiteralPath $sums -ErrorAction SilentlyContinue) + @(
    "",
    "历史版本目录：$versionDir"
)
$info | Set-Content -LiteralPath (Join-Path $latestDir "发布信息.txt") -Encoding utf8
$info | Set-Content -LiteralPath (Join-Path $versionDir "发布信息.txt") -Encoding utf8

@"
[InternetShortcut]
URL=https://kazaf080726.github.io/KeyLens/
"@ | Set-Content -LiteralPath (Join-Path $Desktop "KeyLens 官网.url") -Encoding ascii
@"
[InternetShortcut]
URL=https://kazaf080726.github.io/KeyLens/
"@ | Set-Content -LiteralPath (Join-Path $latestDir "KeyLens 官网.url") -Encoding ascii

Write-Host "Desktop release copied:" -ForegroundColor Green
Write-Host "  $latestDir"
Write-Host "  $versionDir"
Write-Host "  $(Join-Path $Desktop 'KeyLens-最新版.exe')"
Write-Host "  $(Join-Path $Desktop 'KeyLens-最新版.zip')"
