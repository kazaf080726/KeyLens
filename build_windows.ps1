#requires -Version 7.0
<#
  Reproducible Windows x64 build for KeyLens.
  Builds a windowed one-dir distribution (recommended) and an optional
  single-file portable exe.  Requires Python 3.10+ and PyInstaller 6.22.3.

  Run from the project root:
      pwsh -File .\build_windows.ps1
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Python = if ($env:KEYLENS_PYTHON) { $env:KEYLENS_PYTHON } else { "python" }
$PyInstallerVersion = "6.22.3"

Write-Host "[1/5] Checking Python and PyInstaller..." -ForegroundColor Cyan
& $Python -c "import sys; assert sys.version_info >= (3, 10), sys.version; print(sys.version.split()[0])"
$Version = (& $Python -c "from keylens import __version__; print(__version__)").Trim()
& $Python -m PyInstaller --version
if ($LASTEXITCODE -ne 0) {
    Write-Host "PyInstaller missing; installing $PyInstallerVersion" -ForegroundColor Yellow
    & $Python -m pip install --disable-pip-version-check "pyinstaller==$PyInstallerVersion"
    if ($LASTEXITCODE -ne 0) { throw "Cannot install PyInstaller" }
}

Write-Host "[2/5] Building one-dir GUI distribution..." -ForegroundColor Cyan
& $Python -m PyInstaller --noconfirm --clean --onedir --windowed --noupx `
    --name KeyLens --icon app.ico `
    --add-data "web;web" `
    --add-data "data;data" `
    --add-data "有效密钥参考;有效密钥参考" `
    --add-data "无效密钥参考;无效密钥参考" `
    app.py
if ($LASTEXITCODE -ne 0) { throw "one-dir build failed" }

Write-Host "[3/5] Building single-file portable exe..." -ForegroundColor Cyan
& $Python -m PyInstaller --noconfirm --clean --onefile --windowed --noupx `
    --name KeyLens-portable --icon app.ico `
    --add-data "web;web" `
    --add-data "data;data" `
    --add-data "有效密钥参考;有效密钥参考" `
    --add-data "无效密钥参考;无效密钥参考" `
    app.py
if ($LASTEXITCODE -ne 0) { throw "one-file build failed" }

Write-Host "[4/5] Preparing distribution and checksums..." -ForegroundColor Cyan
$Dist = Join-Path $Root "dist\KeyLens"
foreach ($name in @("输出", "日志", "缓存", "重命名输出")) {
    $p = Join-Path $Dist $name
    if (Test-Path $p) { Remove-Item $p -Recurse -Force }
}
Copy-Item "有效密钥参考" $Dist -Recurse -Force
Copy-Item "无效密钥参考" $Dist -Recurse -Force
$readme = @"
KeyLens / 密钥解剖台  v$Version  (Windows x64)

启动：双击 KeyLens.exe。首次打开会要求选择“本地版”或“联网版”，必须显式选择。
本地版：严格本地校验，零远程请求，只读 缓存/status.json（如果存在）。
联网版：本地校验后只访问 Google 官方 attestation/status 吊销列表；不发送 keybox 内容。
参考库：优先读取本目录的“有效密钥参考”“无效密钥参考”；缺失时回退到内置副本。
数据目录：输出/、日志/、重命名输出/、缓存/ 都在本目录（若目录不可写则使用 %LOCALAPPDATA%\KeyLens）。

这是 PyInstaller 打包的未签名程序；Windows SmartScreen/Defender 可能提示。可核对发布页 SHA-256，
或按 README 中的命令自行构建。程序不需要安装 Python。
"@
$readme | Set-Content (Join-Path $Dist "使用说明.txt") -Encoding utf8

$Private = Join-Path $Root "private-release"
New-Item -ItemType Directory -Force -Path $Private | Out-Null
$zip = Join-Path $Private "KeyLens-windows-x64-full.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $Dist -DestinationPath $zip -CompressionLevel Optimal
$portable = Join-Path $Private "KeyLens-portable-full.exe"
Copy-Item "dist\KeyLens-portable.exe" $portable -Force
$zipHash = (Get-FileHash $zip -Algorithm SHA256).Hash
$portableHash = (Get-FileHash $portable -Algorithm SHA256).Hash
@(
    "$zipHash  KeyLens-windows-x64-full.zip"
    "$portableHash  KeyLens-portable-full.exe"
) | Set-Content (Join-Path $Private "SHA256SUMS.txt") -Encoding ascii

Write-Host "[5/5] Done." -ForegroundColor Green
Write-Host "  one-dir:  dist\KeyLens\KeyLens.exe"
Write-Host "  portable: dist\KeyLens-portable.exe"
Write-Host "  private release: private-release\"
Write-Host "  zip SHA-256:      $zipHash"
Write-Host "  portable SHA-256: $portableHash"
# Full private build on Desktop, clearly marked.  This contains the reference
# keyboxes; do not share this folder.
$Desktop = [Environment]::GetFolderPath("Desktop")
if (-not $Desktop -or -not (Test-Path -LiteralPath $Desktop)) {
    foreach ($candidate in @("D:\Users\$env:USERNAME\Desktop", "C:\Users\$env:USERNAME\Desktop")) {
        if (Test-Path -LiteralPath $candidate) { $Desktop = $candidate; break }
    }
}
if ($Desktop -and (Test-Path -LiteralPath $Desktop)) {
    $FullDir = Join-Path $Desktop "KeyLens 完整版（含参考库，勿外发）"
    New-Item -ItemType Directory -Force -Path $FullDir | Out-Null
    Copy-Item $portable (Join-Path $FullDir "KeyLens-完整版.exe") -Force
    Copy-Item $zip (Join-Path $FullDir "KeyLens-windows-x64-full.zip") -Force
    @"
KeyLens 完整版（含有效/无效参考库）。

警告：本目录包含真实 keybox 参考样本，可能含私钥。不要上传、打包或发送给他人。
如果只需要分享给别人，请使用「KeyLens 最新版」中的公开版（无参考样本）。

公开页：https://kazaf080726.github.io/KeyLens/
"@ | Set-Content (Join-Path $FullDir "警告-勿外发.txt") -Encoding utf8
    Write-Host "  desktop full: $FullDir" -ForegroundColor Yellow
}
Write-Host "Private build only: never upload private-release/ or the reference folders." -ForegroundColor Yellow
