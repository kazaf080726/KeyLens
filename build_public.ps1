#requires -Version 7.0
<#
  PUBLIC release build for the landing page.

  IMPORTANT: this build deliberately does NOT bundle 有效密钥参考/ or
  无效密钥参考/. Those folders contain real keybox private-key material and
  must not be published. Users can drop their own reference folders next to
  KeyLens.exe; the analyser still works, but reference-layer matching will be
  empty until they do.

  The private/local build (with references) remains build_windows.ps1.
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Python = if ($env:KEYLENS_PYTHON) { $env:KEYLENS_PYTHON } else { "python" }
$PyInstallerVersion = "6.22.3"
$PublicDist = Join-Path $Root "dist-public"
$PublicBuild = Join-Path $Root "build-public"

Write-Host "[1/4] Checking build environment..." -ForegroundColor Cyan
& $Python -c "import sys; assert sys.version_info >= (3, 10), sys.version"
$Version = (& $Python -c "from keylens import __version__; print(__version__)").Trim()
& $Python -m PyInstaller --version
if ($LASTEXITCODE -ne 0) {
    & $Python -m pip install --disable-pip-version-check "pyinstaller==$PyInstallerVersion"
    if ($LASTEXITCODE -ne 0) { throw "Cannot install PyInstaller" }
}

Write-Host "[2/4] Building public one-dir (no reference samples)..." -ForegroundColor Cyan
& $Python -m PyInstaller --noconfirm --clean --onedir --windowed --noupx `
    --name KeyLens --icon "$Root\app.ico" `
    --distpath $PublicDist --workpath $PublicBuild --specpath $PublicBuild `
    --add-data "$Root\web;web" `
    --add-data "$Root\data;data" `
    app.py
if ($LASTEXITCODE -ne 0) { throw "public one-dir build failed" }

Write-Host "[3/4] Building public single-file (no reference samples)..." -ForegroundColor Cyan
& $Python -m PyInstaller --noconfirm --clean --onefile --windowed --noupx `
    --name KeyLens-portable --icon "$Root\app.ico" `
    --distpath $PublicDist --workpath $PublicBuild --specpath $PublicBuild `
    --add-data "$Root\web;web" `
    --add-data "$Root\data;data" `
    app.py
if ($LASTEXITCODE -ne 0) { throw "public one-file build failed" }

Write-Host "[4/4] Preparing public downloads..." -ForegroundColor Cyan
$Dist = Join-Path $PublicDist "KeyLens"
foreach ($name in @("输出", "日志", "缓存", "重命名输出", "有效密钥参考", "无效密钥参考")) {
    $p = Join-Path $Dist $name
    if (Test-Path $p) { Remove-Item $p -Recurse -Force }
}
$readme = @"
KeyLens / 密钥解剖台  v1.0.0  public build  (Windows x64)

这是公开版，不包含有效/无效参考样本（避免公开真实 keybox 私钥）。
启动：双击 KeyLens.exe。首次打开会要求选择“本地版”或“联网版”，必须显式选择。
参考库：把“有效密钥参考”“无效密钥参考”放到本目录即可被优先读取；缺失时参考层为空，
       但证书链、私钥、日期、根类型、吊销等核心检查仍可运行。
本地版：零远程请求。
联网版：只访问 Google 官方 attestation/status；不发送 keybox 内容。
数据目录：输出/、日志/、重命名输出/、缓存/ 在本目录（不可写时使用 %LOCALAPPDATA%\KeyLens）。

未签名 PyInstaller 程序，SmartScreen/Defender 可能提示；请核对发布页 SHA-256。
"@
$readme | Set-Content (Join-Path $Dist "使用说明.txt") -Encoding utf8

$Downloads = Join-Path $Root "site\downloads"
New-Item -ItemType Directory -Force -Path $Downloads | Out-Null
$zip = Join-Path $Downloads "KeyLens-windows-x64-public.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $Dist -DestinationPath $zip -CompressionLevel Optimal
Copy-Item (Join-Path $PublicDist "KeyLens-portable.exe") (Join-Path $Downloads "KeyLens-portable-public.exe") -Force
$zipHash = (Get-FileHash $zip -Algorithm SHA256).Hash
$portableHash = (Get-FileHash (Join-Path $Downloads "KeyLens-portable-public.exe") -Algorithm SHA256).Hash
@(
    "$zipHash  KeyLens-windows-x64-public.zip"
    "$portableHash  KeyLens-portable-public.exe"
) | Set-Content (Join-Path $Downloads "SHA256SUMS.txt") -Encoding ascii

# Remove the old private-reference downloads from the public site folder if present.
foreach ($name in @("KeyLens-windows-x64.zip", "KeyLens-portable.exe")) {
    $p = Join-Path $Downloads $name
    if (Test-Path $p) { Remove-Item $p -Force }
}

Write-Host "Copying finished product to Desktop..." -ForegroundColor Cyan
& (Join-Path $Root "release_to_desktop.ps1") -Downloads $Downloads -Version $Version
Write-Host "Public build done." -ForegroundColor Green
Write-Host "  zip:      $zip"
Write-Host "  portable: $(Join-Path $Downloads 'KeyLens-portable-public.exe')"
Write-Host "  zip SHA-256:      $zipHash"
Write-Host "  portable SHA-256: $portableHash"
Write-Host "Verify no reference folders are inside the zip before publishing." -ForegroundColor Yellow
