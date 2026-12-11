# KeyLens launcher for PowerShell.
# Usage: .\run.ps1 [-NoBrowser] [-Port 8080]
param(
  [switch]$NoBrowser,
  [int]$Port = 0
)
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
$argsList = @("app.py")
if ($NoBrowser) { $argsList += "--no-browser" }
if ($Port -gt 0) { $argsList += @("--port", "$Port") }
try {
  python @argsList
} catch {
  py -3 @argsList
}
