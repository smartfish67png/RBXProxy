# Downloads and installs the WinDivert 2.2.2 binaries (WinDivert.dll,
# WinDivert.lib, WinDivert64.sys) into the local 'bin' folder.
# Idempotent - safe to run multiple times.
$ErrorActionPreference = "Stop"

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$binDir = Join-Path $here "bin"
$toolsDir = Join-Path $here "tools"
$dll = Join-Path $binDir "WinDivert.dll"

if (Test-Path $dll) {
    Write-Host "WinDivert binaries already present in 'bin'."
    exit 0
}

New-Item -ItemType Directory -Force -Path $binDir | Out-Null
New-Item -ItemType Directory -Force -Path $toolsDir | Out-Null

$zip = Join-Path $toolsDir "WinDivert-2.2.2-A.zip"
Write-Host "Downloading WinDivert 2.2.2 ..."
Invoke-WebRequest `
    -Uri "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip" `
    -OutFile $zip -UserAgent "Mozilla/5.0"

Write-Host "Extracting ..."
$extract = Join-Path $toolsDir "WinDivert-2.2.2-A"
if (-not (Test-Path $extract)) {
    Expand-Archive -Path $zip -DestinationPath $toolsDir -Force
}

$src = Join-Path $extract "x64"
Copy-Item (Join-Path $src "WinDivert.dll")  $binDir -Force
Copy-Item (Join-Path $src "WinDivert.lib")  $binDir -Force
Copy-Item (Join-Path $src "WinDivert64.sys") $binDir -Force
Copy-Item (Join-Path $src "WinDivert64.sys") (Join-Path $binDir "WinDivert.sys") -Force

Write-Host "Done. Binaries installed to 'bin'."
