@echo off
:: Automatically elevate prompt to Administrator if needed
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"
title RBXProxy - Apply OpenDNS Host Overrides

echo ========================================================================
echo   RBXProxy - Apply OpenDNS Host Overrides to Windows
echo ========================================================================
echo.
echo Resolving Roblox CDN hostnames via OpenDNS DoH and writing to hosts...
echo.

if exist "rbxproxy.exe" (
    rbxproxy.exe apply-hosts
) else if exist "dist\rbxproxy.exe" (
    dist\rbxproxy.exe apply-hosts
) else (
    python rbxproxy.py apply-hosts
)

echo.
pause
