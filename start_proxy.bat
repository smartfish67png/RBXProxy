@echo off
:: Automatically elevate prompt to Administrator if needed
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"
title RBXProxy - Transparent Roblox Proxy

echo ========================================================================
echo   RBXProxy - Transparent Roblox Proxy Launcher
echo ========================================================================
echo.
echo Starting proxy with OpenDNS DoH resolution, active DNS responder,
echo adaptive DNS learning, game server tracking, and hosts file updates...
echo.

if exist "rbxproxy.exe" (
    rbxproxy.exe --quiet --hosts --adaptive --game
) else if exist "dist\rbxproxy.exe" (
    dist\rbxproxy.exe --quiet --hosts --adaptive --game
) else (
    python main.py --quiet --hosts --adaptive --game
)

echo.
echo Proxy stopped.
pause
