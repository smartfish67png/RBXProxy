@echo off
:: Automatically elevate prompt to Administrator if needed
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"
title RBXProxy - Remove Host Overrides

echo ========================================================================
echo   RBXProxy - Remove Host Overrides from Windows
echo ========================================================================
echo.
echo Removing RBXProxy entries from C:\Windows\System32\drivers\etc\hosts...
echo.

python rbxproxy.py remove-hosts

echo.
pause
