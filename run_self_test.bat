@echo off
cd /d "%~dp0"
title RBXProxy - Offline Self-Test

echo ========================================================================
echo   RBXProxy - Functional Offline Self-Test
echo ========================================================================
echo.

python self_test.py

echo.
pause
