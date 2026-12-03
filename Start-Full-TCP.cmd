@echo off
setlocal
title Outbound Agent Demo - Full TCP
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0deploy\launch.ps1" -CaptureMode full %*
if errorlevel 1 (
    echo.
    pause
    exit /b 1
)
