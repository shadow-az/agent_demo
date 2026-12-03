@echo off
setlocal
title Outbound Agent Demo - Live TCP
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0deploy\run-live.ps1" %*
if errorlevel 1 (
    echo.
    pause
    exit /b 1
)
