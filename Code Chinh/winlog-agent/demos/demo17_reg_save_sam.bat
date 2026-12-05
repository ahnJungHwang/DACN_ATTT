@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
title WinLog AI SOC - Demo 17: Dump SAM reg save T1003.002
net session >nul 2>&1
if %errorlevel% equ 0 goto :RUN_ADMIN
powershell.exe -NoProfile -Command "Start-Process powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"\"%~dp0simulate_attack.ps1\"\" -Demo 17' -Verb runas"
exit /b
:RUN_ADMIN
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0simulate_attack.ps1" -Demo 17
pause
