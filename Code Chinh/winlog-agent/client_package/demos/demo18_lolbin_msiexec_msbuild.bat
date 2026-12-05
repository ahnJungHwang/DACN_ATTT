@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
title WinLog AI SOC - Demo 18: LOLBin msiexec MSBuild T1218
net session >nul 2>&1
if %errorlevel% equ 0 goto :RUN_ADMIN
powershell.exe -NoProfile -Command "Start-Process powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"\"%~dp0simulate_attack.ps1\"\" -Demo 18' -Verb runas"
exit /b
:RUN_ADMIN
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0simulate_attack.ps1" -Demo 18
pause
