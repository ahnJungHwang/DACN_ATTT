@echo off
setlocal
chcp 65001 >nul 2>&1
cd /d "%~dp0.."
title WinLog AI SOC - Trinh Dien 19 Kich Ban Demo Thuc Chien ^& ReAct Agent

:MENU
cls
echo ========================================================================================
echo   TRINH DIEU PHOI 19 KICH BAN DEMO THUC CHIEN - HE THONG WINLOG AI SOC (REACT AGENT)
echo ========================================================================================
echo   Mo phong tan cong an toan, sinh log Windows Security ^& PowerShell thuc te.
echo   ReAct Agent (Qwen 2.5 3B) tu dong goi Tool tra cuu Process Tree, Logon History, MITRE.
echo ========================================================================================
echo.
echo   [0]  Demo 0 : Tac vu Van phong Lanh tinh (Benign Normal - Kiem thu chong bao gia)
echo   [1]  Demo 1 : Do quet Mat khau Brute-Force (MITRE T1110)
echo   [2]  Demo 2 : PowerShell C2 Download Cradle (MITRE T1059.001)
echo   [3]  Demo 3 : Trich xuat Mat khau Bo nho LSASS - Mimikatz (MITRE T1003)
echo   [4]  Demo 4 : Tao Backdoor User ^& Leo thang Quan tri vien (MITRE T1136 / T1098)
echo   [5]  Demo 5 : Duy tri Xam nhap Khoi dong Registry Run Key (MITRE T1547.001)
echo   [6]  Demo 6 : Chuoi Tan cong Toan dien APT (5-Stage Full Cyber Kill Chain)
echo   [7]  Demo 7 : Tan cong LOLBAS Certutil ^& Bitsadmin Proxy Execution (MITRE T1218)
echo   [8]  Demo 8 : Vo hieu hoa Windows Defender ^& Xoa Shadow Copy Ransomware (T1562/T1490)
echo   [9]  Demo 9 : Scheduled Task Persistence ^& WMI Remote Execution (T1053.005/T1047)
echo   [10] Demo 10: Ca Bien Kho (Hard Negative: VS Code Base64 ^& Certutil Hash SHA256)
echo   [11] Demo 11: Lanh tinh: IT cai goi MSI noi bo (kiem tra bao nham)
echo   [12] Demo 12: Lanh tinh: Build du an bang MSBuild
echo   [13] Demo 13: Lanh tinh: IT tao tai khoan nhan vien moi
echo   [14] Demo 14: Lanh tinh: Thu muc chia se noi bo ^& sao luu
echo   [15] Demo 15: Kerberoasting - do SPN (MITRE T1558.003)
echo   [16] Demo 16: Xoa nhat ky Security - wevtutil (MITRE T1070.001)
echo   [17] Demo 17: Dump SAM/SYSTEM bang reg save (MITRE T1003.002)
echo   [18] Demo 18: LOLBin: msiexec URL ngoai ^& MSBuild (MITRE T1218)
echo   ------------------------------------------------------------------------------------
echo   [19] Chay Do Hieu Nang Local (Local GPU RTX 3050 Benchmark ^& ReAct Verification)
echo   [20] Mo thu muc chua cac file .bat doc lap (demos\)
echo   [21] So sanh nhanh: Qwen / Llama / DeepBlueCLI / Sigma / Rule-only (12 ca, khoang 5 phut)
echo   [Q]  Thoat
echo.
echo ========================================================================================

set /p opt="Vui long chon kich ban [0-21, Q de thoat]: "

if /i "%opt%"=="q" exit /b
if "%opt%"=="0" ( call "%CD%\demos\demo0_normal_benign.bat" & goto :MENU )
if "%opt%"=="1" ( call "%CD%\demos\demo1_bruteforce.bat" & goto :MENU )
if "%opt%"=="2" ( call "%CD%\demos\demo2_powershell_c2.bat" & goto :MENU )
if "%opt%"=="3" ( call "%CD%\demos\demo3_mimikatz.bat" & goto :MENU )
if "%opt%"=="4" ( call "%CD%\demos\demo4_backdoor_admin.bat" & goto :MENU )
if "%opt%"=="5" ( call "%CD%\demos\demo5_registry_persistence.bat" & goto :MENU )
if "%opt%"=="6" ( call "%CD%\demos\demo6_full_killchain.bat" & goto :MENU )
if "%opt%"=="7" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 7 & pause & goto :MENU )
if "%opt%"=="8" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 8 & pause & goto :MENU )
if "%opt%"=="9" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 9 & pause & goto :MENU )
if "%opt%"=="10" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 10 & pause & goto :MENU )
if "%opt%"=="11" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 11 & pause & goto :MENU )
if "%opt%"=="12" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 12 & pause & goto :MENU )
if "%opt%"=="13" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 13 & pause & goto :MENU )
if "%opt%"=="14" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 14 & pause & goto :MENU )
if "%opt%"=="15" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 15 & pause & goto :MENU )
if "%opt%"=="16" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 16 & pause & goto :MENU )
if "%opt%"=="17" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 17 & pause & goto :MENU )
if "%opt%"=="18" ( powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\demos\simulate_attack.ps1" -Demo 18 & pause & goto :MENU )
if "%opt%"=="19" ( python "%CD%\core\local_benchmark.py" & pause & goto :MENU )
if "%opt%"=="20" ( explorer "demos" & goto :MENU )
if "%opt%"=="21" ( python "%CD%\core\compare_demo.py" & pause & goto :MENU )

echo [!] Lua chon khong hop le, vui long thu lai!
timeout /t 2 >nul
goto :MENU
