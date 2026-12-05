@echo off
setlocal
chcp 65001 >nul
:: Chay MOT LAN tren MAY AO LAB (Run as administrator). Chi them thu muc client_package nay vao danh sach loai tru cua Defender
:: de Defender khong chan simulate_attack.ps1 (file chi chua chuoi lenh mo phong, khong co ma doc that).
:: KHONG chay tren may that. Go bo: powershell -Command "Remove-MpPreference -ExclusionPath '<thu muc nay>'"
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Hay click chuot phai file nay va chon "Run as administrator".
    pause
    exit /b 1
)
set "DIR=%~dp0"
if "%DIR:~-1%"=="\" set "DIR=%DIR:~0,-1%"
powershell.exe -NoProfile -Command "Add-MpPreference -ExclusionPath '%DIR%'; Write-Host '[OK] Da loai tru:' '%DIR%'; (Get-MpPreference).ExclusionPath"
echo.
echo Xong. Chay lai run_demo.bat. Neu van bi chan, kiem tra Windows Security ^> Protection history.
pause
