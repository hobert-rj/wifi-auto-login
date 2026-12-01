@echo off
setlocal
cd /d "%~dp0"

echo ========================================================
echo   Building Rust Wi-Fi Hotspot Auto-Login Manager
echo ========================================================
echo.

cargo build --release
if %errorlevel% equ 0 (
    copy target\release\wifi-auto-login.exe wifi-auto-login.exe /Y >nul
    echo.
    echo ========================================================
    echo  [SUCCESS] Rust Release Build Succeeded!
    echo  Output: wifi-auto-login.exe
    echo ========================================================
) else (
    echo.
    echo [ERROR] Build failed!
)

echo.
pause
