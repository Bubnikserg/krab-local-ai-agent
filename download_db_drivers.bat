@echo off
chcp 65001 >nul
cd /d "%~dp0"
"%~dp0bin\python\python.exe" -s "%~dp0download_db_drivers.py"
echo.
pause
