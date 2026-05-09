@echo off
setlocal
cd /d "%~dp0"
where pythonw.exe >nul 2>nul
if %errorlevel%==0 (
  start "" pythonw.exe "%~dp0hiddify_tun_manager_qt.py"
  exit /b 0
)
where python.exe >nul 2>nul
if %errorlevel%==0 (
  start "" python.exe "%~dp0hiddify_tun_manager_qt.py"
  exit /b 0
)
echo Python was not found in PATH.
pause
