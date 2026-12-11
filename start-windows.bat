@echo off
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 app.py
) else (
  python app.py
)
echo If Python was not found, install Python 3.10 or newer and enable Add Python to PATH.
pause
