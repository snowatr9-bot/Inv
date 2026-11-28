@echo off
REM SNOW IMAGE FORENSICS X - local launcher (Windows). Serves on 127.0.0.1 only (this device).
cd /d "%~dp0"
where python >nul 2>nul || (echo Python 3.12+ not found. Install it from python.org and tick "Add to PATH". & pause & exit /b 1)
if not exist .venv (
  echo First run: creating virtual environment and installing dependencies ^(needs internet once^)...
  python -m venv .venv || (pause & exit /b 1)
  .venv\Scripts\python -m pip install --upgrade pip
  .venv\Scripts\pip install -r requirements.txt || (pause & exit /b 1)
)
if "%PORT%"=="" set PORT=8000
echo Starting SNOW at http://127.0.0.1:%PORT%  (close this window to stop). Data folder: %cd%\snowfx-data
start "" "http://127.0.0.1:%PORT%"
.venv\Scripts\python -m snowfx --data .\snowfx-data --host 127.0.0.1 --port %PORT%
pause
