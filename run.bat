@echo off
REM ===== CyberTactic AI - one-click launcher (Windows) =====
cd /d "%~dp0"

echo Checking Python...
python --version >nul 2>&1
if errorlevel 1 (
  echo.
  echo Python was not found. Please install it from https://www.python.org/downloads/
  echo IMPORTANT: during install, check the box "Add Python to PATH".
  echo.
  pause
  exit /b 1
)

echo Installing dependencies (first run only)...
python -m pip install -r requirements.txt

echo.
echo Starting CyberTactic AI...
echo Open your browser to:  http://127.0.0.1:8000
echo (Press Ctrl+C in this window to stop.)
echo.
python -m uvicorn app:app --host 127.0.0.1 --port 8000
pause
