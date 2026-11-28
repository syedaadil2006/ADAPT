@echo off
rem One-click launcher for ADAPT: double-click to set up (first run only), start the server and open the dashboard.
title ADAPT - Adversarial Defense ^& Adaptive Pipeline Telemetry
cd /d "%~dp0"
set URL=http://127.0.0.1:8010

rem Already running? Just open the dashboard instead of starting a second copy on the same port.
curl -s -o nul -m 2 %URL%/health && (
  echo ADAPT is already running. Opening %URL% ...
  start "" %URL%
  exit /b 0
)

rem First run on a new machine: create the virtual environment and install dependencies.
if not exist ".venv\Scripts\python.exe" (
  echo First run: setting up Python environment, this takes a minute...
  py -3 -m venv .venv || python -m venv .venv || (echo Python 3.10+ is required: https://www.python.org/downloads/ & pause & exit /b 1)
  ".venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt || (echo Dependency install failed. & pause & exit /b 1)
)

echo Starting ADAPT on %URL%  (close this window or press Ctrl+C to stop)
echo Sign in with your API key. No key yet?  .venv\Scripts\python.exe server.py create-key NAME admin
echo.

rem Open the browser as soon as the server answers, without blocking the server window.
start "" /b powershell -NoProfile -WindowStyle Hidden -Command "for($i=0;$i -lt 60;$i++){try{Invoke-WebRequest '%URL%/health' -UseBasicParsing -TimeoutSec 1 | Out-Null; Start-Process '%URL%'; break}catch{Start-Sleep 1}}"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1"
echo.
echo ADAPT stopped.
pause
