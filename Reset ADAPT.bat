@echo off
rem Resets ADAPT to a clean, presentation-ready state. Nothing is deleted: the old database and key are moved to backups\.
title Reset ADAPT
cd /d "%~dp0"
setlocal

echo.
echo  This will reset ADAPT for a clean demo:
echo    - stop ADAPT if it is running
echo    - move the current database and admin key into backups\  (nothing is deleted)
echo    - create a fresh database and a new admin key in admin_key.txt
echo    - reload the malware threat lists (needs internet; skipped if offline)
echo  The vault key (vault.key) is kept.
echo.
set /p OK= Continue? (Y/N)
if /i not "%OK%"=="Y" ( echo Cancelled. Nothing was changed. & pause & exit /b 0 )

if not exist ".venv\Scripts\python.exe" ( echo ADAPT is not set up yet. Run ADAPT.bat once first. & pause & exit /b 1 )

echo.
echo [1/4] Stopping ADAPT...
powershell -NoProfile -Command "$root = (Resolve-Path '.').Path; Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($root) -and ($_.CommandLine -match 'server\.py|start\.ps1') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
powershell -NoProfile -Command "Start-Sleep -Seconds 2"

echo [2/4] Backing up the old database and key...
for /f %%t in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"') do set STAMP=%%t
set DEST=backups\reset-%STAMP%
mkdir "%DEST%" 2>nul
for %%f in (srdp.db srdp.db-wal srdp.db-shm admin_key.txt) do if exist "%%f" move /y "%%f" "%DEST%\" >nul
if exist "srdp.db" ( echo The database is still in use. Close every ADAPT window and try again. & pause & exit /b 1 )
echo        saved to %DEST%

echo [3/4] Creating a fresh database and a new admin key...
".venv\Scripts\python.exe" server.py create-key presenter admin > admin_key.txt || ( echo Could not create the key. & pause & exit /b 1 )
echo        new key saved in admin_key.txt

echo [4/4] Loading malware threat lists...
".venv\Scripts\python.exe" server.py intel-refresh 2>nul || echo        offline: skipped. Click "Refresh malware intel" in the dashboard later.

echo.
echo  Done. ADAPT is reset and ready.
echo  Next: double-click ADAPT.bat, reload the browser page, and sign in with the key in admin_key.txt
echo.
set /p START= Start ADAPT now? (Y/N)
if /i "%START%"=="Y" start "" "%~dp0ADAPT.bat"
endlocal
