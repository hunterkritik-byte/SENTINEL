@echo off
setlocal
cd /d "%~dp0\.."
echo [SENTINEL] Updating source and rebuilding...
git pull --ff-only
if errorlevel 1 (
  echo Update stopped. Resolve local changes or Git errors, then retry.
  pause
  exit /b 1
)
docker compose up -d --build
if errorlevel 1 (
  echo Build or restart failed. Review Docker output before continuing.
  pause
  exit /b 1
)
echo SENTINEL update completed.
pause
