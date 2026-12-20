@echo off
setlocal
cd /d "%~dp0\.."
if exist ".git" (
  echo [SENTINEL] Updating source checkout...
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
  echo SENTINEL source update completed.
) else (
  echo This is a release package. Opening the latest official release page.
  start "" "https://github.com/hunterkritik-byte/SENTINEL/releases/latest"
)
pause
