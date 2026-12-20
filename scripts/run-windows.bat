@echo off
setlocal
cd /d "%~dp0\.."
echo [SENTINEL] Starting local API and PostgreSQL...
where docker >nul 2>nul
if errorlevel 1 (
  echo Docker Desktop is required for the local PostgreSQL setup.
  pause
  exit /b 1
)
docker compose up -d --build
if errorlevel 1 (
  echo Failed to start SENTINEL. Check Docker Desktop and try again.
  pause
  exit /b 1
)
start "" http://127.0.0.1:8080
echo SENTINEL is available at http://127.0.0.1:8080
echo Use scripts\stop-windows.bat to stop the services.
pause
