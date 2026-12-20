@echo off
setlocal
cd /d "%~dp0\.."
where docker >nul 2>nul
if errorlevel 1 (
  echo Docker Desktop is required for the local PostgreSQL setup.
  pause
  exit /b 1
)
if not exist ".env" (
  copy ".env.example" ".env" >nul
  echo Created .env from .env.example.
  echo Edit .env and replace SENTINEL_APPROVAL_TOKEN and POSTGRES_PASSWORD before continuing.
  notepad ".env"
  pause
)
docker compose up -d --build
if errorlevel 1 (
  echo Failed to start SENTINEL. Check Docker Desktop and .env settings.
  pause
  exit /b 1
)
start "" http://127.0.0.1:8080
echo SENTINEL is available at http://127.0.0.1:8080
echo Use scripts\stop-windows.bat to stop services.
pause
