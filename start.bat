@echo off
echo ==================================================================
echo   Starting ZS-Config ZIA Diff ^& Remediation Studio
echo ==================================================================

if not exist .env (
    echo [INFO] No .env file found. Creating default .env from .env.example...
    copy .env.example .env >nul
)

if not exist data mkdir data
if not exist exports mkdir exports

echo [INFO] Building and starting Docker container...
docker compose up --build -d

echo.
echo [SUCCESS] Studio is running!
echo Open your web browser to: http://localhost:8000
echo (To stop the studio later, run: docker compose down)
echo ==================================================================
pause
