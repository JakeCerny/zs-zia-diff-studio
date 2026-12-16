#!/usr/bin/env bash
set -e

echo "=================================================================="
echo "  Starting ZS-Config ZIA Diff & Remediation Studio"
echo "=================================================================="

# Create .env from .env.example if it does not exist yet
if [ ! -f .env ]; then
    echo "[INFO] No .env file found. Creating default .env from .env.example..."
    cp .env.example .env
fi

mkdir -p data exports

echo "[INFO] Building and starting Docker container..."
docker compose up --build -d

echo ""
echo "✅ Studio is running!"
echo "👉 Open your web browser to: http://localhost:8000"
echo "   (To stop the studio later, run: docker compose down)"
echo "=================================================================="
