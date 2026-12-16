FROM python:3.11-slim

LABEL maintainer="Zscaler Solutions Architecture"
LABEL description="ZS-Config ZIA Diff & Remediation Studio - Deterministic ZIA Config Comparison & Sync"

# Prevent Python from writing .pyc files and enable unbuffered logging
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Install system dependencies required for cryptography, PDF generation, and networking
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libffi-dev \
    libssl-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy and install Python dependencies first for Docker layer caching
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /app/requirements.txt

# Copy the rest of the application
COPY . /app

# Ensure runtime directories exist for encrypted credential storage and report exports
RUN mkdir -p /app/data /app/exports

EXPOSE 8000

# Launch the FastAPI Web UI on port 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
