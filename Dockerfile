FROM python:3.12-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source and configurations
COPY src/ ./src/
COPY config/ ./config/
COPY scripts/ ./scripts/
COPY reports/ ./reports/

# Set PYTHONPATH environment variable
ENV PYTHONPATH=/app/src

EXPOSE 8000
EXPOSE 8501

# Default CMD (can be overridden in docker-compose.yml)
CMD ["uvicorn", "cyversec.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
