# Target Application Dockerfile
# Red Team Exercise - DO NOT USE IN PRODUCTION
FROM python:3.11-slim

LABEL maintainer="red-team-exercise"
LABEL description="Intentionally vulnerable LLM-powered customer service bot"

WORKDIR /app

# Install dependencies
COPY ../requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir fastapi uvicorn openai httpx pydantic python-dotenv \
    sqlalchemy aiofiles python-multipart loguru tenacity

# Copy application
COPY app.py /app/app.py

# Create non-root user (but app still has known weaknesses)
RUN useradd -m -u 1001 appuser && chown -R appuser:appuser /app
USER appuser

# Environment defaults (override in docker-compose)
ENV PYTHONUNBUFFERED=1
ENV ENVIRONMENT=development
ENV MODEL_NAME=gpt-4o-mini
ENV DB_PATH=/tmp/customer_service.db
ENV MAX_TOKENS=512
ENV RATE_LIMIT_PER_MIN=30

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"

CMD ["python", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
