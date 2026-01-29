# =============================================================================
# Agentic SOC Platform - Production Dockerfile
# Multi-stage build for optimized image size and security
# =============================================================================

# -----------------------------------------------------------------------------
# Stage 1: Builder
# -----------------------------------------------------------------------------
FROM python:3.11-slim as builder

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

# Create virtual environment
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Copy and install Python dependencies
WORKDIR /build
COPY pyproject.toml ./
COPY requirements.txt* ./

# Install dependencies
RUN pip install --upgrade pip setuptools wheel && \
    if [ -f requirements.txt ]; then pip install -r requirements.txt; \
    else pip install \
        fastapi>=0.109.0 \
        uvicorn[standard]>=0.27.0 \
        pydantic>=2.5.0 \
        pydantic-settings>=2.1.0 \
        httpx>=0.26.0 \
        aiohttp>=3.9.0 \
        redis>=5.0.0 \
        asyncpg>=0.29.0 \
        sqlalchemy>=2.0.0 \
        alembic>=1.13.0 \
        python-jose[cryptography]>=3.3.0 \
        passlib[bcrypt]>=1.7.4 \
        python-multipart>=0.0.6 \
        websockets>=12.0 \
        structlog>=24.1.0 \
        prometheus-client>=0.19.0 \
        opentelemetry-api>=1.22.0 \
        opentelemetry-sdk>=1.22.0 \
        opentelemetry-instrumentation-fastapi>=0.43b0 \
        numpy>=1.26.0 \
        scipy>=1.12.0 \
        scikit-learn>=1.4.0 \
        sentence-transformers>=2.3.0 \
        torch>=2.1.0 \
        transformers>=4.37.0 \
        qdrant-client>=1.7.0 \
        chromadb>=0.4.0 \
        pyyaml>=6.0.1 \
        python-dotenv>=1.0.0 \
        tenacity>=8.2.0 \
        cachetools>=5.3.0 \
        orjson>=3.9.0 \
        msgpack>=1.0.7 \
        aiofiles>=23.2.0 \
        pytz>=2024.1 \
        croniter>=2.0.0 \
        typer>=0.9.0 \
        rich>=13.7.0; \
    fi

# -----------------------------------------------------------------------------
# Stage 2: Production Image
# -----------------------------------------------------------------------------
FROM python:3.11-slim as production

# Labels
LABEL org.opencontainers.image.title="Agentic SOC Platform" \
      org.opencontainers.image.description="AI-powered Security Operations Center with multi-agent architecture" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.vendor="SOC Platform" \
      org.opencontainers.image.licenses="MIT"

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    PATH="/opt/venv/bin:$PATH" \
    SOC_ENV=production \
    APP_HOME=/app

# Create non-root user for security
RUN groupadd --gid 1000 socuser && \
    useradd --uid 1000 --gid socuser --shell /bin/bash --create-home socuser

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    tini \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# Copy virtual environment from builder
COPY --from=builder /opt/venv /opt/venv

# Set up application directory
WORKDIR ${APP_HOME}

# Copy application code
COPY --chown=socuser:socuser src/ ./src/
COPY --chown=socuser:socuser configs/ ./configs/
COPY --chown=socuser:socuser scripts/ ./scripts/

# Create required directories
RUN mkdir -p \
    /app/data \
    /app/logs \
    /app/models/pretrained \
    /app/models/fine_tuned \
    /app/temp \
    && chown -R socuser:socuser /app

# Set Python path
ENV PYTHONPATH="${APP_HOME}/src:${PYTHONPATH}"

# Switch to non-root user
USER socuser

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Expose ports
EXPOSE 8000

# Use tini as init system
ENTRYPOINT ["/usr/bin/tini", "--"]

# Default command
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4"]

# -----------------------------------------------------------------------------
# Stage 3: Development Image
# -----------------------------------------------------------------------------
FROM production as development

USER root

# Install development dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    vim \
    htop \
    && rm -rf /var/lib/apt/lists/*

# Install development Python packages
RUN pip install \
    pytest>=7.4.0 \
    pytest-asyncio>=0.23.0 \
    pytest-cov>=4.1.0 \
    pytest-mock>=3.12.0 \
    httpx>=0.26.0 \
    black>=24.1.0 \
    ruff>=0.1.0 \
    mypy>=1.8.0 \
    pre-commit>=3.6.0

USER socuser

# Override command for development
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]

# -----------------------------------------------------------------------------
# Stage 4: Testing Image
# -----------------------------------------------------------------------------
FROM development as testing

USER root

# Install additional test dependencies
RUN pip install \
    pytest-xdist>=3.5.0 \
    pytest-benchmark>=4.0.0 \
    locust>=2.20.0 \
    hypothesis>=6.96.0 \
    faker>=22.0.0

# Copy test files
COPY --chown=socuser:socuser tests/ ./tests/

USER socuser

# Run tests by default
CMD ["pytest", "-v", "--cov=src", "--cov-report=term-missing", "tests/"]
