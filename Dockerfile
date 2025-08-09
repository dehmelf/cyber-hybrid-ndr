# Multi-stage build for optimized image
FROM python:3.12-slim as builder

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    cmake \
    libomp-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements-full.txt .
RUN pip install --no-cache-dir --user -r requirements-full.txt

# Production stage
FROM python:3.12-slim

WORKDIR /app

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    libomp5 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy Python packages from builder
COPY --from=builder /root/.local /root/.local
ENV PATH=/root/.local/bin:$PATH

# Copy application code
COPY common/ ./common/
COPY services/ ./services/
COPY policy/ ./policy/
COPY tools/ ./tools/
COPY data/ ./data/

# Create necessary directories
RUN mkdir -p models logs

# Environment variables
ENV PYTHONUNBUFFERED=1
ENV KAFKA_BROKER=redpanda:9092

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:8200/health || exit 1

# Expose ports
EXPOSE 8200 8100 8101 9090

# Default command
CMD ["python", "services/pipeline_enhanced.py"]
