# ─── Stage 1: Build ───────────────────────────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /build

# Install uv
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

# Copy project files
COPY pyproject.toml .
COPY README.md .
COPY repotricks/ repotricks/

# Build wheel
RUN uv build --wheel --output-dir /dist

# ─── Stage 2: Runtime ────────────────────────────────────────────
FROM python:3.12-slim

WORKDIR /app

# Install git for clone command
RUN apt-get update && \
    apt-get install -y --no-install-recommends git ca-certificates && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Copy built wheel
COPY --from=builder /dist/*.whl /tmp/

# Install repotricks
RUN pip install --no-cache-dir /tmp/*.whl && \
    rm /tmp/*.whl

# Create non-root user
RUN groupadd -r repotricks && \
    useradd -r -g repotricks -d /home/repotricks -s /bin/bash repotricks && \
    mkdir -p /home/repotricks && \
    chown -R repotricks:repotricks /home/repotricks

# Volume for scanned repos
VOLUME ["/workspace", "/output"]

USER repotricks
WORKDIR /workspace

ENTRYPOINT ["repotricks"]
CMD ["--help"]
