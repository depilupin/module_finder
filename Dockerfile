FROM kalilinux/kali-rolling

# Keep the base image consistent with Kali's package model and avoid mixing Debian
# repositories into a Kali container.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DEBIAN_FRONTEND=noninteractive \
    PYTHONPATH="/app" \
    PATH="/app/.venv/bin:/usr/local/bin:$PATH"

WORKDIR /app

# 1. Install the base OS toolchain and the runtime dependencies needed by Module
#    Finder when running on Kali.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        apt-transport-https \
        ca-certificates \
        curl \
        git \
        unzip \
        python3 \
        python3-venv \
        python3-pip \
        python3-dev \
        build-essential \
        subfinder \
        httpx-toolkit \
        default-jdk-headless \
        nodejs \
        npm \
        php-cli \
        php-xml \
        php-mbstring \
        php-curl \
        composer \
        chromium \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# 2. Download and install pre-compiled Katana binary directly from GitHub releases.
RUN curl -L -o /tmp/katana.zip https://github.com/projectdiscovery/katana/releases/download/v1.1.0/katana_1.1.0_linux_amd64.zip && \
    unzip /tmp/katana.zip -d /tmp/ && \
    mv /tmp/katana /usr/local/bin/katana && \
    rm -rf /tmp/katana*

# 3. Copy uv package manager binaries.
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

# 4. Copy Python dependency manifests first to leverage Docker layer caching.
COPY pyproject.toml uv.lock ./

# Install Python deps into the project virtual environment.
RUN uv sync --frozen --no-install-project

# 5. Copy the rest of the project code and sync the project itself.
COPY . .
RUN uv sync --frozen

# 6. Pre-install and cache the JS AST parser dependencies.
RUN cd src/backend/services/js_parser && \
    npm install --omit=dev --no-audit --no-fund && \
    npm cache clean --force && \
    node --check parsers/js_version_extractor.js && \
    node --check parsers/js_parser.js

# 7. Pre-install and cache the PHP parser dependencies.
RUN cd src/backend/services/php_parser && \
    composer install --no-dev --optimize-autoloader --no-interaction --no-cache

# 8. Pre-download JavaParser jar and pre-compile the Java AST daemon.
RUN mkdir -p src/backend/services/java_parser/libs && \
    curl -L -o src/backend/services/java_parser/libs/javaparser-core-3.25.4.jar \
    https://repo1.maven.org/maven2/com/github/javaparser/javaparser-core/3.25.4/javaparser-core-3.25.4.jar && \
    javac -cp src/backend/services/java_parser/libs/javaparser-core-3.25.4.jar \
    src/backend/services/java_parser/Daemon.java

# 9. Create persistent scan output and cache directories. The output volume
#    retains private.jsonl incremental findings and failure diagnostics.
RUN mkdir -p /app/output /app/.cache && chmod -R 777 /app/output /app/.cache
VOLUME ["/app/output", "/app/.cache"]

# 10. Define entrypoint and default command.
ENTRYPOINT ["uv", "run"]
CMD ["module-finder"]
