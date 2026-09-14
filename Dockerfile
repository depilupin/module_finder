FROM python:3.13-slim-bookworm

# Set environment variables for non-interactive, optimized execution and virtualenv in PATH
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DEBIAN_FRONTEND=noninteractive \
    PYTHONPATH="/app" \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

# 1. Install base utilities, configure Kali repositories with armored keys directly (no gnupg needed),
#    and install all core system engines (subfinder, httpx-toolkit, JDK 17, Node/NPM, PHP/Composer).
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    unzip \
    git \
    && curl -fsSL https://archive.kali.org/archive-key.asc -o /etc/apt/trusted.gpg.d/kali-archive-keyring.asc \
    && echo "deb http://http.kali.org/kali kali-rolling main contrib non-free" > /etc/apt/sources.list.d/kali.list \
    && apt-get update && apt-get install -y --no-install-recommends \
    subfinder \
    httpx-toolkit \
    openjdk-17-jdk-headless \
    nodejs \
    npm \
    php-cli \
    php-xml \
    php-mbstring \
    php-curl \
    composer \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# 2. Download and install pre-compiled Katana binary directly from GitHub releases
RUN curl -L -o /tmp/katana.zip https://github.com/projectdiscovery/katana/releases/download/v1.1.0/katana_1.1.0_linux_amd64.zip && \
    unzip /tmp/katana.zip -d /tmp/ && \
    mv /tmp/katana /usr/local/bin/katana && \
    rm -rf /tmp/katana*

# 3. Copy uv package manager binaries
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

# 4. Copy python dependencies manifests first to leverage Docker layer caching
COPY pyproject.toml uv.lock ./

# Install python dependencies inside the virtualenv (including dev tools for container testing)
RUN uv sync --frozen --no-install-project

# 5. Copy the entire project codebase
COPY . .

# Sync the project itself into the virtual environment
RUN uv sync --frozen

# 6. Pre-install and cache JS Meriyah AST parser dependencies (cleaning caches immediately)
RUN cd src/backend/services/js_parser && \
    npm install --omit=dev --no-audit --no-fund && \
    npm cache clean --force

# 7. Pre-install and cache PHP parser dependencies (cleaning caches immediately)
RUN cd src/backend/services/php_parser && \
    composer install --no-dev --optimize-autoloader --no-interaction --no-cache

# 8. Pre-download JavaParser jar and pre-compile the Java AST Daemon
RUN mkdir -p src/backend/services/java_parser/libs && \
    curl -L -o src/backend/services/java_parser/libs/javaparser-core-3.25.4.jar \
    https://repo1.maven.org/maven2/com/github/javaparser/javaparser-core/3.25.4/javaparser-core-3.25.4.jar && \
    javac -cp src/backend/services/java_parser/libs/javaparser-core-3.25.4.jar \
    src/backend/services/java_parser/Daemon.java

# 9. Create output and persistent registry cache directories with open permissions
RUN mkdir -p /app/output /app/.cache && chmod -R 777 /app/output /app/.cache
VOLUME ["/app/output", "/app/.cache"]

# 10. Define entrypoint and default command
ENTRYPOINT ["uv", "run"]
CMD ["module-finder"]
