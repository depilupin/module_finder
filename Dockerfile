FROM kalilinux/kali-rolling

# Keep the base image consistent with Kali's package model and avoid mixing Debian
# repositories into a Kali container.
#
# Runtime tunables (override with `docker run -e ...`):
#   MODULE_FINDER_TLS_VERIFY          TLS verification for target downloads and registry checks.
#   MODULE_FINDER_MAX_RESPONSE_BYTES  Largest response body a parser downloads (25 MiB).
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DEBIAN_FRONTEND=noninteractive \
    PYTHONPATH="/app" \
    PATH="/app/.venv/bin:/usr/local/bin:$PATH" \
    MODULE_FINDER_TLS_VERIFY="true" \
    MODULE_FINDER_MAX_RESPONSE_BYTES="26214400"

# Pinned tool versions (bump deliberately; checksums are verified at build time).
ARG KATANA_VERSION=1.7.0
ARG GAU_VERSION=2.2.4
ARG JAVAPARSER_VERSION=3.25.4
ARG JAVAPARSER_SHA1=bb8741a88669c9748552ef4a7d51bcc0301b5546
# Set automatically by BuildKit (amd64 / arm64).
ARG TARGETARCH=amd64

WORKDIR /app

# 1. Install the base OS toolchain and the runtime dependencies needed by Module
#    Finder when running on Kali. Node.js runs the JS AST parser, PHP the PHP AST
#    parser, and the JDK the Java AST parser. The WordPress parser no longer needs
#    PHP, and no headless browser is used, so chromium is not installed.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        apt-transport-https \
        ca-certificates \
        curl \
        git \
        tini \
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
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# 2. Install the pinned Katana release (>= 1.7 for the -jc / -ef crawl flags used
#    in Phase 2), verifying the archive against the release checksum file.
RUN set -eux; \
    cd /tmp; \
    zip="katana_${KATANA_VERSION}_linux_${TARGETARCH}.zip"; \
    curl -fsSL --retry 5 --retry-all-errors -o "$zip" \
        "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VERSION}/${zip}"; \
    curl -fsSL --retry 5 --retry-all-errors -o katana-checksums.txt \
        "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VERSION}/katana-${KATANA_VERSION}-checksums.txt"; \
    grep " ${zip}\$" katana-checksums.txt | sha256sum -c -; \
    unzip -o "$zip" katana -d /usr/local/bin/; \
    chmod +x /usr/local/bin/katana; \
    katana -version; \
    rm -f /tmp/katana*

# 2b. Install pinned gau (historical Wayback/CommonCrawl/OTX URL discovery),
#     verifying the archive against its release checksum file.
RUN set -eux; \
    cd /tmp; \
    tgz="gau_${GAU_VERSION}_linux_${TARGETARCH}.tar.gz"; \
    curl -fsSL --retry 5 --retry-all-errors -o "$tgz" \
        "https://github.com/lc/gau/releases/download/v${GAU_VERSION}/${tgz}"; \
    curl -fsSL --retry 5 --retry-all-errors -o gau-checksums.txt \
        "https://github.com/lc/gau/releases/download/v${GAU_VERSION}/gau_${GAU_VERSION}_checksums.txt"; \
    grep " ${tgz}\$" gau-checksums.txt | sha256sum -c -; \
    tar -xzf "$tgz" gau; \
    mv gau /usr/local/bin/gau; \
    chmod +x /usr/local/bin/gau; \
    gau --version; \
    rm -f /tmp/gau*

# 3. Copy the pinned uv package manager binaries.
COPY --from=ghcr.io/astral-sh/uv:0.12.5 /uv /uvx /usr/local/bin/

# 4. Copy Python dependency manifests first to leverage Docker layer caching.
COPY pyproject.toml uv.lock ./

# Install Python deps into the project virtual environment.
RUN uv sync --no-dev --no-install-project --inexact && \
    uv pip install --python /app/.venv/bin/python "httpx[http2]>=0.27" "orjson>=3.10" "brotli>=1.1"

# 5. Install parser dependencies from their manifests only, so code changes do not
#    invalidate these layers. (node_modules/, vendor/ and libs/ are excluded by
#    .dockerignore, so the later `COPY . .` never overwrites them.)
COPY src/backend/services/js_parser/package.json src/backend/services/js_parser/package-lock.json \
     src/backend/services/js_parser/
RUN cd src/backend/services/js_parser && \
    npm ci --omit=dev --no-audit --no-fund && \
    (npm install --no-save --no-audit --no-fund oxc-parser || true) && \
    npm cache clean --force

COPY src/backend/services/php_parser/composer.json src/backend/services/php_parser/composer.lock \
     src/backend/services/php_parser/
RUN cd src/backend/services/php_parser && \
    COMPOSER_ALLOW_SUPERUSER=1 composer install --no-dev --optimize-autoloader --no-interaction --no-cache

RUN set -eux; \
    mkdir -p src/backend/services/java_parser/libs; \
    jar="src/backend/services/java_parser/libs/javaparser-core-${JAVAPARSER_VERSION}.jar"; \
    curl -fsSL --retry 5 --retry-all-errors -o "$jar" \
        "https://repo1.maven.org/maven2/com/github/javaparser/javaparser-core/${JAVAPARSER_VERSION}/javaparser-core-${JAVAPARSER_VERSION}.jar"; \
    echo "${JAVAPARSER_SHA1}  ${jar}" | sha1sum -c -

# 6. Copy the rest of the project code and sync the project itself.
COPY . .
RUN uv sync --no-dev --inexact

# 7. Validate the parser daemons and pre-compile the Java AST daemon. Compiling
#    after the source copy keeps Daemon.class in step with Daemon.java (the
#    service also recompiles when the source is newer).
RUN set -eux; \
    node --check src/backend/services/js_parser/parsers/js_version_extractor.js; \
    node --check src/backend/services/js_parser/parsers/js_parser.js; \
    php -l src/backend/services/php_parser/daemon.php; \
    javac -cp "src/backend/services/java_parser/libs/javaparser-core-${JAVAPARSER_VERSION}.jar" \
        src/backend/services/java_parser/Daemon.java; \
    python -c "import src.backend.core.orchestrator, src.backend.api.app"

# 8. Create persistent scan output and cache directories and drop root privileges.
#    Grant traverse/read on /root/.local so uv's managed Python symlink in .venv
#    is executable by the non-root `scanner` user.
RUN (useradd -u 1000 --create-home --shell /usr/sbin/nologin scanner 2>/dev/null || useradd --create-home --shell /usr/sbin/nologin scanner) \
    && mkdir -p /app/output /app/.cache \
    && chown -R scanner:scanner /app \
    && chmod -R a+rX /root /app \
    && chmod -R 777 /app/output /app/.cache
VOLUME ["/app/output", "/app/.cache"]
USER scanner

# 9. Define entrypoint and default command (API-only).
#    tini (-s) reaps orphaned child processes cleanly on both VPS and PaaS (Render).
EXPOSE 8001
ENTRYPOINT ["/usr/bin/tini", "-s", "--"]
CMD ["/app/.venv/bin/module-finder-api"]
