import re
from urllib.parse import urlsplit

_JS_EXT_RE = re.compile(r'\.(?:js|mjs|cjs)$', re.IGNORECASE)
_JS_MAP_RE = re.compile(r'\.(?:js|mjs|cjs)\.map$', re.IGNORECASE)
_TRAILING_JUNK_RE = re.compile(r'(?:%5[cC]|%22|%27|\\|["\'\s])+$')
_CONTENT_HASHED_CHUNK_RE = re.compile(
    r'/(?:_next/)?static/chunks/([^/?#]+?-[0-9a-f]{12,40}\.(?:js|mjs|cjs)(?:\.map)?)$',
    re.IGNORECASE,
)

# Static assets and non-HTML data exports that can never contain JavaScript or a dependency manifest.
# Downloading these through the HTML/inline-script pipeline wastes bandwidth and CPU.
_STATIC_ASSET_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "webp", "avif", "bmp", "ico", "svg", "tif", "tiff",
    "woff", "woff2", "ttf", "otf", "eot",
    "css", "scss", "sass", "less", "css.map",
    "mp3", "mp4", "m4a", "m4v", "webm", "ogg", "ogv", "wav", "flac", "mov", "avi", "mkv",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "rtf", "csv",
    "zip", "gz", "tgz", "bz2", "xz", "7z", "rar", "tar", "jar", "war", "apk", "dmg", "exe",
    "msi", "iso", "bin", "wasm",
    "md", "rss", "atom", "ipynb",
}


_WAF_CHALLENGE_PATHS = (
    "/cdn-cgi/challenge-platform/",
    "/cdn-cgi/bm/",
    "/cdn-cgi/scripts/",
)


def sanitize_discovered_url(url: str) -> str:
    """Clean trailing escaped backslashes (%5C / \\) and quotes left by JS/JSON extractors,
    and drop malformed JS string-concatenation fragments, regex-escaped URLs (e.g. main%5C.js),
    and WAF bot-challenge endpoints."""
    if not url:
        return ""
    cleaned = _TRAILING_JUNK_RE.sub("", str(url).strip())
    if not cleaned:
        return ""
    # Reject raw JS concatenation snippets leaked by crawler regexes (e.g. "'+e.replace(/")
    if any(tok in cleaned for tok in ("'+", '"+', "${", "\\n", "\\t", " ")):
        return ""
    if "://" in cleaned:
        try:
            path_lower = (urlsplit(cleaned).path or "").lower()
        except ValueError:
            return ""
        # Reject mid-path backslash regex leaks (e.g. /main%5C.js from /main\.js/ regexes)
        if "%5c" in path_lower or "\\" in path_lower:
            return ""
        # Drop Cloudflare bot-challenge / interstitial JS scripts (never app dependencies)
        if any(seg in path_lower for seg in _WAF_CHALLENGE_PATHS):
            return ""
    return cleaned


def content_hashed_chunk_key(url: str) -> str | None:
    """If *url* is a content-hashed Next.js/Webpack static chunk, return a canonical
    (host + chunk filename) key so localized copies of the identical chunk are fetched once."""
    if not url or "://" not in url:
        return None
    try:
        sp = urlsplit(url)
    except ValueError:
        return None
    m = _CONTENT_HASHED_CHUNK_RE.search(sp.path or "")
    if not m:
        return None
    return f"{(sp.netloc or '').lower()}//_static_chunk_/{m.group(1)}"


_HEX_UUID_RE = re.compile(
    r"(?:[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    re.IGNORECASE,
)


def route_template_key(url: str) -> str | None:
    """Return a normalized route shape for URLs containing dynamic segments (IDs, hashes,
    long/multi-word slugs) so massive forums/profile/product tables (e.g. 5,000
    `/t/<slug>/<id>` or `/users/<id>` URLs) can be bounded without EVER dropping static
    named application routes like `/admin`, `/checkout`, or `/en/us/billing`."""
    if not url or "://" not in url:
        return None
    try:
        sp = urlsplit(url)
    except ValueError:
        return None
    host = (sp.netloc or "").lower()
    segs = [s for s in (sp.path or "").split("/") if s]
    if not segs:
        return None
    last = segs[-1]
    if "." in last:
        return None

    has_dynamic = False
    shaped = []
    for seg in segs:
        if seg.isdigit():
            shaped.append("{int}")
            has_dynamic = True
        elif _HEX_UUID_RE.fullmatch(seg):
            shaped.append("{hex}")
            has_dynamic = True
        elif len(seg) > 24 or (seg.count("-") + seg.count("_") >= 2):
            shaped.append("{slug}")
            has_dynamic = True
        else:
            shaped.append(seg.lower())

    if not has_dynamic:
        return None

    prefix = "/".join(shaped[:4])
    return f"{host}/{prefix}/*" if len(shaped) > 4 else f"{host}/{prefix}"


def url_path(url):
    """Return the path component of *url* (no query/fragment). Local paths pass through."""
    if not url:
        return ""
    text = sanitize_discovered_url(url)
    if not text:
        return ""
    if "://" in text:
        try:
            return urlsplit(text).path
        except ValueError:
            pass
    return text.split("#", 1)[0].split("?", 1)[0]


def url_basename(url):
    return url_path(url).rstrip("/").rsplit("/", 1)[-1]


def is_js_file(url):
    return bool(_JS_EXT_RE.search(url_path(url)))


def is_js_map(url):
    return bool(_JS_MAP_RE.search(url_path(url)))


def is_package_json(url):
    return url_basename(url) == 'package.json'


def is_package_lock_json(url):
    return url_basename(url) in ('package-lock.json', 'npm-shrinkwrap.json')


def is_extra_js_manifest(url):
    name = url_basename(url)
    return name in ('yarn.lock', 'pnpm-lock.yaml', 'bun.lock', '.npmrc', 'asset-manifest.json')


def is_ecosystem_manifest(url):
    lower = url_basename(url).lower()
    return lower in (
        'go.mod', 'go.sum',
        'cargo.toml', 'cargo.lock',
        'gemfile', 'gemfile.lock',
        'packages.config', 'packages.lock.json',
    ) or lower.endswith('.csproj')


def is_php_manifest(url):
    return url_basename(url) in ('composer.json', 'composer.lock')


def is_python_manifest(url):
    name = url_basename(url)
    return name in (
        'Pipfile', 'Pipfile.lock', 'pyproject.toml', 'poetry.lock',
        'environment.yml', 'environment.yaml',
    ) or bool(re.fullmatch(r'requirements[\w.-]*\.txt', name, re.IGNORECASE))


def is_java_manifest(url):
    return url_basename(url) in ('pom.xml', 'build.gradle', 'build.gradle.kts')


def is_wp_manifest(url):
    path = url_path(url)
    return (
        path.endswith('wp-includes/version.php')
        or ('/wp-content/plugins/' in path and path.lower().endswith('readme.txt'))
        or ('/wp-content/themes/' in path and path.endswith('style.css'))
    )


def is_har_file(url):
    return url_path(url).lower().endswith('.har')


def is_python_source(url):
    return url_path(url).endswith('.py')


def is_php_source(url):
    return url_path(url).lower().endswith('.php')


def is_java_source(url):
    return url_path(url).endswith('.java')


def is_static_asset(url):
    """True for URLs whose extension proves they are binary/style assets."""
    name = url_basename(url).lower()
    if "." not in name:
        return False
    parts = name.split(".")
    return parts[-1] in _STATIC_ASSET_EXTENSIONS or ".".join(parts[-2:]) in _STATIC_ASSET_EXTENSIONS
