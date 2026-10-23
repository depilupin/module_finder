import re
from urllib.parse import urlsplit

_JS_EXT_RE = re.compile(r'\.(?:js|mjs|cjs)$', re.IGNORECASE)
_JS_MAP_RE = re.compile(r'\.(?:js|mjs|cjs)\.map$', re.IGNORECASE)

# Static assets that can never contain JavaScript or a dependency manifest.
# Downloading these through the HTML/inline-script pipeline wastes bandwidth and CPU.
_STATIC_ASSET_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "webp", "avif", "bmp", "ico", "svg", "tif", "tiff",
    "woff", "woff2", "ttf", "otf", "eot",
    "css", "scss", "sass", "less", "css.map",
    "mp3", "mp4", "m4a", "m4v", "webm", "ogg", "ogv", "wav", "flac", "mov", "avi", "mkv",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "rtf", "csv",
    "zip", "gz", "tgz", "bz2", "xz", "7z", "rar", "tar", "jar", "war", "apk", "dmg", "exe",
    "msi", "iso", "bin", "wasm",
}


def url_path(url):
    """Return the path component of *url* (no query/fragment). Local paths pass through."""
    if not url:
        return ""
    text = str(url).strip()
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
