import re

def is_js_file(url):
    return bool(re.search(r'\.js(?![a-zA-Z0-9_])', url)) and not is_js_map(url)

def is_js_map(url):
    return bool(re.search(r'\.js\.map', url))

def is_package_json(url):
    return url.endswith('package.json')

def is_package_lock_json(url):
    return url.endswith('package-lock.json')

def is_php_manifest(url):
    return url.endswith('composer.json') or url.endswith('composer.lock')

def is_python_manifest(url):
    return (
        url.endswith('requirements.txt')
        or url.endswith('Pipfile')
        or url.endswith('Pipfile.lock')
        or url.endswith('pyproject.toml')
        or url.endswith('poetry.lock')
        or url.endswith('environment.yml')
        or url.endswith('environment.yaml')
    )

def is_java_manifest(url):
    return url.endswith('pom.xml') or url.endswith('build.gradle') or url.endswith('build.gradle.kts')

def is_wp_manifest(url):
    return (
        'wp-includes/version.php' in url
        or ('/wp-content/plugins/' in url and url.endswith('readme.txt'))
        or ('/wp-content/themes/' in url and url.endswith('style.css'))
    )


def is_har_file(url):
    return url.lower().endswith('.har')