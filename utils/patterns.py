import re

def is_js_file(text):
    pattern = r"[^\s]+\.js(?:\?[^#\s]*)?(?:#\S*)?$"
    return bool(re.search(pattern, text))

def is_package_json(text):
    pattern = r"(?:^|/)package\.json(?:\?[^#\s]*)?(?:#\S*)?$"
    return bool(re.search(pattern, text))


def is_package_lock_json(text):
    pattern = r"(?:^|/)package-lock\.json(?:\?[^#\s]*)?(?:#\S*)?$"
    return bool(re.search(pattern, text))


def is_js_map(text):
    pattern = r"[^/\s]+\.js\.map(?:\?[^#\s]*)?(?:#\S*)?$"
    return bool(re.search(pattern, text))