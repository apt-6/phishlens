#!/usr/bin/env python3
"""Static checks for the PHISHLENS site.

Verifies required files, manifest/PWA metadata, that no page loads an external
resource, that the JS avoids network/storage APIs, that every DOM id used by
app.js exists, and that the SVG icons are well-formed.

    python3 scripts/check_site.py
"""

from __future__ import annotations

import json
import os
import re
import struct
import sys
import xml.etree.ElementTree as ET
from typing import List, Set

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
DOCS = os.path.join(ROOT, "docs")

problems: List[str] = []


def fail(message: str) -> None:
    problems.append(message)


def read(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def png_size(path: str) -> tuple:
    with open(path, "rb") as handle:
        header = handle.read(24)
    if header[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    return struct.unpack(">II", header[16:24])


def check_required() -> None:
    required = [
        "docs/index.html",
        "docs/404.html",
        "docs/manifest.webmanifest",
        "docs/robots.txt",
        "docs/sitemap.xml",
        "docs/assets/core.js",
        "docs/assets/app.js",
        "docs/assets/style.css",
        "docs/assets/logo.svg",
        "docs/assets/favicon.svg",
        "docs/assets/favicon-32.png",
        "docs/assets/icon-192.png",
        "docs/assets/icon-512.png",
        "docs/assets/apple-touch-icon.png",
        "docs/assets/og.png",
        "scripts/make_brand.py",
        "tests/core.test.js",
        "README.md",
        "LICENSE",
    ]
    for relative in required:
        if not os.path.isfile(os.path.join(ROOT, relative)):
            fail(f"missing file: {relative}")


def check_html() -> None:
    html = read(os.path.join(DOCS, "index.html"))

    for needle, label in (
        ('name="viewport"', "viewport meta"),
        ('name="description"', "description meta"),
        ('rel="canonical"', "canonical link"),
        ('property="og:image"', "og:image"),
        ('name="twitter:card"', "twitter card"),
        ('http-equiv="Content-Security-Policy"', "content security policy"),
        ('rel="manifest"', "manifest link"),
        ('id="url-form"', "URL form"),
        ('id="result"', "result region"),
        ('id="batch-input"', "batch input"),
        ('id="panel-about"', "about panel"),
    ):
        if needle not in html:
            fail(f"index.html missing {label}")

    if "http://" in html.replace("http://www.w3.org", ""):
        fail("index.html contains an insecure http:// reference")

    for match in re.finditer(r'(?:src|href)="(assets/[^"]+)"', html):
        if not os.path.isfile(os.path.join(DOCS, match.group(1))):
            fail(f"index.html references missing asset: {match.group(1)}")

    for match in re.finditer(r'(?:src|href)="(https?://[^"]+)"', html):
        url = match.group(1)
        if not url.startswith(("https://apt-6.github.io/phishlens/", "https://github.com/apt-6")):
            fail(f"unexpected external reference in index.html: {url}")

    # Every <use href="#..."> must point at a symbol defined in the sprite.
    symbols = set(re.findall(r'<symbol id="([^"]+)"', html))
    used = set(re.findall(r'<use href="#([^"]+)"', html))
    missing = sorted(used - symbols)
    if missing:
        fail("index.html uses undefined symbols: " + ", ".join(missing))


def check_offline() -> None:
    for name in ("core.js", "app.js"):
        source = read(os.path.join(DOCS, "assets", name))
        for banned in (
            "localStorage", "sessionStorage", "document.cookie",
            "sendBeacon", "WebSocket", "eval(", "new Function(",
        ):
            if banned in source:
                fail(f"{name} uses banned API: {banned}")
        for match in re.finditer(r"""(?:fetch|importScripts)\(\s*["'](https?://[^"']+)""", source):
            fail(f"{name} calls external URL: {match.group(1)}")

    app = read(os.path.join(DOCS, "assets", "app.js"))
    if re.search(r"\bfetch\s*\(", app):
        fail("app.js must not fetch: the inspector never contacts the URL it analyses")
    if "innerHTML" in app:
        fail("app.js must not use innerHTML; render with textContent")

    css = read(os.path.join(DOCS, "assets", "style.css"))
    if "@import" in css:
        fail("style.css uses @import")
    if re.search(r"url\(\s*['\"]?https?://", css):
        fail("style.css loads an external resource")


def check_ids() -> None:
    html = read(os.path.join(DOCS, "index.html"))
    app = read(os.path.join(DOCS, "assets", "app.js"))

    present: Set[str] = set(re.findall(r'\bid="([^"]+)"', html))
    used: Set[str] = set(re.findall(r'"([a-z0-9-]+)"', app.split("].forEach(function (id)")[0].split("[")[-1]))
    used.update(re.findall(r'getElementById\("([^"]+)"\)', app))

    missing = sorted(used - present)
    if missing:
        fail("app.js references missing DOM ids: " + ", ".join(missing))

    if len(present) < 50:
        fail(f"expected at least 50 DOM ids, found {len(present)}")


def check_manifest() -> None:
    try:
        manifest = json.loads(read(os.path.join(DOCS, "manifest.webmanifest")))
    except ValueError as error:
        fail(f"manifest is not valid JSON: {error}")
        return

    for key in ("name", "short_name", "start_url", "display", "theme_color", "icons"):
        if key not in manifest:
            fail(f"manifest missing {key}")

    if manifest.get("display") != "standalone":
        fail("manifest display should be standalone")

    for icon in manifest.get("icons", []):
        relative = icon.get("src", "")
        path = os.path.join(DOCS, relative)
        if not os.path.isfile(path):
            fail(f"manifest icon missing: {relative}")
            continue
        width, height = png_size(path)
        expected = icon.get("sizes", "")
        if expected and expected != f"{width}x{height}":
            fail(f"manifest icon {relative} declares {expected} but is {width}x{height}")


def check_svg() -> None:
    for name in ("logo.svg", "favicon.svg"):
        try:
            ET.parse(os.path.join(DOCS, "assets", name))
        except (ET.ParseError, OSError) as error:
            fail(f"{name} is not valid SVG/XML: {error}")


def check_core() -> None:
    core = read(os.path.join(DOCS, "assets", "core.js"))
    for name in (
        "skeleton", "punycodeDecode", "decodeHost", "registrable",
        "levenshtein", "parseUrl", "inspectUrl", "inspectBatch", "toCsv",
    ):
        if name not in core:
            fail(f"core.js missing export: {name}")
    if "module.exports" not in core:
        fail("core.js cannot be required from Node")
    if re.search(r"\bfetch\s*\(|XMLHttpRequest", core):
        fail("core.js must not perform network requests")


def main() -> int:
    check_required()
    check_html()
    check_offline()
    check_ids()
    check_manifest()
    check_svg()
    check_core()

    if problems:
        print(f"{len(problems)} problem(s) found:")
        for problem in problems:
            print("  - " + problem)
        return 1

    print("site ok: assets, manifest, CSP, icons, DOM wiring and offline guarantees")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
