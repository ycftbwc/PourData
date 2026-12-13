#!/usr/bin/env python3
"""
Build LocalCDN assets and mappings.json for PourData from .ref/localcdn_mappings.go
and .ref/localcdn/resources/.

Usage:
    python3 tools/build_localcdn.py
"""

import json
import os
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REF_MAPPINGS_GO = ROOT / ".ref" / "localcdn_mappings.go"
REF_RESOURCES_DIR = ROOT / ".ref" / "localcdn" / "resources"
OUT_DIR = ROOT / "app" / "src" / "main" / "assets" / "localcdn"
OUT_RESOURCES_DIR = OUT_DIR / "resources"
OUT_MAPPINGS_JSON = OUT_DIR / "mappings.json"

# Target max size for resources/ + mappings.json <= 12 MB.
# Reserve ~1.0 MB for mappings.json and existing legacy files.
MAX_RESOURCES_BYTES = 11_000_000

PRIORITY_LIBS = [
    # 15 libraries from .ref/localcdn_test.go (localcdn.org/test/ worst-case suite)
    "font-awesome",
    "bootstrap-slider",
    "animate.css",
    "toastr.js",
    "plyr",
    "jquery",
    "wow",
    "twitter-bootstrap",
    "jquery-validate",
    "jeditable.js",
    "lazysizes",
    "clipboard.js",
    "p2p-media-loader-core",
    "d3",
    "rickshaw",
    # Other high-popularity libraries
    "angular.js",
    "vue",
    "react",
    "react-dom",
    "lodash.js",
    "moment.js",
    "axios",
    "popper.js",
    "chart.js",
    "alpinejs",
    "select2",
    "slick-carousel",
    "Swiper",
    "leaflet",
    "marked",
    "dompurify",
    "dayjs",
    "underscore.js",
    "backbone.js",
    "webfont",
    "modernizr",
    "waypoints",
    "highlight.js",
    "katex",
    "sweetalert2",
    "feather-icons",
    "bootstrap-icons",
    "typed.js",
    "aos",
    "crypto-js",
    "js-cookie",
    "handlebars",
    "i18next",
    "jqueryui",
    "bootstrap",
    "fontawesome",
    "angular",
    "lodash",
    "moment",
    "popperjs",
    "gsap",
    "tailwindcss",
    "normalize",
    "prism",
    "swiper",
    "owl-carousel",
    "magnific-popup",
    "underscore",
    "backbone",
    "ember.js",
    "ember",
    "three.js",
    "toastr",
    "isotope",
    "masonry",
    "particles.js",
    "core-js",
    "rxjs",
    "preact",
    "htmx",
    "codemirror",
    "quill",
    "flatpickr",
    "video.js",
    "howler",
    "socket.io",
    "localforage",
    "mustache",
]


def parse_go_mappings(go_path: Path) -> dict:
    """Parse .ref/localcdn_mappings.go into {host: {basePath: {pattern: resourcePath}}}."""
    hosts = {}
    current_host = None
    current_base = None
    brace_depth = 0

    host_re = re.compile(r'^\s*"([^"]+)":\s*\{\s*$')
    kv_re = re.compile(r'^\s*"([^"]+)":\s*"([^"]+)",?\s*$')

    with go_path.open("r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped or stripped.startswith("//"):
                continue

            if "cdnHostMap{" in stripped:
                brace_depth = 1
                continue

            if brace_depth == 0:
                continue

            if stripped == "}," or stripped == "}":
                brace_depth -= 1
                if brace_depth == 2:
                    current_base = None
                elif brace_depth == 1:
                    current_host = None
                continue

            m_host = host_re.match(line)
            if m_host:
                key = m_host.group(1)
                if brace_depth == 1:
                    current_host = key
                    hosts.setdefault(current_host, {})
                    brace_depth = 2
                elif brace_depth == 2 and current_host is not None:
                    current_base = key
                    hosts[current_host].setdefault(current_base, {})
                    brace_depth = 3
                continue

            m_kv = kv_re.match(line)
            if m_kv and brace_depth == 3 and current_host is not None and current_base is not None:
                pattern, rel_path = m_kv.group(1), m_kv.group(2)
                hosts[current_host][current_base][pattern] = rel_path

    return hosts


def parse_version_tuple(ver: str) -> tuple:
    ver = ver.lstrip("v")
    parts = []
    for p in ver.split("."):
        digits = ""
        for ch in p:
            if ch.isdigit():
                digits += ch
            else:
                break
        if digits:
            parts.append(int(digits))
    return tuple(parts)


def dir_size(path: Path) -> int:
    total = 0
    for p in path.rglob("*"):
        if p.is_file():
            total += p.stat().st_size
    return total


def select_and_copy_resources() -> tuple[list[str], dict[str, list[str]]]:
    """Copy prioritized libraries into OUT_RESOURCES_DIR within MAX_RESOURCES_BYTES."""
    if OUT_RESOURCES_DIR.exists():
        shutil.rmtree(OUT_RESOURCES_DIR)
    OUT_RESOURCES_DIR.mkdir(parents=True, exist_ok=True)

    available_dirs = {
        d.name: d for d in REF_RESOURCES_DIR.iterdir() if d.is_dir()
    }

    ordered_libs = []
    seen = set()
    for lib in PRIORITY_LIBS:
        if lib in available_dirs and lib not in seen:
            ordered_libs.append(lib)
            seen.add(lib)

    # Append remaining directories sorted by size ascending so we can pack more if budget remains
    remaining = [
        (dir_size(d), name)
        for name, d in available_dirs.items()
        if name not in seen
    ]
    remaining.sort()
    for _, name in remaining:
        ordered_libs.append(name)

    total_bytes = 0
    copied_libs = []
    priority_set = set(PRIORITY_LIBS)

    def should_copy_file(lib: str, rel_parts: tuple[str, ...], file_path: Path) -> bool:
        # Skip sprites/ directories (e.g. font-awesome sprites/*.svg)
        if "sprites" in rel_parts:
            return False
        # Inside fonts/ or webfonts/, keep only .woff2
        if "fonts" in rel_parts or "webfonts" in rel_parts:
            if file_path.suffix.lower() in {".eot", ".ttf", ".svg", ".woff"}:
                return False
        # For font-awesome, keep js/ only for 5.15.4 (avoids huge 6.x/7.x js/all.min.jsm)
        if lib == "font-awesome" and "js" in rel_parts:
            if len(rel_parts) >= 2 and rel_parts[0] != "5.15.4":
                return False
        return True

    def copy_filtered_lib(lib: str, src_lib: Path, dst_lib: Path) -> int:
        copied_bytes = 0
        for p in src_lib.rglob("*"):
            if not p.is_file():
                continue
            rel = p.relative_to(src_lib)
            if not should_copy_file(lib, rel.parts, p):
                continue
            size = p.stat().st_size
            target = dst_lib / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, target)
            copied_bytes += size
        return copied_bytes

    def filtered_lib_size(lib: str, src_lib: Path) -> int:
        total = 0
        for p in src_lib.rglob("*"):
            if not p.is_file():
                continue
            rel = p.relative_to(src_lib)
            if should_copy_file(lib, rel.parts, p):
                total += p.stat().st_size
        return total

    for lib in ordered_libs:
        src_lib = available_dirs[lib]
        lib_bytes = filtered_lib_size(lib, src_lib)
        if lib_bytes == 0:
            continue
        if lib not in priority_set and lib_bytes > 2_000_000:
            continue
        if total_bytes + lib_bytes > MAX_RESOURCES_BYTES:
            continue
        dst_lib = OUT_RESOURCES_DIR / lib
        actual_bytes = copy_filtered_lib(lib, src_lib, dst_lib)
        total_bytes += actual_bytes
        copied_libs.append(lib)

    # Build files list and versions index
    files = []
    versions_map: dict[str, set[str]] = {}

    for p in sorted(OUT_RESOURCES_DIR.rglob("*")):
        if p.is_file():
            rel = p.relative_to(OUT_RESOURCES_DIR).as_posix()
            files.append(rel)
            parts = rel.split("/")
            if len(parts) >= 3:
                lib_name, ver_name = parts[0], parts[1]
                if parse_version_tuple(ver_name):
                    versions_map.setdefault(lib_name, set()).add(ver_name)

    versions_sorted = {
        lib: sorted(vers, key=parse_version_tuple, reverse=True)
        for lib, vers in sorted(versions_map.items())
    }

    print(f"Copied {len(copied_libs)} libraries, {len(files)} files, {total_bytes / (1024*1024):.2f} MB")
    return files, versions_sorted


def resource_exists(rel_path: str, file_set: set[str], versions: dict[str, list[str]]) -> bool:
    """Check if a mapping's resourcePath has at least one bundled file."""
    candidates_to_check = []
    if "{version}" in rel_path:
        lib = rel_path.split("/", 1)[0]
        vers = versions.get(lib, [])
        for v in vers:
            candidates_to_check.append(rel_path.replace("{version}", v))
    else:
        candidates_to_check.append(rel_path)

    for cand in candidates_to_check:
        if cand in file_set or (cand + "m") in file_set:
            return True
        if cand.endswith(".jsm") and cand[:-1] in file_set:
            return True
        if cand.endswith(".js"):
            base = cand[:-3]
            if (base + ".min.jsm") in file_set or (base + ".min.js") in file_set:
                return True
        if cand.endswith(".css"):
            base = cand[:-4]
            if (base + ".min.css") in file_set:
                return True
    return False


def main():
    raw_hosts = parse_go_mappings(REF_MAPPINGS_GO)
    raw_pattern_count = sum(
        len(pm) for bm in raw_hosts.values() for pm in bm.values()
    )
    print(f"Parsed {len(raw_hosts)} hosts and {raw_pattern_count} patterns from {REF_MAPPINGS_GO.name}")

    files, versions = select_and_copy_resources()
    file_set = set(files)

    filtered_hosts = {}
    kept_patterns = 0
    for host, base_map in raw_hosts.items():
        new_base_map = {}
        for base_path, pattern_map in base_map.items():
            new_pm = {}
            for pattern, rel_path in pattern_map.items():
                if resource_exists(rel_path, file_set, versions):
                    new_pm[pattern] = rel_path
                    kept_patterns += 1
            if new_pm:
                new_base_map[base_path] = new_pm
        if new_base_map:
            filtered_hosts[host] = new_base_map

    payload = {
        "hosts": filtered_hosts,
        "versions": versions,
        "files": files,
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with OUT_MAPPINGS_JSON.open("w", encoding="utf-8") as f:
        json.dump(payload, f, separators=(",", ":"))

    total_out_bytes = dir_size(OUT_DIR)
    mappings_bytes = OUT_MAPPINGS_JSON.stat().st_size
    print(f"Wrote {OUT_MAPPINGS_JSON} ({mappings_bytes / 1024:.1f} KB)")
    print(f"Kept {len(filtered_hosts)} hosts and {kept_patterns} patterns")
    print(f"Total size of {OUT_DIR}: {total_out_bytes / (1024*1024):.2f} MB (limit: 12.00 MB)")
    assert total_out_bytes <= 12 * 1024 * 1024, "Exceeded 12 MB limit!"


if __name__ == "__main__":
    main()
