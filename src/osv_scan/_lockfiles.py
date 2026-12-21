"""Lockfile parsers (poetry.lock, yarn.lock, pnpm-lock.yaml).

Lockfiles list every resolved package, transitive ones included, so scanning
them covers far more than the manifest that produced them.

Standard library only: the formats are read line by line instead of with a TOML
or YAML parser, so osv-scan keeps its zero-dependency promise. Each parser
returns ``List[(name, version, ecosystem)]`` and, when given a ``skipped`` list,
appends ``(name, spec, reason)`` for entries it could not turn into an exact
registry version.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

Package = Tuple[str, str, str]
Skipped = Tuple[str, str, str]

_NUMERIC_VERSION = re.compile(r"^\d+(\.|$)")


def parse_poetry_lock(content: str, skipped: Optional[List[Skipped]] = None) -> List[Package]:
    """poetry.lock: one ``[[package]]`` table per resolved package."""
    packages: List[Package] = []
    section = None
    cur: dict = {}

    def flush() -> None:
        name, version = cur.get("name"), cur.get("version")
        if not (name and version):
            return
        name = name.lower().replace("_", "-")
        source = cur.get("source")
        if source in ("git", "directory", "file", "url"):
            if skipped is not None:
                skipped.append((name, version, f"installed from a {source} source, not PyPI"))
            return
        packages.append((name, version, "PyPI"))

    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            if line == "[[package]]":
                flush()
                cur = {}
                section = "package"
            elif line == "[package.source]":
                section = "source"
            else:
                section = "other"
            continue
        m = re.match(r'^([A-Za-z][\w-]*)\s*=\s*"([^"]*)"', line)
        if not m:
            continue
        key, value = m.group(1), m.group(2)
        if section == "package" and key in ("name", "version"):
            cur[key] = value
        elif section == "source" and key == "type":
            cur["source"] = value
    flush()
    return packages


def parse_yarn_lock(content: str, skipped: Optional[List[Skipped]] = None) -> List[Package]:
    """yarn.lock, both classic (v1) and Berry (v2+)."""
    packages: List[Package] = []
    current: Optional[str] = None

    for raw in content.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            header = raw.rstrip()
            current = None
            if not header.endswith(":"):
                continue
            first = header[:-1].split(",")[0].strip().strip('"')
            at = first.find("@", 1)  # a leading "@" is the scope, not the version separator
            if at <= 0 or "@workspace:" in first:
                continue
            current = first[:at]
            continue
        if current:
            m = re.match(r'^  version:?\s+"?([^"\s]+)"?\s*$', raw)
            if m:
                version = m.group(1)
                if _NUMERIC_VERSION.match(version):
                    packages.append((current, version, "npm"))
                elif skipped is not None:
                    skipped.append((current, version, "resolved to a non-registry version"))
                current = None
    return packages


# pnpm package keys, newest layout first:
#   v9 / v6   lodash@4.17.21        /lodash@4.17.21        /@scope/pkg@1.0.0(peer@2)
#   v5        /lodash/4.17.21       /@scope/pkg/1.0.0_peer@2
_PNPM_AT = re.compile(r"^/?((?:@[^/@]+/)?[^/@]+)@(\d[^(_\s]*)")
_PNPM_SLASH = re.compile(r"^/((?:@[^/]+/)?[^/]+)/(\d[^_(/\s]*)")


def parse_pnpm_lock(content: str, skipped: Optional[List[Skipped]] = None) -> List[Package]:
    """pnpm-lock.yaml: the keys under the top-level ``packages:`` map."""
    packages: List[Package] = []
    in_packages = False

    for raw in content.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            in_packages = raw.rstrip() == "packages:"
            continue
        if not in_packages:
            continue
        m = re.match(r"""^  (['"]?)([^\s'"][^'"]*?)\1:(?:\s.*)?$""", raw)
        if not m:
            continue
        key = m.group(2)
        if "file:" in key or "github.com" in key or "tarball" in key:
            if skipped is not None:
                skipped.append((key, key, "non-registry package"))
            continue
        hit = _PNPM_AT.match(key) or _PNPM_SLASH.match(key)
        if hit:
            packages.append((hit.group(1), hit.group(2), "npm"))
    return packages
