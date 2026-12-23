"""Manifest file parsers for dep-scanner.

Each parser returns List[Tuple[name, version, ecosystem]].
Only pinned / resolved versions are returned — unpinned ranges
cannot be looked up in OSV and are silently skipped.
"""
from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple

from ._lockfiles import parse_pnpm_lock, parse_poetry_lock, parse_yarn_lock

# Ecosystem labels used by OSV.dev
ECOSYSTEM_MAP: Dict[str, str] = {
    "requirements": "PyPI",
    "pyproject_toml": "PyPI",
    "package_json": "npm",
    "package_lock": "npm",
    "go_mod": "Go",
    "cargo_toml": "crates.io",
    "pom_xml": "Maven",
    "poetry_lock": "PyPI",
    "yarn_lock": "npm",
    "pnpm_lock": "npm",
}

Package = Tuple[str, str, str]  # (name, version, ecosystem)
Skipped = Tuple[str, str, str]  # (name, spec, reason) -- listed but NOT checked


# ---------------------------------------------------------------------------
# Manifest type detection
# ---------------------------------------------------------------------------

def detect_manifest(path: str) -> Optional[str]:
    name = os.path.basename(path).lower()
    if name == "package-lock.json":
        return "package_lock"
    if name == "package.json":
        return "package_json"
    if name == "go.mod":
        return "go_mod"
    if name in ("cargo.toml",):
        return "cargo_toml"
    if name == "pom.xml":
        return "pom_xml"
    if name == "poetry.lock":
        return "poetry_lock"
    if name == "yarn.lock":
        return "yarn_lock"
    if name == "pnpm-lock.yaml":
        return "pnpm_lock"
    if name == "pyproject.toml":
        return "pyproject_toml"
    # requirements.txt, requirements-dev.txt, requirements/*.txt …
    if "requirements" in name and name.endswith(".txt"):
        return "requirements"
    return None


# ---------------------------------------------------------------------------
# Individual parsers
# ---------------------------------------------------------------------------

_PEP508_PIN_RE = re.compile(r"^([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*==\s*([^\s,;]+)")


def _parse_pep508_pin(spec: str) -> Optional[Tuple[str, str]]:
    """Parse a single PEP 508 requirement string, returning (name, version)
    only if it's an exact (==) pin — ranges can't be looked up in OSV."""
    spec = spec.split("#")[0].split(";")[0].strip()
    m = _PEP508_PIN_RE.match(spec)
    if not m:
        return None
    return m.group(1).lower().replace("_", "-"), m.group(3).strip()


def _note_unpinned(spec: str, skipped: Optional[List[Skipped]]) -> None:
    if skipped is None:
        return
    spec = spec.split("#")[0].split(";")[0].strip()
    m = re.match(r"^([A-Za-z0-9_.-]+)", spec)
    if m:
        skipped.append((m.group(1).lower().replace("_", "-"), spec,
                        "not pinned with == (OSV needs an exact version)"))


def parse_requirements(content: str, skipped: Optional[List[Skipped]] = None) -> List[Package]:
    """Parse requirements.txt — only pinned (==) versions."""
    packages: List[Package] = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            if skipped is not None and re.match(
                r"^(-r|--requirement|-c|--constraint|-e|--editable)\b", line
            ):
                skipped.append((line.split(None, 1)[-1], line,
                                "included or editable entry, not followed"))
            continue
        pin = _parse_pep508_pin(line)
        if pin:
            packages.append((pin[0], pin[1], "PyPI"))
        else:
            _note_unpinned(line, skipped)
    return packages


def parse_package_json(
    content: str, skipped: Optional[List[Skipped]] = None, *, strict: bool = False,
) -> List[Package]:
    """Parse package.json dependencies + devDependencies."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        if strict:
            raise
        return []
    if strict and not isinstance(data, dict):
        raise ValueError("Expected a JSON object")

    packages: List[Package] = []
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if not isinstance(spec, str):
                continue
            if spec in ("*", "latest", "next", "beta") or re.match(r"^(file:|git[+@]|http)", spec):
                if skipped is not None:
                    skipped.append((name, spec, "tag, wildcard or non-registry spec"))
                continue
            # Strip leading range operators and take first part
            clean = re.sub(r"^[\^~>=<v]+", "", spec.split("||")[0].strip())
            clean = re.split(r"\s+", clean)[0]
            if re.match(r"^\d+\.\d+", clean):
                packages.append((name, clean, "npm"))
            elif skipped is not None:
                skipped.append((name, spec, "range could not be reduced to a version"))
    return packages


def parse_package_lock(
    content: str, skipped: Optional[List[Skipped]] = None, *, strict: bool = False,
) -> List[Package]:
    """Parse package-lock.json (v1, v2, v3)."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        if strict:
            raise
        return []
    if strict and not isinstance(data, dict):
        raise ValueError("Expected a JSON object")

    packages: List[Package] = []

    if "packages" in data:
        # v2 / v3
        for path, info in data["packages"].items():
            if not path or not isinstance(info, dict) or info.get("link"):
                continue
            version = info.get("version", "")
            if version and re.match(r"^\d+\.\d+", version):
                name = re.sub(r"^.*node_modules/", "", path)
                packages.append((name, version, "npm"))
    elif "dependencies" in data:
        # v1
        def _walk(deps: dict) -> None:
            for name, info in deps.items():
                if not isinstance(info, dict):
                    continue
                ver = info.get("version", "")
                if ver and re.match(r"^\d+\.\d+", ver):
                    packages.append((name, ver, "npm"))
                if "dependencies" in info:
                    _walk(info["dependencies"])
        _walk(data["dependencies"])

    return packages


def parse_go_mod(content: str, skipped: Optional[List[Skipped]] = None) -> List[Package]:
    """Parse go.mod require blocks."""
    packages: List[Package] = []
    in_block = False

    for line in content.splitlines():
        line = line.strip()
        if re.match(r"^require\s*\(", line):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        # single-line: require github.com/foo/bar v1.2.3
        m = re.match(r"^require\s+(\S+)\s+(v[\d.][^\s]*)", line)
        if m:
            packages.append((m.group(1), m.group(2), "Go"))
            continue
        if in_block and not line.startswith("//"):
            m = re.match(r"^(\S+)\s+(v[\d.][^\s]*)", line)
            if m:
                packages.append((m.group(1), m.group(2), "Go"))

    return packages


def parse_cargo_toml(content: str, skipped: Optional[List[Skipped]] = None) -> List[Package]:
    """Parse Cargo.toml [dependencies] / [dev-dependencies] sections."""
    packages: List[Package] = []
    in_deps = False

    for line in content.splitlines():
        stripped = line.strip()
        if stripped in ("[dependencies]", "[dev-dependencies]", "[build-dependencies]"):
            in_deps = True
            continue
        if in_deps and stripped.startswith("["):
            in_deps = False
            continue
        if not in_deps or not stripped or stripped.startswith("#"):
            continue

        # name = "1.0.0"  or  name = "^1.0.0"
        m = re.match(r'^([a-zA-Z0-9_-]+)\s*=\s*"([^"]+)"', stripped)
        if m:
            ver = re.sub(r"^[\^~>=<]+", "", m.group(2))
            if re.match(r"^\d+", ver):
                packages.append((m.group(1), ver, "crates.io"))
            continue

        # name = { version = "1.0.0", ... }
        m = re.match(r'^([a-zA-Z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"', stripped)
        if m:
            ver = re.sub(r"^[\^~>=<]+", "", m.group(2))
            if re.match(r"^\d+", ver):
                packages.append((m.group(1), ver, "crates.io"))

    return packages


def parse_pom_xml(
    content: str, skipped: Optional[List[Skipped]] = None, *, strict: bool = False,
) -> List[Package]:
    """Parse Maven pom.xml <dependency> blocks."""
    packages: List[Package] = []
    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        if strict:
            raise
        return []

    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"

    for dep in root.iter(f"{ns}dependency"):
        group = (dep.findtext(f"{ns}groupId") or "").strip()
        artifact = (dep.findtext(f"{ns}artifactId") or "").strip()
        version = (dep.findtext(f"{ns}version") or "").strip()
        if not (group and artifact):
            continue
        if not version or version.startswith("$"):
            if skipped is not None:
                why = ("version is a property placeholder, not resolved"
                       if version else "no version here: inherited from a parent POM or dependencyManagement")
                skipped.append((f"{group}:{artifact}", version or "(none)", why))
            continue
        packages.append((f"{group}:{artifact}", version, "Maven"))

    return packages


def parse_pyproject_toml(content: str, skipped: Optional[List[Skipped]] = None) -> List[Package]:
    """
    Parse a PEP 621 pyproject.toml's [project.dependencies] and
    [project.optional-dependencies].* arrays — only pinned (==) entries.

    Does not handle Poetry's [tool.poetry.dependencies] table format
    (a different structure: name = "version", not an array of strings).
    """
    packages: List[Package] = []
    section = None       # current top-level TOML table, e.g. "project" / "project.optional-dependencies"
    in_array = False     # currently inside a dependencies array (possibly multi-line)

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        header = re.match(r"^\[([^\]]+)\]$", line)
        if header:
            section = header.group(1)
            in_array = False
            continue

        if in_array:
            for m in re.finditer(r'"([^"]+)"', line):
                pin = _parse_pep508_pin(m.group(1))
                if pin:
                    packages.append((pin[0], pin[1], "PyPI"))
                else:
                    _note_unpinned(m.group(1), skipped)
            if "]" in line:
                in_array = False
            continue

        if section not in ("project", "project.optional-dependencies"):
            continue

        # `dependencies = [...]` under [project], or `<extra> = [...]`
        # under [project.optional-dependencies] — either may close on the
        # same line or span multiple lines until the matching `]`.
        assign = re.match(r"^([A-Za-z0-9_.-]+)\s*=\s*\[(.*)$", line)
        if not assign:
            continue
        if section == "project" and assign.group(1) != "dependencies":
            continue

        rest = assign.group(2)
        for m in re.finditer(r'"([^"]+)"', rest):
            pin = _parse_pep508_pin(m.group(1))
            if pin:
                packages.append((pin[0], pin[1], "PyPI"))
            else:
                _note_unpinned(m.group(1), skipped)
        in_array = "]" not in rest

    return packages


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

PARSERS = {
    "requirements": parse_requirements,
    "pyproject_toml": parse_pyproject_toml,
    "package_json": parse_package_json,
    "package_lock": parse_package_lock,
    "go_mod": parse_go_mod,
    "cargo_toml": parse_cargo_toml,
    "pom_xml": parse_pom_xml,
    "poetry_lock": parse_poetry_lock,
    "yarn_lock": parse_yarn_lock,
    "pnpm_lock": parse_pnpm_lock,
}


def parse_manifest_ex(path: str) -> Tuple[List[Package], str, List[Skipped]]:
    """Like parse_manifest, but also returns the entries that were listed in the
    file and could NOT be checked (unpinned, property versions, ...)."""
    manifest_type = detect_manifest(path)
    if manifest_type is None:
        raise ValueError(
            f"Unrecognised manifest: {path}\n"
            "Supported: requirements.txt, pyproject.toml, package.json, "
            "package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, go.mod, Cargo.toml, pom.xml"
        )
    with open(path, encoding="utf-8", errors="replace") as fh:
        content = fh.read()
    skipped: List[Skipped] = []
    parser = PARSERS[manifest_type]
    if manifest_type in ("package_json", "package_lock", "pom_xml"):
        packages = parser(content, skipped, strict=True)
    else:
        packages = parser(content, skipped)
    return packages, ECOSYSTEM_MAP[manifest_type], skipped


def parse_manifest(path: str) -> Tuple[List[Package], str]:
    """
    Parse a dependency manifest and return (packages, ecosystem).

    Raises ValueError for unrecognised files.
    """
    packages, ecosystem, _ = parse_manifest_ex(path)
    return packages, ecosystem
