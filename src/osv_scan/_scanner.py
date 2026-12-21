"""Core scanner logic for osv-scan."""
from __future__ import annotations

import time
from typing import Dict, List

from ._models import PackageFinding, ScanResult, SkippedDependency, Vulnerability
from ._osv import query_batch
from ._parsers import ECOSYSTEM_MAP, PARSERS, detect_manifest, parse_manifest_ex

_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, None: 4}


def _build_result(
    raw_packages: list,
    ecosystem: str,
    source: str,
    start: float,
    skipped: list | None = None,
) -> ScanResult:
    skipped_deps = [SkippedDependency(n, s, r) for n, s, r in (skipped or [])]
    # Deduplicate by (name, version, ecosystem)
    seen: set = set()
    unique: List[Dict[str, str]] = []
    for name, version, eco in raw_packages:
        key = (name, version, eco)
        if key not in seen:
            seen.add(key)
            unique.append({"name": name, "version": version, "ecosystem": eco})

    if not unique:
        return ScanResult(
            source=source,
            ecosystem=ecosystem,
            packages_scanned=0,
            findings=[],
            elapsed_ms=int((time.time() - start) * 1000),
            skipped=skipped_deps,
        )

    osv_results = query_batch(unique)

    findings: List[PackageFinding] = []
    for pkg, vulns in zip(unique, osv_results):
        if not vulns:
            continue
        findings.append(
            PackageFinding(
                package=pkg["name"],
                version=pkg["version"],
                ecosystem=pkg["ecosystem"],
                vulnerabilities=[Vulnerability._from_dict(v) for v in vulns],
            )
        )

    findings.sort(key=lambda f: _SEV_ORDER.get(f.highest_severity, 4))

    return ScanResult(
        source=source,
        ecosystem=ecosystem,
        packages_scanned=len(unique),
        findings=findings,
        elapsed_ms=int((time.time() - start) * 1000),
        skipped=skipped_deps,
    )


def scan(path: str) -> ScanResult:
    """
    Scan a dependency manifest file for known CVEs via OSV.dev.

    Supported files: requirements.txt, pyproject.toml, package.json,
    package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, go.mod,
    Cargo.toml, pom.xml

    Parameters
    ----------
    path:
        Path to the manifest file.

    Returns
    -------
    ScanResult
        Findings grouped by severity with fix versions.

    Examples
    --------
    >>> import osv_scan
    >>> result = osv_scan.scan("requirements.txt")
    >>> result.highest_severity
    'CRITICAL'
    >>> result.critical[0].package
    'requests'
    >>> result.critical[0].fix_versions
    ['2.31.0']
    """
    start = time.time()
    packages, ecosystem, skipped = parse_manifest_ex(path)
    return _build_result(packages, ecosystem, path, start, skipped)


def scan_text(content: str, ecosystem: str, source: str = "<text>") -> ScanResult:
    """
    Scan dependency file content directly (no file needed).

    Parameters
    ----------
    content:
        Raw manifest content as a string.
    ecosystem:
        One of: "PyPI", "npm", "Go", "crates.io", "Maven"
    source:
        Label shown in results (default: "<text>").

    Examples
    --------
    >>> result = osv_scan.scan_text(
    ...     "requests==2.27.0\\ndjango==3.2.1",
    ...     ecosystem="PyPI",
    ... )
    """
    start = time.time()

    # Several manifest types share one ecosystem (requirements.txt and
    # pyproject.toml are both PyPI; package.json and package-lock.json are
    # both npm). Inverting ECOSYSTEM_MAP into a dict keeps only the last of
    # them, so requirements text was parsed as TOML and silently returned no
    # packages -- a false "clean". Instead: prefer the type named by `source`
    # when it is a known manifest filename, then try each remaining type for
    # the ecosystem and keep the first that finds packages.
    candidates = [t for t, eco in ECOSYSTEM_MAP.items() if eco == ecosystem]
    if not candidates:
        raise ValueError(
            f"Unknown ecosystem: {ecosystem!r}. "
            f"Valid options: {sorted(set(ECOSYSTEM_MAP.values()))}"
        )
    hinted = detect_manifest(source)
    if hinted in candidates:
        candidates.remove(hinted)
        candidates.insert(0, hinted)

    packages: list = []
    skipped: list = []
    for i, manifest_type in enumerate(candidates):
        attempt_skipped: list = []
        try:
            packages = PARSERS[manifest_type](content, attempt_skipped)
        except Exception:
            packages, attempt_skipped = [], []
        # Report skips from the parser that matched, else from the first
        # (best-guess) one, so "0 packages" still says why.
        if packages or i == 0:
            skipped = attempt_skipped
        if packages:
            break

    return _build_result(packages, ecosystem, source, start, skipped)
