"""Data models for dep-scanner findings."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Vulnerability:
    id: str
    cve: str
    aliases: List[str]
    summary: str
    details: str
    severity: str          # CRITICAL / HIGH / MEDIUM / LOW
    fixed_versions: List[str]
    published: str

    @classmethod
    def _from_dict(cls, d: Dict[str, Any]) -> "Vulnerability":
        return cls(
            id=d.get("id", ""),
            cve=d.get("cve", ""),
            aliases=d.get("aliases", []),
            summary=d.get("summary", ""),
            details=d.get("details", ""),
            severity=d.get("severity", "MEDIUM"),
            fixed_versions=d.get("fixed_versions", []),
            published=d.get("published", ""),
        )


@dataclass
class SkippedDependency:
    """A dependency that is listed in the file but was NOT checked."""
    name: str
    spec: str
    reason: str


@dataclass
class PackageFinding:
    package: str
    version: str
    ecosystem: str
    vulnerabilities: List[Vulnerability] = field(default_factory=list)

    @property
    def highest_severity(self) -> Optional[str]:
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if any(v.severity == sev for v in self.vulnerabilities):
                return sev
        return None

    @staticmethod
    def _version_key(v: str) -> tuple:
        """Best-effort numeric key for cross-ecosystem version comparison.

        Numeric segments compare as integers; non-numeric segments (e.g.
        pre-release suffixes) sort after numeric ones at the same position
        so unparseable trailing junk doesn't crash comparison.
        """
        parts = re.split(r"[.\-+]", v.lstrip("vV"))
        return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts)

    @property
    def recommended_fix(self) -> Optional[str]:
        """The smallest version that clears EVERY known vulnerability, or None.

        ``fix_versions[0]`` is only the nearest fix for *some* vulnerability, so
        upgrading to it can leave others open (e.g. Django 3.2.0 -> 3.2.1 fixes
        one issue, while the SQL injection needs 3.2.13). This takes the highest
        of each vulnerability's nearest upgrade. None means at least one
        vulnerability has no fix available to upgrade to.
        """
        if not self.vulnerabilities:
            return None
        key = self._version_key
        installed = key(self.version)
        best: Optional[str] = None
        for v in self.vulnerabilities:
            upgrades = [fv for fv in v.fixed_versions if key(fv) > installed]
            if not upgrades:
                return None
            nearest = min(upgrades, key=key)
            if best is None or key(nearest) > key(best):
                best = nearest
        return best

    @property
    def fix_versions(self) -> List[str]:
        """Fix versions across all vulnerabilities, nearest upgrade first.

        OSV often lists fixes for multiple historical branches (e.g. an
        old 0.x line alongside the current 1.x line) — recommend the
        smallest fix that is actually an upgrade from the installed
        version, not just the first version string in sort order, which
        could otherwise recommend a downgrade to an unrelated branch.
        """
        seen: set = set()
        all_fixes: List[str] = []
        for v in self.vulnerabilities:
            for fv in v.fixed_versions:
                if fv not in seen:
                    seen.add(fv)
                    all_fixes.append(fv)

        installed_key = self._version_key(self.version)
        upgrades = sorted(
            (fv for fv in all_fixes if self._version_key(fv) > installed_key),
            key=self._version_key,
        )
        if upgrades:
            return upgrades
        # No listed fix is a strict upgrade from the installed version
        # (only an older/parallel branch was patched) — fall back to
        # everything we found rather than reporting no fix at all.
        return sorted(all_fixes, key=self._version_key)


@dataclass
class ScanResult:
    source: str
    ecosystem: str
    packages_scanned: int
    findings: List[PackageFinding]
    elapsed_ms: int
    # Entries listed in the file that were not checked (unpinned, property
    # versions, ...). Empty for results built before 0.2.2.
    skipped: List[SkippedDependency] = field(default_factory=list)

    @property
    def warnings(self) -> List[str]:
        """Reasons a "no findings" result may NOT mean the project is clean."""
        out: List[str] = []
        if self.packages_scanned == 0:
            out.append("No dependencies could be checked in this file, so this is NOT a clean result.")
        if self.skipped:
            counts: Dict[str, int] = {}
            for s in self.skipped:
                counts[s.reason] = counts.get(s.reason, 0) + 1
            top = sorted(counts.items(), key=lambda kv: -kv[1])[:2]
            why = "; ".join(f"{n} {r}" for r, n in top)
            more = "" if len(counts) <= 2 else "; others"
            n = len(self.skipped)
            out.append(f"{n} {'dependency was' if n == 1 else 'dependencies were'} "
                       f"NOT checked ({why}{more}).")
        return out

    @property
    def has_findings(self) -> bool:
        return bool(self.findings)

    @property
    def critical(self) -> List[PackageFinding]:
        return [f for f in self.findings if f.highest_severity == "CRITICAL"]

    @property
    def high(self) -> List[PackageFinding]:
        return [f for f in self.findings if f.highest_severity == "HIGH"]

    @property
    def medium(self) -> List[PackageFinding]:
        return [f for f in self.findings if f.highest_severity == "MEDIUM"]

    @property
    def low(self) -> List[PackageFinding]:
        return [f for f in self.findings if f.highest_severity == "LOW"]

    @property
    def highest_severity(self) -> Optional[str]:
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if any(f.highest_severity == sev for f in self.findings):
                return sev
        return None

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            items = [f for f in self.findings if f.highest_severity == sev]
            if items:
                result[sev] = [
                    {
                        "package": f.package,
                        "version": f.version,
                        "fix": f.fix_versions[0] if f.fix_versions else None,
                        "vulnerabilities": [
                            {"id": v.cve or v.id, "summary": v.summary, "severity": v.severity}
                            for v in f.vulnerabilities
                        ],
                    }
                    for f in items
                ]
        return result
