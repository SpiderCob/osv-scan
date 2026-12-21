"""osv-scan — zero-dependency CVE scanner for dependency manifests."""
from __future__ import annotations

from ._models import PackageFinding, ScanResult, SkippedDependency, Vulnerability
from ._scanner import scan, scan_text

__version__ = "0.2.2"
__all__ = [
    "scan",
    "scan_text",
    "ScanResult",
    "PackageFinding",
    "SkippedDependency",
    "Vulnerability",
    "__version__",
]
