# SpiderCob Code Review Template

Shared baseline for `REVIEW.md` across SpiderCob repositories and for reviewing bot-authored PRs before merge.

## 1. Correctness and Scope
- Verify the change solves the stated problem without unrelated edits, dead code, or debug artifacts.
- Check edge cases, error handling, nil/None handling, timeouts, and concurrency safety.
- Confirm backwards compatibility for public APIs, CLI flags, config schemas, and GitHub Action inputs/outputs.

## 2. Security and Secrets (SpiderCob Standard)
- No hardcoded secrets, tokens, API keys, credentials, or real PII in code, tests, or fixtures.
- Validate untrusted inputs, file paths, shell arguments, and regexes (check for ReDoS on pattern scanners).
- Review new or updated dependencies for necessity, version pinning, and known vulnerabilities.
- Check permissions, least privilege (especially GitHub Actions `permissions:`), and safe defaults.

## 3. Tests and Verification
- New behavior and bug fixes have targeted unit/integration tests covering both happy paths and failure cases.
- Existing test suites, linters, type checks, and builds pass without skipped or weakened assertions.
- Check for false-positive or false-negative regressions on DLP/CVE/security scanning rules.

## 4. Maintainability and Documentation
- Keep functions small, clear, and consistent with repo conventions.
- Update README, setup docs, config examples, or changelogs when user-facing behavior changes.

## 5. Repo-Specific Checks

### Verification

Run from the repository root in a development virtual environment:

```sh
python -m pip install -e . pytest build
python -m pytest
python -m build
smoke_dir="$(mktemp -d)"
python -m venv "$smoke_dir"
"$smoke_dir/bin/python" -m pip install dist/*.whl
"$smoke_dir/bin/dep-scan" --help
```

- CI tests Python 3.9–3.12 and builds the wheel and sdist and smoke-tests the installed CLI on Python 3.9. No standalone lint or type-check command is configured.
- The full suite includes live OSV.dev requests. If network access is unavailable, run `OFFLINE=1 python -m pytest` and report the skipped live-test class separately; this does not replace the full CI run.

### Runtime and module boundaries

- Keep the installed library and CLI stdlib-only and compatible with Python 3.9. Hatchling is a build dependency; pytest and build are development tools, not runtime requirements.
- Keep manifest detection and parser registration in `_parsers.py`, Poetry/Yarn/pnpm lockfile readers in `_lockfiles.py`, scan orchestration and package deduplication in `_scanner.py`, OSV transport and response parsing in `_osv.py`, result and fix logic in `_models.py`, and CLI output and exit handling in `_cli.py`. Preserve the public `scan()` and `scan_text()` APIs and the `dep-scan` entry point.

### Parsing, OSV and results

- Review both on-disk manifest detection and `scan_text()` dispatch. Multiple formats share an ecosystem; a recognized source filename should be tried first without blocking fallback. Python requirements and PEP 621 dependency arrays use exact pins; `package.json` reduces supported ranges to a single version, not a resolved dependency tree. For lockfile changes, cover the affected layouts (npm v1–v3, Yarn classic/Berry, pnpm v5/v6/v9, or Poetry) and retain resolved transitive dependencies.
- Keep uncheckable entries visible through `skipped` and `warnings` (for example unpinned Python requirements, `-r` includes, and unresolved Maven versions). No packages checked is not a clean scan. Preserve human and JSON output distinctions and exit codes: 1 for findings meeting `--fail-on` or zero packages with `--fail-on-unchecked`, and 2 for a scan exception when no file triggers exit 1.
- Send only normalized package name, ecosystem, and exact query version to OSV.dev. Preserve bounded `/v1/querybatch` chunks and timeouts, the positional mapping between queries and results (including empty results), and deduplicated `/v1/vulns/{id}` detail requests. Batch failures must surface as errors rather than no findings; a failed detail request must not discard an already discovered vulnerability ID. Mock OSV responses for regression tests.
- Check severity precedence: recognized `database_specific.severity` (including MODERATE → MEDIUM), numeric `database_specific.cvss_score`, then numeric `severity[].score`. Unsupported vectors alone are not numeric scores; the fallback is MEDIUM. Numeric cutoffs are 9.0, 7.0, and 4.0 for CRITICAL, HIGH, and MEDIUM respectively.
- Read OSV `fixed` events across range types. Do not treat `fix_versions[0]` as clearing every advisory: `recommended_fix` uses the highest of the nearest strict upgrades for each vulnerability and is `None` if any advisory has no upgrade. Cover multiple advisories, older parallel branches, and numeric ordering (e.g. `1.10` after `1.9`); existing version ordering is best-effort, not full ecosystem version resolution.
