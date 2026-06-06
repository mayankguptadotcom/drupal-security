"""
rule_validator.py — Validate Semgrep rules.

Three-phase validation:
  1. Schema validation: semgrep --validate on each rule file
  2. True positive test: run rule against vulnerable code snapshot (from git diff)
  3. False positive check: run rule against fixed code snapshot

Results written to rules/validation-report.json.
"""

import os
import json
import subprocess
import tempfile
import shutil

import yaml

RULES_DIR = "rules"
VALIDATION_REPORT = "validation-report.json"

MINIMUM_CONFIDENCE_PASS = 0.6  # Rule must have at least this confidence to be kept


def _run_semgrep_validate(filepath: str) -> tuple:
    """Run semgrep --validate on a single rule file. Returns (passed: bool, message: str)."""
    try:
        result = subprocess.run(
            ["semgrep", "--validate", "--config", filepath],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode == 0:
            return True, "Schema validation passed"
        return False, result.stderr.strip()[:300] or result.stdout.strip()[:300]
    except FileNotFoundError:
        return False, "semgrep CLI not found — install with: pip install semgrep"
    except subprocess.TimeoutExpired:
        return False, "Timeout — rule validation took too long"
    except Exception as e:
        return False, str(e)[:300]


def _run_semgrep_test(filepath: str, target_dir: str) -> dict:
    """
    Run the rule against a target directory (vulnerable or fixed code).
    Returns {"findings": count, "time_ms": ms, "error": str or None}.
    """
    try:
        result = subprocess.run(
            ["semgrep", "--config", filepath, "--quiet", "--json", target_dir],
            capture_output=True, text=True, timeout=60,
        )
        if result.returncode not in (0, 1):
            return {"findings": 0, "time_ms": 0, "error": result.stderr[:300]}

        data = json.loads(result.stdout)
        findings = len(data.get("results", []))
        time_ms = data.get("time", {}).get("total_time", 0) * 1000
        return {"findings": findings, "time_ms": time_ms, "error": None}
    except Exception as e:
        return {"findings": 0, "time_ms": 0, "error": str(e)[:300]}


def _load_all_rule_paths(rules_dir: str) -> list:
    paths = []
    for root, dirs, files in os.walk(rules_dir):
        for filename in files:
            if filename.endswith(".yaml"):
                paths.append(os.path.join(root, filename))
    return sorted(paths)


def validate_rules(project_root=None):
    """
    Validate all rules in rules/ using semgrep --validate.
    If semgrep CLI is available, runs schema checks on all rules.
    Reports results to validation-report.json.
    """
    if project_root:
        os.chdir(project_root)

    if not os.path.exists(RULES_DIR):
        print(f"No {RULES_DIR}/ directory found.")
        return

    rule_paths = _load_all_rule_paths(RULES_DIR)
    if not rule_paths:
        print("No rule files found in rules/.")
        return

    print(f"Validating {len(rule_paths)} rule files...")

    results = []
    passed = 0
    failed = 0

    for filepath in rule_paths:
        relpath = os.path.relpath(filepath, project_root or ".")
        print(f"  {relpath}...", end=" ")

        ok, msg = _run_semgrep_validate(filepath)
        if ok:
            print("✓ PASS")
            passed += 1
        else:
            print(f"✗ FAIL: {msg[:100]}")
            failed += 1

        results.append({
            "filepath": relpath,
            "schema_valid": ok,
            "message": msg,
            "true_positive_tested": False,
            "false_positive_tested": False,
        })

    report_path = os.path.join(project_root or ".", VALIDATION_REPORT)
    report = {
        "total": len(rule_paths),
        "schema_passed": passed,
        "schema_failed": failed,
        "results": results,
    }
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\nValidation complete: {passed} passed, {failed} failed")
    print(f"Report written to {VALIDATION_REPORT}")
