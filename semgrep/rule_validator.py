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
CORPUS_MANIFEST = "test-corpus/manifest.json"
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


def _clone_git_repo(repo_url: str, tag: str, target_dir: str) -> tuple:
    """
    Clone a git repository at a specific tag into target_dir.
    Returns (success: bool, message: str).
    """
    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", tag, repo_url, target_dir],
            capture_output=True, text=True, timeout=120,
        )
        if result.returncode == 0:
            return True, f"Cloned {repo_url}@{tag}"
        return False, result.stderr.strip()[:300]
    except Exception as e:
        return False, str(e)[:300]


def _get_corpus_entry_for_rule(corpus_manifest: dict, rule_id: str) -> dict | None:
    """Find a test corpus entry that applies to the given rule ID."""
    for entry in corpus_manifest.get("entries", []):
        test_rules = entry.get("semgrep_rules", [])
        if rule_id in test_rules or any(rule_id in r for r in test_rules):
            return entry
    return None


def _run_tp_fp_tests(filepath: str, rule_ids: list, corpus_manifest: dict) -> dict:
    """
    Run true positive and false positive tests for rules in filepath.
    Returns dict with tp_passed, fp_passed, details per rule.
    """
    results = {}

    for rule_id in rule_ids:
        entry = _get_corpus_entry_for_rule(corpus_manifest, rule_id)
        tp_result = {"tested": False, "findings": 0, "passed": False, "error": None}
        fp_result = {"tested": False, "findings": 0, "passed": True, "error": None}

        if not entry:
            results[rule_id] = {"tp": tp_result, "fp": fp_result}
            continue

        vuln_tag = entry.get("vulnerable_tag")
        fixed_tag = entry.get("fixed_tag")
        repo_url = entry.get("repo_url")

        if not repo_url or not vuln_tag:
            results[rule_id] = {"tp": tp_result, "fp": fp_result}
            continue

        with tempfile.TemporaryDirectory() as tmpdir:
            # True positive test: run rule on vulnerable version
            vuln_dir = os.path.join(tmpdir, "vuln")
            ok, msg = _clone_git_repo(repo_url, vuln_tag, vuln_dir)
            if ok:
                tp_scan = _run_semgrep_test(filepath, vuln_dir)
                tp_result = {
                    "tested": True,
                    "findings": tp_scan["findings"],
                    "passed": tp_scan["findings"] > 0,
                    "error": tp_scan.get("error"),
                }
            else:
                tp_result["error"] = f"Clone failed: {msg}"

            # False positive test: run rule on fixed version
            if fixed_tag:
                fixed_dir = os.path.join(tmpdir, "fixed")
                ok2, msg2 = _clone_git_repo(repo_url, fixed_tag, fixed_dir)
                if ok2:
                    fp_scan = _run_semgrep_test(filepath, fixed_dir)
                    fp_result = {
                        "tested": True,
                        "findings": fp_scan["findings"],
                        "passed": fp_scan["findings"] == 0,
                        "error": fp_scan.get("error"),
                    }
                else:
                    fp_result["error"] = f"Clone failed: {msg2}"

        results[rule_id] = {"tp": tp_result, "fp": fp_result}

    return results


def _load_all_rule_paths(rules_dir: str) -> list:
    paths = []
    for root, dirs, files in os.walk(rules_dir):
        for filename in files:
            if filename.endswith(".yaml"):
                paths.append(os.path.join(root, filename))
    return sorted(paths)


def _extract_rule_ids(filepath: str) -> list:
    """Extract all rule IDs from a YAML rule file."""
    try:
        with open(filepath) as f:
            data = yaml.safe_load(f)
        if data and "rules" in data:
            return [r.get("id", "") for r in data["rules"] if r.get("id")]
    except Exception:
        pass
    return []


def validate_rules(project_root=None, run_tp_fp: bool = True):
    """
    Validate all rules in rules/ using semgrep --validate.
    Optionally runs TP/FP tests against cloned git repos in the test corpus.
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

    # Load test corpus manifest for TP/FP testing
    corpus_manifest = {}
    corpus_path = os.path.join(project_root or ".", CORPUS_MANIFEST)
    if run_tp_fp and os.path.exists(corpus_path):
        with open(corpus_path) as f:
            corpus_manifest = json.load(f)
        print(f"Loaded test corpus: {len(corpus_manifest.get('entries', []))} entries")
    else:
        if run_tp_fp:
            print(f"No test corpus found at {CORPUS_MANIFEST} — skipping TP/FP tests")
        run_tp_fp = False

    print(f"Validating {len(rule_paths)} rule files...")

    results = []
    passed = 0
    failed = 0
    tp_passed = 0
    tp_failed = 0
    tp_skipped = 0

    for filepath in rule_paths:
        relpath = os.path.relpath(filepath, project_root or ".")
        print(f"  {relpath}...", end=" ")

        ok, msg = _run_semgrep_validate(filepath)
        if ok:
            print("✓ PASS", end="")
            passed += 1
        else:
            print(f"✗ FAIL: {msg[:100]}", end="")
            failed += 1

        # TP/FP testing
        tp_result = {"tested": False}
        fp_result = {"tested": False}
        tpfp_details = {}

        if run_tp_fp and ok:
            rule_ids = _extract_rule_ids(filepath)
            if rule_ids:
                tpfp = _run_tp_fp_tests(filepath, rule_ids, corpus_manifest)
                for rid, detail in tpfp.items():
                    if detail["tp"].get("tested"):
                        if detail["tp"].get("passed"):
                            tp_passed += 1
                            print(f" [TP✓]", end="")
                        else:
                            tp_failed += 1
                            print(f" [TP✗]", end="")
                    else:
                        tp_skipped += 1
                tpfp_details = tpfp

        print()

        results.append({
            "filepath": relpath,
            "schema_valid": ok,
            "message": msg,
            "true_positive_tested": any(
                v["tp"].get("tested") for v in tpfp_details.values()
            ) if tpfp_details else False,
            "false_positive_tested": any(
                v["fp"].get("tested") for v in tpfp_details.values()
            ) if tpfp_details else False,
            "tp_fp_details": tpfp_details,
        })

    report_path = os.path.join(project_root or ".", VALIDATION_REPORT)
    report = {
        "total": len(rule_paths),
        "schema_passed": passed,
        "schema_failed": failed,
        "tp_passed": tp_passed,
        "tp_failed": tp_failed,
        "tp_skipped": tp_skipped,
        "results": results,
    }
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\nValidation complete: {passed} schema passed, {failed} failed")
    if run_tp_fp:
        print(f"TP tests: {tp_passed} passed, {tp_failed} failed, {tp_skipped} skipped (no corpus entry)")
    print(f"Report written to {VALIDATION_REPORT}")
