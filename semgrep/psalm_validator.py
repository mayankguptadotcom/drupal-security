"""
psalm_validator.py — Multi-file taint analysis validation using Psalm.

This stage complements Semgrep's single-file analysis by running Psalm's
interprocedural taint analysis against the same test corpus. It identifies:
1. Vulnerabilities Semgrep misses (cross-file taint flows)
2. False positives in Semgrep rules
3. Coverage gaps between the two tools

Results written to psalm-validation-report.json and coverage-gap.json.
"""

import os
import json
import subprocess
import tempfile
import shutil
import time

CORPUS_MANIFEST = "test-corpus/manifest.json"
PSALM_CONFIG = "psalm/psalm.xml"
PSALM_REPORT = "psalm-validation-report.json"
GAP_REPORT = "coverage-gap.json"


def _check_psalm_available(project_root):
    """Check if psalm is installed (PHAR or vendor/bin) and accessible."""
    psalm_dir = os.path.join(project_root, "psalm")

    # Check for PHAR (preferred for this project - no composer needed)
    psalm_phar = os.path.join(psalm_dir, "psalm.phar")
    if os.path.exists(psalm_phar):
        try:
            result = subprocess.run(
                ["php", psalm_phar, "--version"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                return psalm_phar
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

    # Check for vendor/bin/psalm (composer installation)
    vendor_bin = os.path.join(psalm_dir, "vendor", "bin", "psalm")
    if os.path.exists(vendor_bin):
        return vendor_bin

    # Check global psalm command
    try:
        result = subprocess.run(
            ["psalm", "--version"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            return "psalm"
    except FileNotFoundError:
        pass

    return None


def _clone_git_repo(repo_url, tag, target_dir):
    """Clone a git repository at a specific tag into target_dir."""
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


def _create_temp_psalm_config(target_dir, stubs_path, project_root):
    """
    Create temporary composer.json, psalm.xml, and vendor/autoload.php in the target directory.
    Drupal modules don't have composer.json or vendor/, so we need to create them for Psalm.
    """
    # Create minimal composer.json so Psalm can bootstrap
    composer_json = {
        "name": "drupal/temp-analysis",
        "type": "drupal-module",
        "autoload": {
            "psr-4": {
                "Drupal\\": "."
            }
        },
        "require": {}
    }
    composer_path = os.path.join(target_dir, "composer.json")
    with open(composer_path, "w") as f:
        json.dump(composer_json, f, indent=2)

    # Create vendor directory and autoloader
    vendor_dir = os.path.join(target_dir, "vendor")
    os.makedirs(vendor_dir, exist_ok=True)

    # Copy Drupal stubs to vendor for Psalm to find
    stubs_target = os.path.join(vendor_dir, "drupal-stubs.php")
    if stubs_path and os.path.exists(stubs_path):
        shutil.copy2(stubs_path, stubs_target)

    # Create minimal autoload.php
    autoloader = '''<?php
// Auto-generated autoloader for Psalm standalone analysis
$stubs = __DIR__ . '/drupal-stubs.php';
if (file_exists($stubs)) {
    require_once $stubs;
}

// Stub Drupal class autoloading
spl_autoload_register(function ($class) {
    if (strpos($class, 'Drupal\\\\') === 0) {
        // Convert namespace to file path
        $relative_class = substr($class, strlen('Drupal\\\\'));
        $file = __DIR__ . '/../' . str_replace('\\\\', '/', $relative_class) . '.php';
        if (file_exists($file)) {
            require $file;
            return;
        }
    }
    // Fallback: try to load from project root
    $file = __DIR__ . '/../' . str_replace('\\\\', '/', $class) . '.php';
    if (file_exists($file)) {
        require $file;
    }
});
'''
    autoload_path = os.path.join(vendor_dir, "autoload.php")
    with open(autoload_path, "w") as f:
        f.write(autoloader)

    # Create psalm.xml
    psalm_config = f'''<?xml version="1.0"?>
<psalm
    errorLevel="4"
    resolveFromConfigFile="true"
    findUnusedBaselineEntry="true"
    findUnusedCode="false"
    useDocblockTypes="true"
    useDocblockProperties="true"
    allowMissingFiles="true"
>
    <projectFiles>
        <directory name="." />
        <ignoreFiles>
            <directory name="vendor" />
        </ignoreFiles>
    </projectFiles>

    <stubs>
        <file name="vendor/drupal-stubs.php" />
    </stubs>
</psalm>
'''
    config_path = os.path.join(target_dir, "psalm.xml")
    with open(config_path, "w") as f:
        f.write(psalm_config)
    return config_path


def _run_psalm_scan(target_dir, psalm_bin=None, stubs_path=None, project_root=None):
    """
    Run Psalm taint analysis on the target directory.
    Returns dict with findings count, issues list, and timing.
    """
    # Create temporary psalm.xml for this target
    temp_config = _create_temp_psalm_config(target_dir, stubs_path, project_root)

    cmd = ["psalm", "--taint-analysis", "--output-format=json"]

    if psalm_bin:
        if psalm_bin.endswith(".phar"):
            cmd = ["php", psalm_bin, "--taint-analysis", "--output-format=json"]
        else:
            cmd[0] = psalm_bin

    try:
        start_time = time.time()
        result = subprocess.run(
            cmd,
            capture_output=True, text=True, timeout=300,
            cwd=target_dir
        )
        elapsed_ms = (time.time() - start_time) * 1000

        # Clean up temporary config
        if os.path.exists(temp_config):
            os.remove(temp_config)

        # Psalm returns 2 for taint issues found, 0 for clean
        try:
            issues = json.loads(result.stdout)
            return {
                "findings": len(issues),
                "issues": issues,
                "time_ms": elapsed_ms,
                "error": None,
                "exit_code": result.returncode
            }
        except json.JSONDecodeError:
            return {
                "findings": 0,
                "issues": [],
                "time_ms": elapsed_ms,
                "error": result.stderr[:500] if result.stderr else "Empty output",
                "exit_code": result.returncode
            }

    except subprocess.TimeoutExpired:
        return {
            "findings": 0,
            "issues": [],
            "time_ms": 300000,
            "error": "Psalm analysis timed out (5 min limit)",
            "exit_code": -1
        }
    except FileNotFoundError:
        return {
            "findings": 0,
            "issues": [],
            "time_ms": 0,
            "error": "psalm not found — install via composer",
            "exit_code": -1
        }


def _run_semgrep_scan(filepath, target_dir):
    """Run Semgrep on the target directory for comparison."""
    try:
        result = subprocess.run(
            ["semgrep", "--config", filepath, "--quiet", "--json", target_dir],
            capture_output=True, text=True, timeout=60,
        )
        if result.returncode not in (0, 1):
            return {"findings": 0, "error": result.stderr[:300]}

        data = json.loads(result.stdout)
        return {
            "findings": len(data.get("results", [])),
            "results": data.get("results", []),
            "error": None
        }
    except Exception as e:
        return {"findings": 0, "error": str(e)[:300]}


def validate_with_psalm(project_root=None, compare_with_semgrep=True):
    """
    Run Psalm taint analysis on test corpus entries.
    Compares findings with Semgrep to identify coverage gaps.
    """
    if project_root:
        os.chdir(project_root)

    print("=" * 60)
    print("  Psalm Multi-File Taint Analysis Validation")
    print("=" * 60)

    # Check Psalm availability
    psalm_bin = _check_psalm_available(project_root)
    if not psalm_bin:
        print("ERROR: Psalm not available. Install with:")
        print("  cd psalm && curl -sL https://github.com/vimeo/psalm/releases/latest/download/psalm.phar -o psalm.phar")
        return {"error": "Psalm not installed", "skipped": True}

    print(f"Using Psalm: {psalm_bin}")

    # Load test corpus
    corpus_path = os.path.join(project_root or ".", CORPUS_MANIFEST)
    if not os.path.exists(corpus_path):
        print(f"No test corpus found at {CORPUS_MANIFEST}")
        return {"error": "No test corpus", "skipped": True}

    with open(corpus_path) as f:
        corpus_manifest = json.load(f)

    entries = corpus_manifest.get("entries", [])
    print(f"\nLoaded test corpus: {len(entries)} entries")

    results = []
    total_psalm_findings = 0
    total_semgrep_findings = 0
    psalm_only_findings = 0
    semgrep_only_findings = 0

    for i, entry in enumerate(entries, 1):
        sa_id = entry.get("sa_id", "unknown")
        project = entry.get("project", "unknown")
        vuln_tag = entry.get("vulnerable_tag")
        repo_url = entry.get("repo_url")
        semgrep_rules = entry.get("semgrep_rules", [])

        print(f"\n[{i}/{len(entries)}] Analyzing {project} ({sa_id})...")

        if not repo_url or not vuln_tag:
            print(f"  Skipping — missing repo_url or vuln_tag")
            continue

        with tempfile.TemporaryDirectory() as tmpdir:
            # Clone vulnerable version
            vuln_dir = os.path.join(tmpdir, "vuln")
            ok, msg = _clone_git_repo(repo_url, vuln_tag, vuln_dir)
            if not ok:
                print(f"  Clone failed: {msg}")
                continue

            # Run Psalm taint analysis
            print(f"  Running Psalm taint analysis...", end=" ")
            stubs_path = os.path.join(project_root, "psalm", "stubs", "drupal.stubs.php")
            psalm_result = _run_psalm_scan(vuln_dir, psalm_bin, stubs_path, project_root)
            psalm_findings = psalm_result.get("findings", 0)
            total_psalm_findings += psalm_findings
            print(f"✓ Found {psalm_findings} issues ({psalm_result.get('time_ms', 0):.0f}ms)")

            # Run Semgrep for comparison
            semgrep_result = {"findings": 0, "error": None}
            if compare_with_semgrep and semgrep_rules:
                # Find the first rule file to test with
                rules_dir = os.path.join(project_root, "rules")
                for rule_file in semgrep_rules:
                    rule_path = os.path.join(rules_dir, f"{rule_file}.yaml")
                    if os.path.exists(rule_path):
                        print(f"  Running Semgrep ({rule_file})...", end=" ")
                        semgrep_result = _run_semgrep_scan(rule_path, vuln_dir)
                        semgrep_findings = semgrep_result.get("findings", 0)
                        total_semgrep_findings += semgrep_findings
                        print(f"✓ Found {semgrep_findings} issues")
                        break

            # Analyze coverage gap
            psalm_issues = psalm_result.get("issues", [])
            semgrep_issues = semgrep_result.get("results", [])

            # Simple gap analysis: compare counts
            if psalm_findings > 0 and semgrep_result.get("findings", 0) == 0:
                psalm_only_findings += 1
                gap_type = "psalm_only"
            elif semgrep_result.get("findings", 0) > 0 and psalm_findings == 0:
                semgrep_only_findings += 1
                gap_type = "semgrep_only"
            elif psalm_findings > 0 and semgrep_result.get("findings", 0) > 0:
                gap_type = "both"
            else:
                gap_type = "none"

            results.append({
                "sa_id": sa_id,
                "project": project,
                "vuln_tag": vuln_tag,
                "psalm_findings": psalm_findings,
                "psalm_issues": psalm_issues[:10],  # Limit for report size
                "psalm_time_ms": psalm_result.get("time_ms", 0),
                "psalm_error": psalm_result.get("error"),
                "semgrep_findings": semgrep_result.get("findings", 0),
                "semgrep_error": semgrep_result.get("error"),
                "coverage_gap": gap_type,
            })

    # Write Psalm validation report
    report = {
        "total_entries": len(results),
        "total_psalm_findings": total_psalm_findings,
        "total_semgrep_findings": total_semgrep_findings,
        "psalm_only": psalm_only_findings,
        "semgrep_only": semgrep_only_findings,
        "results": results
    }

    report_path = os.path.join(project_root or ".", PSALM_REPORT)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    # Write coverage gap analysis
    gap_report = {
        "summary": {
            "psalm_findings": total_psalm_findings,
            "semgrep_findings": total_semgrep_findings,
            "psalm_only_vulns": psalm_only_findings,
            "semgrep_only_vulns": semgrep_only_findings,
            "coverage_gap_pct": round(
                (psalm_only_findings / max(len(results), 1)) * 100, 1
            ) if len(results) > 0 else 0
        },
        "entries": [
            {
                "sa_id": r["sa_id"],
                "project": r["project"],
                "psalm_found": r["psalm_findings"] > 0,
                "semgrep_found": r["semgrep_findings"] > 0,
                "gap_type": r["coverage_gap"]
            }
            for r in results
        ]
    }

    gap_path = os.path.join(project_root or ".", GAP_REPORT)
    with open(gap_path, "w") as f:
        json.dump(gap_report, f, indent=2)

    print(f"\n{'=' * 60}")
    print(f"  Psalm Validation Complete")
    print(f"{'=' * 60}")
    print(f"Total entries analyzed: {len(results)}")
    print(f"Psalm findings: {total_psalm_findings}")
    print(f"Semgrep findings: {total_semgrep_findings}")
    print(f"Psalm-only vulnerabilities: {psalm_only_findings}")
    print(f"Semgrep-only vulnerabilities: {semgrep_only_findings}")
    print(f"\nReports written to:")
    print(f"  {PSALM_REPORT}")
    print(f"  {GAP_REPORT}")

    return report
