"""
benchmark.py — Run Semgrep rules against test-corpus and measure quality.

Runs every Semgrep rule against every test-corpus entry (vulnerable module
snapshot), compares findings against expected_findings in manifest.json,
and produces per-rule precision/recall/F1 + timing metrics.

Also tracks false positives: rule fires where no expected_finding is declared.
"""

import os
import json
import subprocess
import shutil
import tempfile
import time
import hashlib

import yaml

TEST_CORPUS_DIR = "test-corpus"
MANIFEST_FILE = os.path.join(TEST_CORPUS_DIR, "manifest.json")
RULES_DIR = "rules"
BENCHMARK_REPORT = "benchmark-report.json"

CLONE_TIMEOUT = 120


def _load_manifest():
    if not os.path.exists(MANIFEST_FILE):
        print(f"No {MANIFEST_FILE} found.")
        return None
    with open(MANIFEST_FILE, "r") as f:
        return json.load(f)


def _load_all_rule_paths(rules_dir: str) -> list:
    paths = []
    for root, dirs, files in os.walk(rules_dir):
        for filename in files:
            if (filename.endswith(".yaml")
                and not filename.startswith(".")
                and not filename.startswith("drupal-security")):
                paths.append(os.path.join(root, filename))
    return sorted(paths)


def _clone_corpus_entry(entry: dict, tmp_dir: str) -> str:
    """
    Shallow-clone a corpus entry's vulnerable tag into tmp_dir.
    Returns the path to the cloned code, or empty string on failure.
    """
    project = entry["project_machine_name"]
    tag = entry["vuln_tag"]
    repo_url = entry["source_repo"]
    repo_dir = os.path.join(tmp_dir, project)

    if os.path.exists(repo_dir):
        return repo_dir

    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", tag,
             "--single-branch", repo_url, repo_dir],
            capture_output=True, text=True, timeout=CLONE_TIMEOUT, cwd=tmp_dir,
        )
        if result.returncode == 0 and os.path.exists(os.path.join(repo_dir, ".git")):
            return repo_dir
        else:
            print(f"    Clone failed for {project} @ {tag}: {result.stderr[:150]}")
    except Exception as e:
        print(f"    Clone error for {project}: {e}")

    return ""


def _run_rule_on_target(rule_path: str, target_dir: str) -> dict:
    """
    Run a single Semgrep rule against a target directory.
    Returns {"findings": [rule_ids], "time_ms": int, "error": str or None}.
    """
    try:
        start = time.time()
        result = subprocess.run(
            ["semgrep", "--config", rule_path, "--quiet", "--json", target_dir],
            capture_output=True, text=True, timeout=120,
        )
        elapsed_ms = (time.time() - start) * 1000

        if result.returncode not in (0, 1):
            return {"findings": [], "time_ms": elapsed_ms, "error": result.stderr[:300]}

        data = json.loads(result.stdout)
        finding_ids = []
        for finding in data.get("results", []):
            fid = finding.get("check_id", "")
            if fid:
                finding_ids.append(fid)

        return {"findings": finding_ids, "time_ms": elapsed_ms, "error": None}

    except FileNotFoundError:
        return {"findings": [], "time_ms": 0, "error": "semgrep CLI not found"}
    except json.JSONDecodeError:
        return {"findings": [], "time_ms": 0, "error": "Invalid JSON output from semgrep"}
    except Exception as e:
        return {"findings": [], "time_ms": 0, "error": str(e)[:300]}


def _compute_corpus_hash(manifest: dict) -> str:
    """Hash the manifest to detect corpus changes."""
    raw = json.dumps(manifest, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def benchmark_rules(project_root=None):
    """
    Run all Semgrep rules against test-corpus, measure quality.
    Writes benchmark-report.json with per-rule and aggregate metrics.
    """
    if project_root:
        os.chdir(project_root)

    manifest = _load_manifest()
    if not manifest:
        print("Test corpus manifest not found. Skipping benchmark.")
        return

    if not os.path.exists(RULES_DIR):
        print("No rules/ directory found.")
        return

    rule_paths = _load_all_rule_paths(RULES_DIR)
    if not rule_paths:
        print("No rule files found.")
        return

    corpus_entries = manifest.get("corpus", [])
    print(f"Benchmarking {len(rule_paths)} rules against {len(corpus_entries)} corpus entries...")

    # Clone corpus entries once
    tmp_dir = tempfile.mkdtemp(prefix="drupal-bench-")
    corpus_dirs = {}
    try:
        for entry in corpus_entries:
            project = entry["project_machine_name"]
            sa_id = entry["sa_id"]
            print(f"  Cloning {project} @ {entry['vuln_tag']}...")
            path = _clone_corpus_entry(entry, tmp_dir)
            if path:
                corpus_dirs[sa_id] = (path, entry)
                print(f"    OK: {path}")
            else:
                print(f"    FAILED — skipping {sa_id}")

        if not corpus_dirs:
            print("No corpus entries successfully cloned. Aborting benchmark.")
            return

        # Run every rule against every corpus entry
        per_rule = []
        aggregate_tp = 0
        aggregate_fp = 0
        aggregate_fn = 0
        best_precision = worst_precision = 0
        total_time = 0

        for rule_path in rule_paths:
            rel = os.path.relpath(rule_path, project_root or ".")
            # Read rule ID from YAML
            try:
                with open(rule_path, "r") as f:
                    data = yaml.safe_load(f)
                rule_id = (data.get("rules", [{}]) or [{}])[0].get("id", os.path.basename(rule_path))
            except Exception:
                rule_id = os.path.basename(rule_path)

            rule_tp = 0
            rule_fp = 0
            rule_fn = 0
            rule_time = 0
            hits_on = set()

            for sa_id, (target_dir, entry) in corpus_dirs.items():
                result = _run_rule_on_target(rule_path, target_dir)
                findings = set(result["findings"])
                rule_time += result["time_ms"]

                # Extract the base rule ID from findings (strip any suffix)
                expected = set(entry.get("expected_findings", []))

                # Match: did this rule fire on this corpus entry?
                fired = rule_id in findings or any(f.startswith(rule_id) for f in findings)
                expected_here = rule_id in expected or any(rule_id.startswith(e) for e in expected)

                if fired and expected_here:
                    rule_tp += 1
                    hits_on.add(sa_id)
                elif fired and not expected_here:
                    rule_fp += 1
                elif not fired and expected_here:
                    rule_fn += 1

            precision = rule_tp / (rule_tp + rule_fp) if (rule_tp + rule_fp) > 0 else 0
            recall = rule_tp / (rule_tp + rule_fn) if (rule_tp + rule_fn) > 0 else 0
            f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0

            per_rule.append({
                "rule_id": rule_id,
                "filepath": rel,
                "hit_count": rule_tp,
                "false_positives": rule_fp,
                "misses": rule_fn,
                "precision": round(precision, 3),
                "recall": round(recall, 3),
                "f1_score": round(f1, 3),
                "time_ms": round(rule_time, 1),
                "hit_on_corpus": sorted(list(hits_on)),
            })

            aggregate_tp += rule_tp
            aggregate_fp += rule_fp
            aggregate_fn += rule_fn
            total_time += rule_time

        # Aggregate metrics
        rules_with_tp = sum(1 for r in per_rule if r["hit_count"] > 0)
        rules_with_noise = sum(1 for r in per_rule if r["false_positives"] > 0)
        macro_precision = sum(r["precision"] for r in per_rule) / len(per_rule) if per_rule else 0
        macro_recall = sum(r["recall"] for r in per_rule) / len(per_rule) if per_rule else 0

        report = {
            "run_id": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "corpus_hash": _compute_corpus_hash(manifest),
            "corpus_entries_loaded": len(corpus_dirs),
            "total_rules": len(rule_paths),
            "rules_with_findings": rules_with_tp,
            "rules_with_false_positives": rules_with_noise,
            "aggregate": {
                "true_positives": aggregate_tp,
                "false_positives": aggregate_fp,
                "false_negatives": aggregate_fn,
                "macro_precision": round(macro_precision, 3),
                "macro_recall": round(macro_recall, 3),
                "total_time_ms": round(total_time, 1),
                "avg_rule_time_ms": round(total_time / len(rule_paths), 1) if rule_paths else 0,
            },
            "per_rule": per_rule,
        }

        report_path = os.path.join(project_root or ".", BENCHMARK_REPORT)
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)

        # Summary
        print(f"\n{'=' * 60}")
        print(f"  Benchmark Results")
        print(f"{'=' * 60}")
        print(f"  Corpus entries:  {len(corpus_dirs)}")
        print(f"  Rules tested:    {len(rule_paths)}")
        print(f"  Rules with hits: {rules_with_tp}")
        print(f"  True positives:  {aggregate_tp}")
        print(f"  False positives: {aggregate_fp}")
        print(f"  Misses (FN):     {aggregate_fn}")
        print(f"  Macro P/R/F1:    {macro_precision:.2f}/{macro_recall:.2f}/{2*macro_precision*macro_recall/(macro_precision+macro_recall) if (macro_precision+macro_recall) > 0 else 0:.2f}")
        print(f"  Avg time/rule:   {total_time/len(rule_paths):.1f}ms" if rule_paths else "")
        print(f"\n  Report: {BENCHMARK_REPORT}")

        # Per-rule detail for rules with precision < 0.5
        low_perf = [r for r in per_rule if r["precision"] < 0.5]
        if low_perf:
            print(f"\n  ⚠️  Low-precision rules (<50%):")
            for r in sorted(low_perf, key=lambda x: x["precision"]):
                print(f"    {r['rule_id']:45s} P={r['precision']:.2f} R={r['recall']:.2f} FP={r['false_positives']}")

    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
