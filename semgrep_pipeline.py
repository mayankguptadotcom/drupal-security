#!/usr/bin/env python3
"""
semgrep_pipeline.py — Drupal Security Semgrep Rules Pipeline

Scrapes Drupal.org Security Advisories (SA-CONTRIB, SA-CORE, SA-MODULE) from
security advisory RSS feeds, extracts vulnerable→fixed code diffs from
git.drupalcode.org, feeds diffs to an LLM to generate Semgrep YAML rules,
validates them, deduplicates, and publishes to a Git repo + Semgrep Registry.

Usage:
  python3 semgrep_pipeline.py --scrape            # Scrape SA advisories
  python3 semgrep_pipeline.py --extract-diffs      # Extract git diffs for SAs
  python3 semgrep_pipeline.py --generate           # LLM: diffs → Semgrep rules
  python3 semgrep_pipeline.py --validate           # Validate rules against vuln code
  python3 semgrep_pipeline.py --deduplicate        # Deduplicate rules
  python3 semgrep_pipeline.py --publish            # Git tag + push rules
  python3 semgrep_pipeline.py --full-pipeline      # Run all stages in sequence
  python3 semgrep_pipeline.py --seed               # Translate existing rules to Semgrep
  python3 semgrep_pipeline.py --compile-skill      # Build semgrep-skill/SKILL.md
"""

import os
import sys
import subprocess
import argparse


def check_and_bootstrap_venv():
    if sys.prefix != sys.base_prefix or 'VIRTUAL_ENV' in os.environ:
        return

    venv_dir = os.path.abspath(".venv")
    venv_python = os.path.join(venv_dir, "bin", "python3") if os.name != "nt" else os.path.join(venv_dir, "Scripts", "python.exe")

    if not os.path.exists(venv_python):
        print("Creating an isolated Python virtual environment at .venv...")
        try:
            subprocess.check_call([sys.executable, "-m", "venv", venv_dir])
            print("Virtual environment created successfully.")
        except Exception as e:
            print(f"Error creating virtual environment: {e}", file=sys.stderr)
            sys.exit(1)

    try:
        sys.exit(subprocess.call([venv_python] + sys.argv))
    except Exception as e:
        print(f"Error executing script within virtual environment: {e}", file=sys.stderr)
        sys.exit(1)


def check_dependencies():
    print("Verifying semgrep pipeline dependencies...")
    try:
        import yaml
        import requests
    except ImportError:
        print("Missing dependencies. Installing automatically via pip inside .venv...")
        requirements_path = os.path.join("semgrep", "requirements.txt")
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", "-r", requirements_path])
            print("Dependencies successfully installed!")
        except Exception as e:
            print(f"Error installing dependencies: {e}", file=sys.stderr)
            sys.exit(1)
    print("All dependencies are verified.")


def main():
    check_and_bootstrap_venv()

    parser = argparse.ArgumentParser(
        description="Drupal Security Semgrep Rules Pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Pipeline stages:
  --scrape            Scrape SA advisories from drupal.org/security RSS feeds
  --extract-diffs     For each SA, git diff vulnerable→fixed into diffs/
  --generate          Feed diffs to LLM → generate Semgrep YAML rules → rules/
  --validate          Validate rules: schema check (semgrep --validate)
  --benchmark         Run rules against test-corpus/, measure TP/FP/FN + timing
  --deduplicate       Deduplicate rules against existing ruleset
  --publish           Git commit + tag + push rules/ to origin
  --status            Show pipeline progress across all SAs

One-time setup:
  --seed              Translate dynamic_rules.json + OWASP rules to Semgrep YAML
  --compile-skill     Build semgrep-skill/SKILL.md from template

Full automation:
  --full-pipeline     Run scrape → extract-diffs → generate → validate → deduplicate → publish
        """,
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--scrape", action="store_true", help="Scrape SA advisories from drupal.org/security RSS feeds")
    group.add_argument("--extract-diffs", action="store_true", help="Extract git diffs from git.drupalcode.org for each SA")
    group.add_argument("--generate", action="store_true", help="Feed diffs to LLM → generate Semgrep YAML rules")
    group.add_argument("--validate", action="store_true", help="Validate rules with semgrep --validate + true/false positive tests")
    group.add_argument("--deduplicate", action="store_true", help="Deduplicate rules against existing ruleset")
    group.add_argument("--publish", action="store_true", help="Git commit + tag + push rules/")
    group.add_argument("--full-pipeline", action="store_true", help="Run all stages: scrape → extract-diffs → generate → validate → benchmark → deduplicate → publish")
    group.add_argument("--seed", action="store_true", help="Translate existing rules + OWASP to Semgrep YAML")
    group.add_argument("--apply-rules", metavar="FILE", help="Parse LLM output file, extract ```yaml blocks, save rules")
    group.add_argument("--sync-sources", action="store_true", help="Sync taint-mode rule sources/sanitizers from patterns_library.py")
    group.add_argument("--compile-skill", action="store_true", help="Build semgrep-skill/SKILL.md from template")
    group.add_argument("--status", action="store_true", help="Show pipeline progress across all SAs")
    group.add_argument("--benchmark", action="store_true", help="Run rules against test-corpus/, measure TP/FP/FN + timing")
    group.add_argument("--psalm-validate", action="store_true", help="Run Psalm multi-file taint analysis validation")

    parser.add_argument("--dry-run", action="store_true", help="Publish: dry run without pushing; sync-sources: show changes only")
    parser.add_argument("--max-pages", type=int, default=5, help="Max API pages to fetch for --scrape (default: 5 = ~500 issues)")

    args = parser.parse_args()

    check_dependencies()

    project_root = os.path.abspath(os.path.dirname(__file__))
    semgrep_pkg = os.path.join(project_root, "semgrep")
    sys.path.insert(0, semgrep_pkg)
    os.chdir(project_root)

    if args.scrape:
        from scrape_advisories import scrape_advisories
        pages = getattr(args, 'max_pages', 5)
        scrape_advisories(project_root=project_root, max_pages=pages)
    elif args.extract_diffs:
        from git_diff_extractor import extract_diffs
        extract_diffs(project_root=project_root)
    elif args.generate:
        from llm_rule_generator import generate_rules
        from generate_manifests import generate_manifests
        generate_rules(project_root=project_root)
        print("\nRegenerating version manifests...")
        generate_manifests(project_root=project_root)
    elif args.apply_rules:
        from llm_rule_generator import apply_rules
        from generate_manifests import generate_manifests
        apply_rules(output_file=args.apply_rules, project_root=project_root)
        print("\nRegenerating version manifests...")
        generate_manifests(project_root=project_root)
    elif args.sync_sources:
        from sync_rule_sources import sync_rule_sources
        from generate_manifests import generate_manifests
        sync_rule_sources(project_root=project_root, dry_run=args.dry_run)
        if not args.dry_run:
            print("\nRegenerating version manifests...")
            generate_manifests(project_root=project_root)
    elif args.validate:
        from rule_validator import validate_rules
        validate_rules(project_root=project_root)
    elif args.deduplicate:
        from semgrep_dedup import deduplicate_rules
        deduplicate_rules(project_root=project_root)
    elif args.publish:
        from generate_manifests import generate_manifests
        from registry_publisher import publish_rules
        print("Regenerating version manifests before publish...")
        generate_manifests(project_root=project_root)
        publish_rules(project_root=project_root, dry_run=args.dry_run)
    elif args.full_pipeline:
        print("=" * 60)
        print("  Drupal Security Semgrep Rules — Full Pipeline")
        print("=" * 60)
        from scrape_advisories import scrape_advisories
        from git_diff_extractor import extract_diffs
        from llm_rule_generator import generate_rules
        from sync_rule_sources import sync_rule_sources
        from generate_manifests import generate_manifests
        from rule_validator import validate_rules
        from benchmark import benchmark_rules
        from semgrep_dedup import deduplicate_rules
        from registry_publisher import publish_rules
        print("\n[Stage 1/8] Scraping SA advisories...")
        scrape_advisories(project_root=project_root)
        print("\n[Stage 2/8] Extracting git diffs...")
        extract_diffs(project_root=project_root)
        print("\n[Stage 3/8] Writing LLM prompt (semgrep_prompt.md)...")
        generate_rules(project_root=project_root)
        print("\n  Feed semgrep_prompt.md to your LLM, save output, then run:")
        print("  python3 semgrep_pipeline.py --apply-rules <llm_output.md>")
        print("\n[Stage 4/8] Syncing rule sources from patterns_library...")
        sync_rule_sources(project_root=project_root)
        print("\n[Stage 5/8] Regenerating version manifests...")
        generate_manifests(project_root=project_root)
        print("\n[Stage 6/8] Validating rules (schema + TP/FP)...")
        validate_rules(project_root=project_root)
        print("\n[Stage 7/8] Benchmarking against test corpus...")
        benchmark_rules(project_root=project_root)
        print("\n[Stage 8/8] Deduplicating rules...")
        deduplicate_rules(project_root=project_root)
        print("\n" + "=" * 60)
        print("  Full pipeline complete!")
        print("=" * 60)
    elif args.seed:
        from rule_seeder import seed_all_rules
        from generate_manifests import generate_manifests
        seed_all_rules(project_root=project_root)
        print("\nRegenerating version manifests...")
        generate_manifests(project_root=project_root)
    elif args.benchmark:
        from benchmark import benchmark_rules
        benchmark_rules(project_root=project_root)
    elif args.psalm_validate:
        from psalm_validator import validate_with_psalm
        validate_with_psalm(project_root=project_root)
    elif args.compile_skill:
        from build_semgrep_skill import build_skill
        build_skill(project_root=project_root)
    elif args.status:
        from pipeline_state import load_state, summary as state_summary
        state = load_state()
        counts = state_summary(state)
        print("Pipeline Progress:")
        print(f"  Total SAs tracked: {counts.get('total', 0)}")
        for stage in ["pending", "scraped", "diff_extracted", "rules_generated", "validated", "deduped", "published"]:
            c = counts.get(stage, 0)
            if c > 0:
                bar = "█" * (c // 2) if c > 1 else "▎"
                print(f"  {stage:20s} {c:>4d} {bar}")
        last_run = state.get("metadata", {}).get("last_run", "never")
        print(f"\nLast pipeline run: {last_run}")


if __name__ == "__main__":
    main()
