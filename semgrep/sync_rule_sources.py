"""
sync_rule_sources.py — Sync taint-mode rules with patterns_library.py.

Semgrep rules are fully self-contained YAML — there is no import/include.
This means pattern-sources and pattern-sanitizers in each rule file drift
over time as new sources and sanitizers are added to patterns_library.py.

This script is the authoritative sync mechanism:
  1. Reads all taint-mode rules in rules/
  2. Replaces their pattern-sources with the canonical set from patterns_library.py
     (mapped by the rule's dup_class to the appropriate composite source group)
  3. Replaces their pattern-sanitizers with the canonical set for the rule's category
  4. Preserves pattern-sinks — those are rule-specific and must NOT be overwritten
  5. Writes updated rules back to disk

Usage (standalone):
    python3 semgrep/sync_rule_sources.py

Usage (via pipeline):
    python3 semgrep_pipeline.py --sync-sources

Run this after:
  - Adding new Drupal APIs to patterns_library.py
  - Discovering a new input vector from an SA
  - Adding new sanitizer functions
"""

import os
import yaml
import sys

# Ensure patterns_library is importable when run from project root
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from patterns_library import (
    # Source composites — mapped by rule category/type
    SOURCES_STANDARD,
    SOURCES_EXTENDED,
    SOURCES_FULL,
    SOURCES_SQL_INJECTION,
    SOURCES_DESERIALIZE,
    SOURCES_XSS,
    SOURCES_PATH,
    SOURCES_D7,
    SOURCES_D7_SUPERGLOBALS,
    # Sanitizer composites
    SANITIZERS_XSS_FULL,
    SANITIZERS_SQL_FULL,
    SANITIZERS_PATH,
    SANITIZERS_REDIRECT,
    SANITIZERS_ACCESS_CHECK,
    taint_source_block,
    taint_sanitizer_list,
)

RULES_DIR = "rules"

# ============================================================================
# Mapping: dup_class → canonical source group
# Rules with these dup_class values get their sources replaced with the
# corresponding canonical source list.
# ============================================================================
DUP_CLASS_SOURCE_MAP = {
    # XSS rules — include stored sources (entity, DB)
    "xss-twig": SOURCES_XSS,
    "xss-render": SOURCES_XSS,
    "xss-form": SOURCES_XSS,
    "xss-inline-js": SOURCES_XSS,
    "xss-messenger": SOURCES_XSS,
    "xss-markup-create": SOURCES_XSS,
    "xss-safe-markup": SOURCES_XSS,
    "xss-t-placeholder": SOURCES_XSS,
    # SQL injection — request + form + route (not stored config/entity)
    "sql-injection": SOURCES_SQL_INJECTION,
    # Deserialization — full source set
    "deserialize-unsafe": SOURCES_DESERIALIZE,
    # Path traversal — request + form + route
    "path-traversal": SOURCES_PATH,
    # RCE variants — full source set
    "rce-eval": SOURCES_FULL,
    "rce-call-user-func": SOURCES_FULL,
    "rce-assert": SOURCES_FULL,
    "rce-twig-injection": SOURCES_FULL,
    # SSRF — request + form (not config — config-based SSRF is different)
    "ssrf-direct-http": SOURCES_STANDARD,
    # Access control — standard HTTP sources + route params
    "access-entity": SOURCES_STANDARD,
    "open-redirect": SOURCES_STANDARD,
    "user-id-from-post": SOURCES_STANDARD,
    # Array injection — request sources
    "array-injection": SOURCES_STANDARD,
    # File upload
    "file-upload-destination": SOURCES_PATH,
}

# ============================================================================
# Mapping: dup_class → canonical sanitizer list
# ============================================================================
DUP_CLASS_SANITIZER_MAP = {
    "xss-twig": SANITIZERS_XSS_FULL,
    "xss-render": SANITIZERS_XSS_FULL,
    "xss-form": SANITIZERS_XSS_FULL,
    "xss-inline-js": SANITIZERS_XSS_FULL,
    "xss-messenger": SANITIZERS_XSS_FULL,
    "xss-markup-create": SANITIZERS_XSS_FULL,
    "xss-safe-markup": SANITIZERS_XSS_FULL,
    "xss-t-placeholder": SANITIZERS_XSS_FULL,
    "sql-injection": SANITIZERS_SQL_FULL,
    "path-traversal": SANITIZERS_PATH,
    "open-redirect": SANITIZERS_REDIRECT,
    "access-entity": SANITIZERS_ACCESS_CHECK,
    "file-upload-destination": SANITIZERS_PATH,
}

# dup_classes that should NOT be auto-synced (their sources are intentionally custom)
SKIP_DUP_CLASSES = {
    # These rules don't use taint mode or have purpose-built patterns
    "access-csrf", "access-route", "access-entity-query", "access-checker-bug",
    "access-storage-scheme", "access-generic-hook", "access-role",
    "session-fixation", "ip-trust", "ip-header-trust",
    "misconfiguration-trusted-host", "misconfiguration-error-display",
    "misconfiguration-hash-salt", "misconfiguration-php-in-files",
    "misconfiguration-update-php", "misconfiguration-twig-debug",
    "cache-context-leak", "log-injection",
    "rce-preg-replace",  # Pattern match, not taint
    "ssrf-ssl-bypass", "ssrf-xxe",  # Pattern match
    "file-upload-validation", "file-upload-mime",  # Pattern match
    "crypto-weak-hash", "crypto-weak-token", "crypto-timing",  # Pattern match
    "info-env", "info-exception",  # Pattern match
}


def _load_rule_file(filepath: str):
    with open(filepath, "r") as f:
        return yaml.safe_load(f)


def _write_rule_file(filepath: str, data: dict):
    with open(filepath, "w") as f:
        yaml.dump(data, f, default_flow_style=False, allow_unicode=True,
                  sort_keys=False, width=120)


def _build_sources_block(source_list: list) -> list:
    """Build the pattern-sources block as a YAML-serializable list."""
    return [taint_source_block(source_list)]


def _build_sanitizers_block(sanitizer_list: list) -> list:
    """Build the pattern-sanitizers block as a YAML-serializable list."""
    return taint_sanitizer_list(sanitizer_list)


def sync_rule_sources(project_root: str = None, dry_run: bool = False) -> dict:
    """
    Walk all rule files, sync taint-mode rules with canonical sources/sanitizers.
    Returns a summary dict with counts.
    """
    if project_root:
        os.chdir(project_root)

    rules_dir = os.path.join(project_root or ".", RULES_DIR)
    if not os.path.exists(rules_dir):
        print(f"No {RULES_DIR}/ directory found.")
        return {}

    synced = 0
    skipped_mode = 0
    skipped_class = 0
    skipped_no_map = 0
    errors = 0
    updated_files = []

    for root, dirs, files in os.walk(rules_dir):
        for filename in sorted(files):
            if not filename.endswith(".yaml") or filename.startswith("drupal-security"):
                continue

            filepath = os.path.join(root, filename)
            relpath = os.path.relpath(filepath, project_root or ".")

            try:
                data = _load_rule_file(filepath)
            except Exception as e:
                print(f"  ERROR reading {relpath}: {e}")
                errors += 1
                continue

            if not data or "rules" not in data:
                continue

            file_changed = False

            for rule in data["rules"]:
                # Only sync taint-mode rules
                if rule.get("mode") != "taint":
                    skipped_mode += 1
                    continue

                dup_class = rule.get("metadata", {}).get("dup_class", "")

                # Skip intentionally custom rules
                if dup_class in SKIP_DUP_CLASSES:
                    skipped_class += 1
                    continue

                # Look up canonical source group
                source_list = DUP_CLASS_SOURCE_MAP.get(dup_class)
                if not source_list:
                    print(f"  WARN: no source map for dup_class '{dup_class}' in {relpath}")
                    skipped_no_map += 1
                    continue

                # Preserve existing sinks — only replace sources and sanitizers
                old_sources = rule.get("pattern-sources", [])
                new_sources = _build_sources_block(source_list)

                # Only update if sources changed
                sources_changed = (old_sources != new_sources)
                if sources_changed:
                    rule["pattern-sources"] = new_sources

                # Sync sanitizers if mapping exists
                sanitizer_list = DUP_CLASS_SANITIZER_MAP.get(dup_class)
                sanitizers_changed = False
                if sanitizer_list:
                    old_sanitizers = rule.get("pattern-sanitizers", [])
                    new_sanitizers = _build_sanitizers_block(sanitizer_list)
                    if old_sanitizers != new_sanitizers:
                        rule["pattern-sanitizers"] = new_sanitizers
                        sanitizers_changed = True

                if sources_changed or sanitizers_changed:
                    file_changed = True
                    change_desc = []
                    if sources_changed:
                        change_desc.append(f"sources ({len(old_sources)}→{len(new_sources)} blocks)")
                    if sanitizers_changed:
                        change_desc.append("sanitizers")
                    print(f"  {'(dry-run) ' if dry_run else ''}SYNC {relpath}: updated {', '.join(change_desc)}")
                    synced += 1
                    updated_files.append(relpath)
                else:
                    print(f"  OK (no change): {relpath}")

            if file_changed and not dry_run:
                try:
                    _write_rule_file(filepath, data)
                except Exception as e:
                    print(f"  ERROR writing {relpath}: {e}")
                    errors += 1

    summary = {
        "synced": synced,
        "skipped_non_taint": skipped_mode,
        "skipped_custom_class": skipped_class,
        "skipped_no_map": skipped_no_map,
        "errors": errors,
        "updated_files": updated_files,
    }

    print(f"\nSync complete:")
    print(f"  Rules synced:        {synced}")
    print(f"  Non-taint skipped:   {skipped_mode}")
    print(f"  Custom class skip:   {skipped_class}")
    print(f"  No map (warned):     {skipped_no_map}")
    print(f"  Errors:              {errors}")
    if dry_run:
        print("  (dry-run: no files written)")

    return summary


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Sync rule sources from patterns_library.py")
    parser.add_argument("--dry-run", action="store_true", help="Show changes without writing")
    parser.add_argument("--project-root", default=os.path.dirname(os.path.dirname(__file__)),
                        help="Path to project root")
    args = parser.parse_args()
    sync_rule_sources(project_root=args.project_root, dry_run=args.dry_run)
