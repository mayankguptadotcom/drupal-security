"""
llm_rule_generator.py — Prepare SA diffs for Semgrep rule generation.

Reads advisories + diffs from pipeline.db (SQLite), writes each diff to
semgrep_prompt.md for the assistant to analyze and generate rules directly.

No external LLM APIs — the assistant reads the diffs and outputs Semgrep
YAML rules inline using its own capabilities.

When a generated rule matches an existing canonical rule's vulnerability
class (dup_class) with overlapping Drupal versions, the SA URL is merged
into the existing rule's source_sa_urls metadata instead of creating a
new file.
"""

import os, sys, json, re, sqlite3
import yaml

DB_FILE = "pipeline.db"
DIFFS_DIR = "diffs"
RULES_DIR = "rules"
PROMPT_FILE = "semgrep_prompt.md"


CATEGORY_FROM_CWE = {
    "CWE-89": "injection", "CWE-79": "xss", "CWE-78": "injection",
    "CWE-502": "injection-deserialization", "CWE-352": "access-control",
    "CWE-862": "access-control", "CWE-863": "access-control",
    "CWE-200": "info-disclosure", "CWE-327": "cryptography",
    "CWE-330": "cryptography", "CWE-916": "cryptography",
    "CWE-601": "access-control", "CWE-918": "ssrf",
    "CWE-22": "path-traversal", "CWE-117": "logging", "CWE-611": "injection",
}


def _get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def _category_from_cwe(cwe: str) -> str:
    return CATEGORY_FROM_CWE.get(cwe, "misconfiguration")


def _load_existing_rules(rules_dir: str) -> dict:
    """Load all existing rules indexed by dup_class."""
    by_class = {}
    for root, dirs, files in os.walk(rules_dir):
        for filename in files:
            if not filename.endswith(".yaml") or filename.startswith("."):
                continue
            if filename.startswith("drupal-security"):
                continue
            filepath = os.path.join(root, filename)
            try:
                with open(filepath, "r") as f:
                    data = yaml.safe_load(f)
                if data and isinstance(data, dict) and "rules" in data:
                    for rule in data["rules"]:
                        dup_class = rule.get("metadata", {}).get("dup_class", "")
                        if dup_class:
                            if dup_class not in by_class:
                                by_class[dup_class] = []
                            by_class[dup_class].append({"rule": rule, "filepath": filepath})
            except Exception:
                pass
    return by_class


def _find_canonical_rule(new_rule: dict, existing_by_class: dict) -> dict | None:
    """Check if a canonical rule already exists for this vulnerability class."""
    new_class = new_rule.get("metadata", {}).get("dup_class", "")
    if not new_class or new_class not in existing_by_class:
        return None

    new_versions = set(new_rule.get("metadata", {}).get("drupal_versions", []))
    for entry in existing_by_class[new_class]:
        existing = entry["rule"]
        existing_versions = set(existing.get("metadata", {}).get("drupal_versions", []))
        # If versions overlap or either is empty, it's a match
        if not new_versions or not existing_versions or new_versions & existing_versions:
            return entry
    return None


def _validate_rule_structure(rule: dict) -> bool:
    required = ["id", "message", "severity", "languages"]
    for field in required:
        if not rule.get(field):
            print(f"    Rule missing required field: {field}")
            return False
    if rule["severity"] not in {"ERROR", "WARNING", "INFO"}:
        print(f"    Invalid severity: {rule['severity']}")
        return False
    return True


def save_rule(rule: dict, sa_id: str, url: str, project_root: str = None, existing_by_class: dict = None):
    """Save a rule, merging SA URL into existing canonical rule if one exists."""
    if "metadata" not in rule:
        rule["metadata"] = {}

    # Check if a canonical rule already exists
    if existing_by_class:
        match = _find_canonical_rule(rule, existing_by_class)
        if match:
            existing_rule = match["rule"]
            existing_fp = match["filepath"]
            existing_urls = existing_rule.get("metadata", {}).get("source_sa_urls", [])
            if isinstance(existing_urls, str):
                existing_urls = [existing_urls]
            if url and url not in existing_urls:
                existing_urls.append(url)
                existing_rule["metadata"]["source_sa_urls"] = sorted(set(existing_urls))
                existing_rule["metadata"].pop("source_sa_url", None)
                # Write back the updated file
                with open(existing_fp, "r") as f:
                    data = yaml.safe_load(f)
                with open(existing_fp, "w") as f:
                    yaml.dump(data, f, default_flow_style=False, allow_unicode=True)
                print(f"    -> merged SA URL into {existing_fp}")
                return existing_fp

    # No existing canonical rule — create a new one
    if url:
        rule["metadata"]["source_sa_urls"] = [url]
    rule["metadata"].pop("source_sa_url", None)
    if "drupal_versions" not in rule["metadata"]:
        rule["metadata"]["drupal_versions"] = ["D8", "D9", "D10", "D11"]

    cwe = rule.get("metadata", {}).get("cwe", "")
    category = _category_from_cwe(cwe)
    slug = rule.get("id", "unknown").replace("drupal.", "").replace(".", "-")
    filename = f"{slug}.yaml"
    filepath = os.path.join(project_root or ".", RULES_DIR, category, filename)
    os.makedirs(os.path.dirname(filepath), exist_ok=True)

    if os.path.exists(filepath):
        base, ext = os.path.splitext(filename)
        filepath = os.path.join(project_root or ".", RULES_DIR, category, f"{base}-{sa_id}{ext}")

    with open(filepath, "w") as f:
        yaml.dump({"rules": [rule]}, f, default_flow_style=False, allow_unicode=True)

    print(f"    -> {filepath}")
    return filepath


def generate_rules(project_root=None):
    if project_root:
        os.chdir(project_root)

    conn = _get_db()
    rows = conn.execute(
        "SELECT * FROM advisories WHERE diff_status = 'extracted'"
    ).fetchall()

    if not rows:
        print("No advisories with extracted diffs. Run --extract-diffs first.")
        conn.close()
        return

    to_process = []
    for row in rows:
        sa_id = row["sa_id"]
        diff_path = os.path.join(DIFFS_DIR, f"{sa_id}.diff")
        if os.path.exists(diff_path):
            to_process.append((dict(row), diff_path))

    if not to_process:
        print("No diffs found. Run --extract-diffs first.")
        conn.close()
        return

    # Load existing canonical rules for merge detection
    rules_dir = os.path.join(project_root or ".", RULES_DIR)
    existing_by_class = _load_existing_rules(rules_dir)
    total_existing = sum(len(v) for v in existing_by_class.values())
    print(f"Loaded {total_existing} existing canonical rules across {len(existing_by_class)} vulnerability classes.")

    prompt_path = os.path.join(project_root or ".", PROMPT_FILE)
    with open(prompt_path, "w") as f:
        f.write("# Drupal SA Diffs — Ready for Rule Generation\n\n")
        f.write("The assistant reads each diff below, analyzes the vulnerability pattern,\n")
        f.write("and generates Semgrep YAML rules directly.\n\n")
        f.write("**IMPORTANT**: Rules must use GENERIC names (not SA-specific). ")
        f.write("Multiple SAs revealing the same vulnerability pattern should map to one canonical rule.\n")
        f.write("Use `source_sa_urls` (list) in metadata, not `source_sa_url`.\n\n")

    print(f"Writing {len(to_process)} diff prompts to {PROMPT_FILE}...")

    for sa, diff_path in to_process:
        sa_id = sa["sa_id"]
        project = sa.get("project_machine_name", "unknown")
        severity = sa.get("severity", "Unknown")
        vuln_type = sa.get("vuln_type", "Unknown")
        url = sa.get("url", "")

        with open(diff_path, "r") as f:
            diff_text = f.read()

        if not diff_text.strip():
            continue

        print(f"  [{sa_id}] {project} — {vuln_type}")

        with open(prompt_path, "a") as f:
            f.write(f"---\n\n")
            f.write(f"## {sa_id}: {project}\n")
            f.write(f"- Severity: {severity}\n")
            f.write(f"- Type: {vuln_type}\n")
            f.write(f"- URL: {url}\n\n")
            f.write(f"```diff\n{diff_text[:20000]}\n```\n\n")

    conn.close()
    print(f"\nPrompts written to {PROMPT_FILE}")
    print("Ask the assistant to generate rules from these diffs.")
