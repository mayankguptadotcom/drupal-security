"""
llm_rule_generator.py — Prepare SA diffs for Semgrep rule generation.

Reads advisories + diffs from pipeline.db (SQLite) and writes a prompt
file (semgrep_prompt.md) containing all diffs and instructions. Feed this
file to any LLM of your choice — Claude, GPT-4o, Gemini, Llama, Mistral,
or any other model — then pass the LLM's output to:

    python3 semgrep_pipeline.py --apply-rules <llm_output.md>

which parses the ```yaml blocks and saves rules into rules/, merging SA
URLs into existing canonical rules when the vulnerability class matches.

Workflow:
    1.  python3 semgrep_pipeline.py --generate
        → writes semgrep_prompt.md with all unprocessed SA diffs

    2.  Feed semgrep_prompt.md to your preferred LLM and save its response
        to a file (e.g. llm_output.md)

    3.  python3 semgrep_pipeline.py --apply-rules llm_output.md
        → parses ```yaml blocks, saves rules, updates manifests

When a generated rule matches an existing canonical rule's vulnerability
class (dup_class) with overlapping Drupal versions, the SA URL is merged
into the existing rule's source_sa_urls metadata instead of creating a
new file.
"""

import os
import re
import sqlite3

import yaml

DB_FILE = "pipeline.db"
DIFFS_DIR = "diffs"
RULES_DIR = "rules"
PROMPT_FILE = "semgrep_prompt.md"

# Max diff characters written per SA in the prompt (keeps prompt manageable)
MAX_DIFF_CHARS = 12_000


CATEGORY_FROM_CWE = {
    "CWE-89": "injection", "CWE-79": "xss", "CWE-78": "injection",
    "CWE-502": "injection-deserialization", "CWE-352": "access-control",
    "CWE-862": "access-control", "CWE-863": "access-control",
    "CWE-200": "info-disclosure", "CWE-327": "cryptography",
    "CWE-330": "cryptography", "CWE-916": "cryptography",
    "CWE-601": "access-control", "CWE-918": "ssrf",
    "CWE-22": "path-traversal", "CWE-117": "logging", "CWE-611": "injection",
}


# ============================================================================
# Shared helpers
# ============================================================================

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


def _extract_yaml_blocks(text: str) -> list:
    """
    Extract all ```yaml ... ``` fenced blocks from LLM output and parse as YAML.
    Returns list of parsed rule dicts (entries from under the top-level 'rules:' key).
    """
    rules = []
    pattern = re.compile(r"```(?:yaml|yml)\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
    for match in pattern.finditer(text):
        yaml_text = match.group(1).strip()
        try:
            data = yaml.safe_load(yaml_text)
            if isinstance(data, dict) and "rules" in data:
                for rule in data["rules"]:
                    if isinstance(rule, dict):
                        rules.append(rule)
            elif isinstance(data, dict) and "id" in data:
                # LLM sometimes outputs the rule dict without the top-level 'rules:' key
                rules.append(data)
        except yaml.YAMLError as e:
            print(f"    WARN: Could not parse YAML block: {e}")
    return rules


def save_rule(rule: dict, sa_id: str, url: str, project_root: str = None, existing_by_class: dict = None):
    """Save a rule, merging SA URL into existing canonical rule if one exists."""
    if "metadata" not in rule:
        rule["metadata"] = {}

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


# ============================================================================
# Pipeline stages
# ============================================================================

def generate_rules(project_root=None):
    """
    Stage: --generate

    Reads all SAs with extracted diffs from pipeline.db and writes
    semgrep_prompt.md. That file is the input for any LLM of your choice.
    After getting the LLM response, run --apply-rules to save the rules.
    """
    if project_root:
        os.chdir(project_root)

    conn = _get_db()
    rows = conn.execute(
        "SELECT * FROM advisories WHERE diff_status = 'extracted'"
    ).fetchall()
    conn.close()

    if not rows:
        print("No advisories with extracted diffs. Run --extract-diffs first.")
        return

    to_process = []
    for row in rows:
        sa_id = row["sa_id"]
        diff_path = os.path.join(DIFFS_DIR, f"{sa_id}.diff")
        if os.path.exists(diff_path):
            to_process.append((dict(row), diff_path))

    if not to_process:
        print("No diffs found on disk. Run --extract-diffs first.")
        return

    # Load system prompt preamble from semgrep_prompt.md if it pre-exists
    # (the file itself is what we're about to write, so load context from README)
    readme_path = os.path.join(project_root or ".", "semgrep_prompt.md")
    preamble_note = ""
    if os.path.exists(readme_path):
        # Only pull the instruction header, not previous diff content
        with open(readme_path, "r") as f:
            content = f.read()
        # Keep only lines before the first '---' separator (instructions block)
        header_end = content.find("\n---\n")
        if header_end > 0:
            preamble_note = content[:header_end].strip() + "\n\n"

    prompt_path = os.path.join(project_root or ".", PROMPT_FILE)
    with open(prompt_path, "w") as f:
        if preamble_note:
            f.write(preamble_note + "\n")
        else:
            f.write("# Drupal Security Advisories — Semgrep Rule Generation\n\n")
            f.write("You are an expert Drupal PHP security analyst and Semgrep rule author.\n")
            f.write("For each advisory diff below, generate one or more Semgrep YAML rules.\n\n")
            f.write("Rules must:\n")
            f.write("- Use GENERIC names (not SA-specific) — multiple SAs of the same class → one rule\n")
            f.write("- Use `source_sa_urls` list in metadata (not `source_sa_url`)\n")
            f.write("- Set `dup_class` in metadata to a short kebab-case vulnerability class identifier\n")
            f.write("- Output each rule inside a ```yaml ... ``` fenced block\n\n")
            f.write("See semgrep_prompt.md for the full style guide and pattern library.\n\n")

        f.write(f"<!-- {len(to_process)} advisories follow -->\n\n")

    print(f"Writing {len(to_process)} SA diffs to {PROMPT_FILE}...")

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

        diff_out = diff_text[:MAX_DIFF_CHARS]
        if len(diff_text) > MAX_DIFF_CHARS:
            diff_out += f"\n\n[Diff truncated at {MAX_DIFF_CHARS} chars — {len(diff_text)} total]"

        print(f"  [{sa_id}] {project} — {vuln_type}")

        with open(prompt_path, "a") as f:
            f.write(f"---\n\n## {sa_id}: {project}\n")
            f.write(f"- **Severity**: {severity}\n")
            f.write(f"- **Type**: {vuln_type}\n")
            f.write(f"- **URL**: {url}\n\n")
            f.write(f"```diff\n{diff_out}\n```\n\n")

    print(f"\nPrompt written to: {PROMPT_FILE}")
    print(f"Next steps:")
    print(f"  1. Feed {PROMPT_FILE} to your preferred LLM (Claude, GPT-4o, Gemini, Llama, ...)")
    print(f"  2. Save the LLM response to a file, e.g. llm_output.md")
    print(f"  3. Run: python3 semgrep_pipeline.py --apply-rules llm_output.md")


def apply_rules(output_file: str, project_root=None):
    """
    Stage: --apply-rules <file>

    Reads a file containing LLM output (any format — markdown, plain text),
    extracts all ```yaml ... ``` fenced blocks, validates their structure,
    and saves them as Semgrep rule files. Merges SA URLs into existing
    canonical rules when dup_class matches.
    """
    if project_root:
        os.chdir(project_root)

    if not os.path.exists(output_file):
        print(f"File not found: {output_file}")
        return

    with open(output_file, "r") as f:
        text = f.read()

    rules = _extract_yaml_blocks(text)
    if not rules:
        print(f"No ```yaml blocks found in {output_file}.")
        print("Make sure your LLM wraps each rule in a ```yaml ... ``` fenced block.")
        return

    print(f"Found {len(rules)} rule(s) in {output_file}")

    rules_dir = os.path.join(project_root or ".", RULES_DIR)
    existing_by_class = _load_existing_rules(rules_dir)
    total_existing = sum(len(v) for v in existing_by_class.values())
    print(f"Loaded {total_existing} existing canonical rules for merge detection.")

    saved_count = 0
    merged_count = 0
    skipped_count = 0

    for rule in rules:
        if not _validate_rule_structure(rule):
            print(f"  SKIP: invalid structure — {rule.get('id', '(no id)')}")
            skipped_count += 1
            continue

        # Extract SA URL from rule metadata if present (for merge tracking)
        urls = rule.get("metadata", {}).get("source_sa_urls", [])
        if isinstance(urls, str):
            urls = [urls]
        url = urls[0] if urls else ""

        result = save_rule(rule, sa_id="llm", url=url,
                           project_root=project_root,
                           existing_by_class=existing_by_class)
        if result:
            # Check if it was a merge (file already existed)
            if any(r["filepath"] == result for v in existing_by_class.values() for r in v):
                merged_count += 1
            else:
                saved_count += 1
                dup_class = rule.get("metadata", {}).get("dup_class", "")
                if dup_class:
                    if dup_class not in existing_by_class:
                        existing_by_class[dup_class] = []
                    existing_by_class[dup_class].append({"rule": rule, "filepath": result})

    print(f"\nApply complete:")
    print(f"  New rules saved:      {saved_count}")
    print(f"  Existing rules merged: {merged_count}")
    print(f"  Skipped (invalid):    {skipped_count}")
    if saved_count + merged_count > 0:
        print(f"\nRun --sync-sources then --validate to check and sync the new rules.")
