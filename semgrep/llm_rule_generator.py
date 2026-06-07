"""
llm_rule_generator.py — Generate Semgrep rules from SA diffs via LLM API.

Reads advisories + diffs from pipeline.db (SQLite). When an LLM API key
is present, calls the API to generate Semgrep YAML rules automatically.
Without an API key, falls back to writing semgrep_prompt.md for manual review.

API key priority:
  1. ANTHROPIC_API_KEY → Claude claude-sonnet-4-5 (recommended)
  2. OPENAI_API_KEY    → gpt-4o

When a generated rule matches an existing canonical rule's vulnerability
class (dup_class) with overlapping Drupal versions, the SA URL is merged
into the existing rule's source_sa_urls metadata instead of creating a
new file.
"""

import os
import sys
import json
import re
import sqlite3
import time
import textwrap

import yaml

DB_FILE = "pipeline.db"
DIFFS_DIR = "diffs"
RULES_DIR = "rules"
PROMPT_FILE = "semgrep_prompt.md"

# Max diff characters to send per API call (leaves headroom for system prompt + response)
MAX_DIFF_CHARS = 12_000

# Retry settings for rate-limit errors
MAX_RETRIES = 4
RETRY_BASE_SECONDS = 10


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
# LLM API helpers
# ============================================================================

def _load_system_prompt(project_root: str) -> str:
    """Load the system prompt from semgrep_prompt.md."""
    prompt_path = os.path.join(project_root, "semgrep_prompt.md")
    if os.path.exists(prompt_path):
        with open(prompt_path, "r") as f:
            return f.read()
    return "You are an expert Semgrep rule writer for Drupal PHP security. Generate Semgrep YAML rules."


def _call_anthropic(system: str, user: str) -> str:
    """Call Anthropic Claude API. Returns raw text response."""
    try:
        import anthropic
    except ImportError:
        raise RuntimeError("anthropic package not installed. Run: pip install anthropic")

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    client = anthropic.Anthropic(api_key=api_key)

    for attempt in range(MAX_RETRIES):
        try:
            response = client.messages.create(
                model="claude-sonnet-4-5",
                max_tokens=4096,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
            return response.content[0].text
        except Exception as e:
            err = str(e).lower()
            if "rate_limit" in err or "overloaded" in err or "529" in err:
                wait = RETRY_BASE_SECONDS * (2 ** attempt)
                print(f"    Rate limit / overload — retrying in {wait}s (attempt {attempt+1}/{MAX_RETRIES})")
                time.sleep(wait)
            else:
                raise
    raise RuntimeError(f"Anthropic API failed after {MAX_RETRIES} retries")


def _call_openai(system: str, user: str) -> str:
    """Call OpenAI GPT-4o API. Returns raw text response."""
    try:
        import openai
    except ImportError:
        raise RuntimeError("openai package not installed. Run: pip install openai")

    api_key = os.environ.get("OPENAI_API_KEY")
    client = openai.OpenAI(api_key=api_key)

    for attempt in range(MAX_RETRIES):
        try:
            response = client.chat.completions.create(
                model="gpt-4o",
                max_tokens=4096,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            )
            return response.choices[0].message.content
        except Exception as e:
            err = str(e).lower()
            if "rate_limit" in err or "429" in err:
                wait = RETRY_BASE_SECONDS * (2 ** attempt)
                print(f"    Rate limit — retrying in {wait}s (attempt {attempt+1}/{MAX_RETRIES})")
                time.sleep(wait)
            else:
                raise
    raise RuntimeError(f"OpenAI API failed after {MAX_RETRIES} retries")


def _call_llm(system: str, user: str) -> str | None:
    """
    Call whichever LLM API is configured.
    Returns None if no API key is available (signals fallback to manual mode).
    """
    if os.environ.get("ANTHROPIC_API_KEY"):
        return _call_anthropic(system, user)
    if os.environ.get("OPENAI_API_KEY"):
        return _call_openai(system, user)
    return None  # No API key — caller should fall back to manual prompt


def _extract_yaml_blocks(text: str) -> list[dict]:
    """
    Extract all ```yaml ... ``` fenced blocks from LLM response and parse as YAML.
    Returns list of parsed rule dicts (the inner dict under 'rules:').
    """
    rules = []
    # Match fenced yaml blocks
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
                # LLM sometimes outputs the rule dict directly without the top-level 'rules:' key
                rules.append(data)
        except yaml.YAMLError as e:
            print(f"    WARN: Could not parse YAML block: {e}")
    return rules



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

    # Load system prompt
    system_prompt = _load_system_prompt(project_root or ".")

    # Check if LLM API is available
    has_api = bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("OPENAI_API_KEY"))
    api_name = "Claude" if os.environ.get("ANTHROPIC_API_KEY") else ("GPT-4o" if os.environ.get("OPENAI_API_KEY") else None)

    if has_api:
        print(f"LLM API available ({api_name}) — generating rules automatically for {len(to_process)} diffs...")
    else:
        print(f"No LLM API key found — falling back to manual prompt mode.")
        print("Set ANTHROPIC_API_KEY or OPENAI_API_KEY to enable automatic generation.\n")

    # Always write the prompt file for auditability
    prompt_path = os.path.join(project_root or ".", PROMPT_FILE)
    with open(prompt_path, "w") as f:
        f.write("# Drupal SA Diffs — Semgrep Rule Generation\n\n")
        if has_api:
            f.write(f"Generated automatically via {api_name} API.\n")
            f.write("This file is an audit log of what was submitted to the LLM.\n\n")
        else:
            f.write("The assistant reads each diff below, analyzes the vulnerability pattern,\n")
            f.write("and generates Semgrep YAML rules directly.\n\n")
            f.write("**IMPORTANT**: Rules must use GENERIC names (not SA-specific). ")
            f.write("Multiple SAs revealing the same vulnerability pattern should map to one canonical rule.\n")
            f.write("Use `source_sa_urls` (list) in metadata, not `source_sa_url`.\n\n")

    generated = 0
    merged = 0
    errors = 0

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

        diff_truncated = diff_text[:MAX_DIFF_CHARS]
        if len(diff_text) > MAX_DIFF_CHARS:
            diff_truncated += f"\n\n[Diff truncated at {MAX_DIFF_CHARS} chars — {len(diff_text)} total]"

        print(f"  [{sa_id}] {project} — {vuln_type}")

        # Write to prompt file (audit log)
        with open(prompt_path, "a") as f:
            f.write(f"---\n\n## {sa_id}: {project}\n")
            f.write(f"- Severity: {severity}\n- Type: {vuln_type}\n- URL: {url}\n\n")
            f.write(f"```diff\n{diff_truncated}\n```\n\n")

        if not has_api:
            continue

        # Build per-diff user prompt
        user_prompt = textwrap.dedent(f"""
            Analyze this Drupal security advisory patch and generate Semgrep rule(s).

            Advisory: {sa_id}
            Project: {project}
            Vulnerability type: {vuln_type}
            Severity: {severity}
            SA URL: {url}

            ```diff
            {diff_truncated}
            ```

            Output ONLY valid Semgrep YAML inside a ```yaml ... ``` fenced block.
            Do not include any explanation outside the YAML block.
        """).strip()

        try:
            response = _call_llm(system_prompt, user_prompt)
            rules = _extract_yaml_blocks(response)
            if not rules:
                print(f"    WARN: No YAML blocks found in LLM response for {sa_id}")
                errors += 1
                continue

            for rule in rules:
                if not _validate_rule_structure(rule):
                    print(f"    WARN: Invalid rule structure for {sa_id} — skipping")
                    errors += 1
                    continue

                saved = save_rule(rule, sa_id, url,
                                  project_root=project_root,
                                  existing_by_class=existing_by_class)
                if saved:
                    # Track merged vs new
                    if any(r["filepath"] == saved for v in existing_by_class.values() for r in v):
                        merged += 1
                    else:
                        generated += 1
                        # Add newly generated rule to index so subsequent diffs can merge into it
                        dup_class = rule.get("metadata", {}).get("dup_class", "")
                        if dup_class:
                            if dup_class not in existing_by_class:
                                existing_by_class[dup_class] = []
                            existing_by_class[dup_class].append({"rule": rule, "filepath": saved})

            # Mark as rules_generated in DB
            conn.execute(
                "UPDATE advisories SET rules_generated = 1, rule_gen_status = 'generated' WHERE sa_id = ?",
                (sa_id,)
            )
            conn.commit()

        except Exception as e:
            print(f"    ERROR processing {sa_id}: {e}")
            errors += 1
            continue

    conn.close()

    if has_api:
        print(f"\nGeneration complete:")
        print(f"  New rules created: {generated}")
        print(f"  Existing rules merged: {merged}")
        print(f"  Errors: {errors}")
    else:
        print(f"\nPrompts written to {PROMPT_FILE}")
        print("Set ANTHROPIC_API_KEY or OPENAI_API_KEY and re-run --generate for automatic mode.")
