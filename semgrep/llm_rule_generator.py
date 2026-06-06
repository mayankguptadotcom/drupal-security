"""
llm_rule_generator.py — Generate Semgrep YAML rules from SA diffs using LLM.

Reads advisories + diffs from pipeline.db (SQLite), feeds each diff to Gemini
or generates keyless prompts for manual LLM copy-paste. Writes generated rules
to rules/ subdirectories.

Dual-mode: Gemini API if GEMINI_API_KEY is set, otherwise generates a
semgrep_prompt.md file for manual copy-paste to any LLM.
"""

import os, sys, json, re, sqlite3
import yaml

DB_FILE = "pipeline.db"
DIFFS_DIR = "diffs"
RULES_DIR = "rules"
PROMPT_FILE = "semgrep_prompt.md"

MODEL_NAME = "gemini-1.5-flash"

SYSTEM_PROMPT = """You are a Drupal security expert and Semgrep rule author specializing in PHP static analysis.

Your task: analyze a git diff that shows the fix for a known CVE in a Drupal module, and generate one or more Semgrep YAML rules that detect the vulnerable pattern.

## Rule Format
Generate a YAML list of rules. Each rule MUST have:

- **id**: `drupal.{category}.{descriptive-slug}` — e.g., `drupal.xss.unsanitized-render-output`
- **message**: >- Clear description of the vulnerability AND how to fix it
- **severity**: ERROR (confirmed vuln), WARNING (likely vuln), or INFO (defense-in-depth)
- **languages**: [php] for PHP code, [yaml] for routing/permission files, [generic] for Twig templates
- **metadata**:
    - category: security
    - cwe: "CWE-..." (look up the correct CWE)
    - owasp: "A01:2025 - Broken Access Control" (or appropriate category)
    - source_sa_url: URL of the SA advisory
    - confidence: HIGH
- **mode**: Either `mode: taint` with pattern-sources/pattern-sinks for data-flow, or `patterns:` for simple matches.

## Drupal-Specific Context
- User input comes from: $request->query->get(), $stack->getCurrentRequest()->query->get(), $form_state->getValue(), $config->get()
- No $_GET/$_POST superglobals — DrupalPractice bans them
- XSS sinks: #markup, #options, Twig |raw, inline <script> tags
- SQL injection sinks: DBTNG where()/orderBy() with concatenation, db_query() with concatenation
- Access control: routes missing _permission, EntityQuery missing accessCheck(), role checks instead of permissions
- Use taint mode for SQL injection, XSS, and deserialization vulnerabilities

## Output Format
Return ONLY a YAML list of rules. No markdown, no explanation — just valid YAML.
Example:
```yaml
- id: drupal.xss.unsanitized-render-output
  message: >-
    Untrusted data reaches render output without sanitization. Use Html::escape() or Xss::filter().
  severity: ERROR
  languages: [php]
  metadata:
    category: security
    cwe: "CWE-79"
    owasp: "A05:2025 - Injection"
    source_sa_url: "https://www.drupal.org/sa-contrib-2026-042"
    confidence: HIGH
  mode: taint
  pattern-sources:
    - patterns:
        - pattern-either:
            - pattern: $REQUEST->query->get(...)
            - pattern: $FORM_STATE->getValue(...)
  pattern-sinks:
    - patterns:
        - pattern-either:
            - pattern: "[..., '#markup' => $DATA, ...]"
  pattern-sanitizers:
    - pattern: Html::escape(...)
```

If the diff doesn't contain a distinct vulnerability pattern (e.g., just version bumps, config changes, or URL updates), return `[]`. Do not generate rules for non-security changes.
"""


def _get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def _category_from_cwe(cwe: str) -> str:
    mapping = {
        "CWE-89": "injection", "CWE-79": "xss", "CWE-78": "injection",
        "CWE-502": "injection-deserialization", "CWE-352": "access-control",
        "CWE-862": "access-control", "CWE-863": "access-control",
        "CWE-200": "info-disclosure", "CWE-327": "cryptography",
        "CWE-330": "cryptography", "CWE-916": "cryptography",
        "CWE-601": "access-control", "CWE-918": "ssrf",
        "CWE-22": "path-traversal", "CWE-117": "logging", "CWE-611": "injection",
    }
    return mapping.get(cwe, "misconfiguration")


def _rule_filename(rule: dict) -> str:
    rule_id = rule.get("id", "unknown")
    slug = rule_id.replace("drupal.", "").replace(".", "-")
    return f"{slug}.yaml"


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


def _extract_yaml_from_response(text: str) -> list:
    text = text.strip()
    fence_match = re.search(r"```(?:yaml)?\s*\n?(.*?)```", text, re.DOTALL)
    if fence_match:
        text = fence_match.group(1).strip()
    lines = text.split("\n")
    cleaned = [l for l in lines if l.strip() not in ("```", "```yaml")]
    text = "\n".join(cleaned)
    try:
        parsed = yaml.safe_load(text)
        if isinstance(parsed, list): return parsed
        if isinstance(parsed, dict) and "id" in parsed: return [parsed]
    except yaml.YAMLError:
        pass
    return []


def _generate_with_gemini(diff_text: str, sa_context: str) -> list:
    import google.generativeai as genai
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        print("  No GEMINI_API_KEY set, skipping.")
        return []
    genai.configure(api_key=api_key)
    model = genai.GenerativeModel(model_name=MODEL_NAME, system_instruction=SYSTEM_PROMPT)
    prompt = f"""Context: {sa_context}

Git diff showing the security fix:
```diff
{diff_text[:20000]}
```
Generate Semgrep YAML rules for the vulnerability patterns in this diff."""
    try:
        response = model.generate_content(prompt)
        return _extract_yaml_from_response(response.text)
    except Exception as e:
        print(f"    Gemini API error: {e}")
        return []


def _generate_keyless_prompt(diff_text: str, sa_context: str, project_root: str) -> list:
    prompt_dir = project_root or "."
    prompt_path = os.path.join(prompt_dir, PROMPT_FILE)
    content = f"""
## SA Context
{sa_context}

---

## Git Diff
```diff
{diff_text[:20000]}
```

---
"""
    with open(prompt_path, "a") as f:
        f.write(content)
    return []


def generate_rules(project_root=None, use_gemini=False):
    if project_root: os.chdir(project_root)

    conn = _get_db()
    rows = conn.execute(
        "SELECT * FROM advisories WHERE diff_status = 'extracted'"
    ).fetchall()

    if not rows:
        print("No advisories with extracted diffs. Run --extract-diffs first.")
        conn.close()
        return

    # Gather SAs that need rule generation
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

    print(f"Generating rules for {len(to_process)} advisories...")

    # Keyless mode: prepare prompt file
    if not use_gemini and not os.environ.get("GEMINI_API_KEY"):
        prompt_path = os.path.join(project_root or ".", PROMPT_FILE)
        with open(prompt_path, "w") as f:
            f.write(f"# Drupal Semgrep Rule Generation Prompts\n")
            f.write(f"# SYSTEM PROMPT (copy ONCE into your LLM):\n")
            f.write(f"{SYSTEM_PROMPT}\n\n")
            f.write(f"# --- Below: individual diff prompts ---\n\n")
        print(f"Keyless mode: writing prompts to {PROMPT_FILE}")
        print(f"  Copy the SYSTEM PROMPT above into your LLM first.")
        print(f"  Then paste each diff below, one at a time.")
        print(f"  Paste the resulting YAML rules back into rules/.\n")

    generated = 0
    for sa, diff_path in to_process:
        sa_id = sa["sa_id"]
        project = sa.get("project_machine_name", "unknown")
        severity = sa.get("severity", "Unknown")
        vuln_type = sa.get("vuln_type", "Unknown")
        url = sa.get("url", "")
        fixed_ver = sa.get("fixed_version", "")

        sa_context = (
            f"SA ID: {sa_id}\n"
            f"Project: {project}\n"
            f"Severity: {severity}\n"
            f"Vulnerability Type: {vuln_type}\n"
            f"Fixed Version: {fixed_ver}\n"
            f"SA URL: {url}"
        )

        with open(diff_path, "r") as f:
            diff_text = f.read()

        if not diff_text.strip():
            continue

        print(f"  [{sa_id}] {project} — {vuln_type}...")
        print(f"    Diff size: {len(diff_text)} chars, {len(diff_text.splitlines())} lines")

        if use_gemini or os.environ.get("GEMINI_API_KEY"):
            rules = _generate_with_gemini(diff_text, sa_context)
        else:
            rules = _generate_keyless_prompt(diff_text, sa_context, project_root)

        if not rules:
            continue

        for rule in rules:
            if not _validate_rule_structure(rule):
                continue

            if "metadata" not in rule:
                rule["metadata"] = {}
            if "source_sa_url" not in rule["metadata"] and url:
                rule["metadata"]["source_sa_url"] = url
            if "drupal_versions" not in rule["metadata"]:
                rule["metadata"]["drupal_versions"] = ["D8", "D9", "D10", "D11"]

            cwe = rule.get("metadata", {}).get("cwe", "")
            category = _category_from_cwe(cwe)
            filename = _rule_filename(rule)
            filepath = os.path.join(RULES_DIR, category, filename)
            os.makedirs(os.path.dirname(filepath), exist_ok=True)

            # Avoid overwriting: append SA ID suffix
            if os.path.exists(filepath):
                base, ext = os.path.splitext(filename)
                filepath = os.path.join(RULES_DIR, category, f"{base}-{sa_id}{ext}")

            with open(filepath, "w") as f:
                yaml.dump({"rules": [rule]}, f, default_flow_style=False, allow_unicode=True)

            generated += 1
            print(f"    → {filepath}")

        # Mark as processed
        conn.execute(
            "UPDATE advisories SET rule_status='generated', rule_file_paths=? WHERE sa_id=?",
            (filepath, sa_id)
        )

    conn.commit()
    conn.close()
    print(f"\nGenerated {generated} new Semgrep rules.")
