# Drupal Security — Semgrep Rules

Machine-executable Semgrep rules for automated Drupal security analysis. Scrapes Drupal.org Security Advisories, extracts vulnerable→fixed code diffs, and auto-generates Semgrep YAML rules.

## Quick Start

```bash
# Run all Drupal security rules against your project
semgrep --config rules/drupal-security.yaml .

# Error-only (confirmed vulnerabilities)
semgrep --config rules/drupal-security.yaml --severity ERROR .

# Run a single category
semgrep --config rules/xss/ .
```

---

## Pipeline Architecture

```
Drupal.org Security RSS Feeds
  (security/contrib/rss.xml, security/core/rss.xml)
        │
        ▼
  semgrep_pipeline.py --scrape          ← scrape SA advisories → pipeline.db
        │
        ▼
  semgrep_pipeline.py --extract-diffs   ← git clone + diff vuln→fixed → diffs/{sa_id}.diff
        │
        ▼
  semgrep_pipeline.py --generate        ← LLM (Gemini or keyless) → Semgrep YAML rules
        │
        ▼
  semgrep_pipeline.py --validate        ← semgrep --validate + true/false positive tests
        │
        ▼
  semgrep_pipeline.py --deduplicate     ← pattern hash + Jaccard similarity dedup
        │
        ▼
  semgrep_pipeline.py --publish         ← git commit + tag + push → Semgrep Registry
```

### One-Time Setup — Seed Rules

```bash
# Generate 37+ seed Semgrep rules from OWASP Top 10 and Drupal patterns
python3 semgrep_pipeline.py --seed
```

### Full Automated Pipeline

```bash
# Run the complete pipeline: scrape → diffs → generate → validate → deduplicate → publish
python3 semgrep_pipeline.py --full-pipeline
```

Or run stages individually:

```bash
python3 semgrep_pipeline.py --scrape           # Scrape new SAs from drupal.org
python3 semgrep_pipeline.py --extract-diffs    # Extract git diffs for new SAs
python3 semgrep_pipeline.py --generate         # LLM: diffs → Semgrep rules
python3 semgrep_pipeline.py --validate         # Test rules with semgrep --validate
python3 semgrep_pipeline.py --deduplicate      # Remove duplicates
python3 semgrep_pipeline.py --publish          # Git commit + tag + push
```

### Keyless Mode (No Gemini API Key)

By default, the LLM stage produces a `semgrep_prompt.md` file with structured prompts. Copy each section into your preferred LLM (Claude, ChatGPT, etc.) and paste the resulting YAML back into `rules/`.

To use Gemini API (requires `GEMINI_API_KEY`):
```bash
python3 semgrep_pipeline.py --full-pipeline --gemini
```

---

## Rule Categories

| Category | Rules | Detects |
|---|---|---|
| `rules/injection/` | 5 | SQL injection, OS command injection, XXE, array injection |
| `rules/xss/` | 5 | Twig `\|raw`, `#markup`, inline scripts, `#options`, escape-at-save |
| `rules/access-control/` | 17 | Routes, entity queries, CSRF, roles, entity ownership, mass assignment |
| `rules/cryptography/` | 3 | Weak hashing, timing attacks, weak tokens |
| `rules/injection-deserialization/` | 1 | Unsafe `unserialize()` |
| `rules/ssrf/` | 2 | `file_get_contents()`, `mime_content_type()` |
| `rules/info-disclosure/` | 2 | Exception messages, env variable exposure |
| `rules/logging/` | 1 | Log injection |
| `rules/path-traversal/` | 1 | Unsanitized file paths |

---

## Architecture

| File | Purpose |
|------|---------|
| `semgrep_pipeline.py` | CLI orchestrator — runs the full pipeline |
| `semgrep/` | Pipeline modules (scrape, extract, generate, validate, dedup, publish) |
| `rules/` | Semgrep YAML rules organized by category |
| `diffs/` | Extracted code diffs from Drupal.org advisories |
| `test-corpus/` | Test manifest for benchmarking rules |
| `semgrep-skill/` | Jinja2 template for compiling a skill file from rules |
| `pipeline.db` | SQLite database tracking pipeline state |

---

## Requirements

- Python 3.8+
- `requests`, `pyyaml`, `semgrep` (`pip install -r semgrep/requirements.txt`)
- `GEMINI_API_KEY` (optional, for automated LLM rule generation)
