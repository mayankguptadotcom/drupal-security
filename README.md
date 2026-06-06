# Drupal Security — AI Skill + Semgrep Rules

Two complementary approaches to Drupal security analysis:

**AI Agent Skill** (`SKILL.md`): Load into GitHub Copilot, Claude Code, Gemini CLI, or Cursor to get AI-driven security review guidance with OWASP Top 10 (2025) rules and community-sourced patterns.

**Semgrep Rules** (`rules/`): 37+ machine-executable Semgrep YAML rules that run automated static analysis against Drupal code. Detects SQL injection, XSS, CSRF, access control violations, weak cryptography, unsafe deserialization, information disclosure, SSRF, and more.

---

## Quick Start — Semgrep Rules

```bash
# Run all Drupal security rules against your project
semgrep --config rules/drupal-security.yaml .

# Error-only (confirmed vulnerabilities)
semgrep --config rules/drupal-security.yaml --severity ERROR .

# Run a single category
semgrep --config rules/xss/ .
```

## Quick Start — AI Agent Skill

```bash
# Install SKILL.md into your AI coding tool
./install.sh
```

---

## Quick Install

Run the installer script to drop `SKILL.md` into the right location for your tool of choice:

```bash
./install.sh
```

The script will prompt you to choose from:
- **GitHub Copilot CLI** — installs to `.github/copilot-instructions.md` in your Drupal project
- **Claude Code** — installs to `CLAUDE.md` in your Drupal project
- **Gemini CLI** — installs to `GEMINI.md` in your Drupal project
- **Cursor** — installs to `.cursorrules` in your Drupal project
- **Global (all tools)** — places skill in your home directory configs

---

## Semgrep Rules Pipeline

The Semgrep pipeline scrapes Drupal.org Security Advisories (SA-CONTRIB, SA-CORE, SA-MODULE), extracts vulnerable→fixed code diffs from git.drupalcode.org, feeds them to an LLM to auto-generate Semgrep YAML rules, validates them, deduplicates, and publishes to a Git repo + Semgrep Registry.

### Architecture

```
Drupal.org Security RSS Feeds
  (security/contrib/rss.xml, security/core/rss.xml)
        │
        ▼
  semgrep_pipeline.py --scrape          ← scrape SA advisories → sa_advisories.json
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
# Generate 37 seed Semgrep rules from community reviews + OWASP Top 10
python3 semgrep_pipeline.py --seed
```

This creates the initial ruleset covering every category in `rules/`:
- **Injection**: SQL injection, OS command injection, XXE, array injection
- **XSS**: Twig `|raw`, `#markup` vs `#plain_text`, form `#options`, inline JS
- **Access Control**: Route requirements, entity queries, CSRF, role checks, entity ownership, mass assignment
- **Cryptography**: Weak hashing, timing attacks, weak token generation
- **Injection-Deserialization**: Unsafe `unserialize()`
- **SSRF**: `file_get_contents()` on URLs, `mime_content_type()` misuses
- **Info Disclosure**: Exception messages, env variable exposure
- **Logging**: Log injection
- **Path Traversal**: Unsanitized file paths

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

### Rule Categories

| Category | Rules | Detects |
|---|---|---|
| `rules/injection/` | 5 | SQL injection, OS command injection, XXE, array injection |
| `rules/xss/` | 5 | Twig `|raw`, `#markup`, inline scripts, `#options`, escape-at-save |
| `rules/access-control/` | 17 | Routes, entity queries, CSRF, roles, entity ownership, mass assignment |
| `rules/cryptography/` | 3 | Weak hashing, timing attacks, weak tokens |
| `rules/injection-deserialization/` | 1 | Unsafe `unserialize()` |
| `rules/ssrf/` | 2 | `file_get_contents()`, `mime_content_type()` |
| `rules/info-disclosure/` | 2 | Exception messages, env variable exposure |
| `rules/logging/` | 1 | Log injection |
| `rules/path-traversal/` | 1 | Unsanitized file paths |

---

## AI Agent Skill Pipeline (Existing)

```
Drupal.org Project Applications Queue
            │
            ▼
  run_updater.py --scrape-history   ← scrapes security review comments
            │
            ▼
  AI agent (you, via Copilot CLI)   ← extracts rules, deduplicates
            │
            ▼
  dynamic_rules.json                ← 23+ community-sourced rules
            │
            ▼
  skill-template/SKILL.md.j2        ← Jinja2 template (static OWASP rules)
            │
            ▼
  run_updater.py --compile
            │
            ▼
  SKILL.md  ✓  ← the deployable skill, ready for AI agents
```

**No external API key required.** The AI analysis is performed by whichever agent you already have running (Copilot, Claude, etc.).

---

## Architecture

| File | Purpose |
|------|---------|
| `SKILL.md` | **Compiled output** — the agent-ready skill file. Load this into your AI tool. Never edit directly. |
| `skill-template/SKILL.md.j2` | Jinja2 template containing static OWASP rules and the skill structure |
| `dynamic_rules.json` | Database of 23+ community-sourced rules with metadata (source URL, author, confidence) |
| `run_updater.py` | CLI orchestrator — scrape, compile, and manage rules |
| `updater/scrape_reviews.py` | Scrapes security review comments from Drupal.org |
| `updater/rule_dedup.py` | Jaccard-based semantic deduplication (threshold 0.35) to avoid duplicate rules |

---

## Keeping The Skill Up To Date

### Scrape new reviews from Drupal.org

```bash
# Scrape the latest RSS feed (most recent reviews)
./run_updater.py --scrape

# Scrape historical pages (e.g. pages 40–59 of the application queue)
./run_updater.py --scrape-history --start-page 40 --pages 20
```

### Extract new rules (agent-driven — no API key needed)

After scraping, ask your AI agent:
```
"update the security skill"
```

The agent will:
1. Read `scraped_reviews.json` (the raw scraped comments)
2. Read `dynamic_rules.json` (existing rules to avoid duplicates)
3. Run each comment through a **5-gate evaluation pipeline**:
   1. **Drupal-specific?** — Must target a Drupal API/subsystem, not generic PHP
   2. **Actionable?** — Must have a concrete insecure pattern AND a secure fix
   3. **Not pure style?** — Must have security impact, not just formatting/docblocks
   4. **Factually correct?** — Must align with Drupal docs; wrong suggestions are discarded
   5. **Not already covered?** — Same attack vector against same subsystem = duplicate; skip
4. Assign confidence (`high` / `medium` / `low`) and append passing rules to `dynamic_rules.json`
5. Run `./run_updater.py --compile` to rebuild `SKILL.md`

### Recompile SKILL.md

After updating `dynamic_rules.json` or editing the template:
```bash
./run_updater.py --compile
```

### Recommended update cadence

| Frequency | Command |
|-----------|---------|
| Quarterly | `./run_updater.py --scrape` then ask agent "update the security skill" |
| After any template edit | `./run_updater.py --compile` |

---

## Manual Installation (without the installer script)

### GitHub Copilot CLI (VS Code)
Copy `SKILL.md` to your Drupal project as an instructions file:
```bash
mkdir -p your-drupal-project/.github
cp SKILL.md your-drupal-project/.github/copilot-instructions.md
```
Or place it in your VS Code user prompts folder as a `.instructions.md` file.

### Claude Code
```bash
cp SKILL.md your-drupal-project/CLAUDE.md
```

### Gemini CLI
```bash
cp SKILL.md your-drupal-project/GEMINI.md
```

### Cursor
```bash
cp SKILL.md your-drupal-project/.cursorrules
```

---

## Static Analysis (DDEV Integration)

`SKILL.md` includes built-in instructions for the agent to run these tools on DDEV-hosted Drupal projects:

```bash
# Code style and Drupal best practices
ddev exec vendor/bin/phpcs --standard=Drupal,DrupalPractice .

# Static analysis at PHPStan level 8
ddev exec vendor/bin/phpstan analyse . -l 8
```

---

## Contributing

Rules in `dynamic_rules.json` are sourced from security team members on Drupal.org (primarily the `klausi` reviewer). To contribute:

1. Add a new entry to `dynamic_rules.json` with `title`, `description`, `insecure_example`, `secure_example`, `source_url`, and `confidence`
2. Run `./run_updater.py --compile` to rebuild `SKILL.md`
3. Submit a PR

---

## Requirements

- Python 3.8+
- `requests` library (`pip install requests`)
- No external API key required for the core workflow
