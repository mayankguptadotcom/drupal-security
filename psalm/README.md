# Psalm Multi-File Taint Analysis Integration

This directory contains the configuration and stubs for running Psalm's interprocedural taint analysis alongside Semgrep's single-file analysis.

## Why Psalm?

Semgrep analyzes files in isolation — it cannot track data flow across function boundaries in different files. Psalm provides this capability through its taint analysis engine.

### Comparison

| Capability | Semgrep | Psalm |
|---|---|---|
| Single-file patterns | ✅ Fast, reliable | ❌ Slow, overkill |
| Cross-file taint flow | ❌ Not supported | ✅ Interprocedural |
| Type-aware analysis | ❌ Pattern-based | ✅ Full type system |
| Setup complexity | None (YAML only) | Requires stubs + config |
| Speed | Seconds | Minutes |

## Files

- `psalm.xml` — Base Psalm configuration for taint analysis
- `composer.json` — Dependencies for Psalm installation
- `stubs/drupal.stubs.php` — Type stubs for Drupal APIs (sources, sinks, sanitizers)

## Setup

```bash
cd psalm
composer install
```

This installs Psalm locally in `psalm/vendor/bin/psalm`.

## Usage

### Via Pipeline (Recommended)

```bash
# Run Psalm validation on test corpus
python3 semgrep_pipeline.py --psalm-validate

# This generates:
# - psalm-validation-report.json  (detailed findings)
# - coverage-gap.json             (Semgrep vs Psalm comparison)
```

### Manual Analysis

```bash
# Analyze a specific Drupal module
cd /path/to/drupal-module
/path/to/psalm/vendor/bin/psalm --taint-analysis
```

## How It Works

### 1. Drupal Stubs

The `stubs/drupal.stubs.php` file provides Psalm with type information for Drupal APIs:

```php
/**
 * @psalm-taint-source input  ← Tells Psalm: this returns untrusted data
 */
public function getValue($key): mixed {}

/**
 * @psalm-taint-sink html     ← Tells Psalm: this is dangerous if tainted
 */
public function addMessage($message): void {}

/**
 * @psalm-taint-escape html   ← Tells Psalm: this neutralizes taint
 */
public static function escape($text): string {}
```

### 2. Taint Flow Detection

When Psalm analyzes code, it tracks data flow:

```php
// File: src/Controller/MyController.php
public function myAction(Request $request) {
    $input = $request->query->get('name');  // ← SOURCE (tainted)
    $this->myService->process($input);       // ← Flow through service
}

// File: src/Service/MyService.php
public function process($data) {
    $this->messenger->addMessage($data);     // ← SINK (vulnerable!)
}
```

Semgrep would miss this (different files). Psalm catches the cross-file flow.

### 3. Coverage Gap Analysis

The pipeline compares findings:

- **Psalm-only**: Multi-file vulnerabilities Semgrep can't catch
- **Semgrep-only**: Structural patterns (YAML, render arrays) Psalm doesn't see
- **Both**: Confirmed vulnerabilities with high confidence

## Adding New Stubs

When Drupal APIs change or new vulnerability patterns emerge:

1. Identify the API method/function
2. Determine if it's a source, sink, or sanitizer
3. Add the appropriate Psalm annotation to `stubs/drupal.stubs.php`
4. Test with `--psalm-validate` to verify

### Annotation Reference

| Annotation | Meaning | Example |
|---|---|---|
| `@psalm-taint-source input` | Entry point for untrusted data | `$request->get()`, `$_GET` |
| `@psalm-taint-sink html` | Dangerous output context | `echo`, `#markup`, `addMessage()` |
| `@psalm-taint-sink sql` | SQL execution context | `$db->query()`, `db_select()` |
| `@psalm-taint-sink shell` | Command execution context | `exec()`, `system()` |
| `@psalm-taint-escape html` | Neutralizes HTML taint | `Html::escape()`, `Xss::filter()` |
| `@psalm-taint-escape sql` | Neutralizes SQL taint | `$db->escapeLike()` |

## Limitations

1. **Requires full PHP files**: Psalm needs actual PHP code, not diffs
2. **Slower than Semgrep**: Minutes vs seconds per module
3. **Stub maintenance**: New Drupal APIs require stub updates
4. **False positives**: Type inference can be overly conservative

## Integration Strategy

This pipeline uses Psalm for **validation and gap analysis**, not rule generation:

1. Semgrep generates rules from diffs (fast, pattern-based)
2. Psalm validates against full modules (thorough, type-aware)
3. Coverage gap analysis identifies what each tool misses
4. Results inform improvements to Semgrep patterns

This keeps the pipeline self-contained while leveraging Psalm's strengths where Semgrep has limitations.
