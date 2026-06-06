"""
semgrep_dedup.py — Version-aware Semgrep rule deduplication.

Three-phase dedup:
  1. Exact pattern hash — identical patterns are duplicates regardless
  2. Class + version intersection — same dup_class + overlapping versions = candidate dup
     BUT rules targeting DIFFERENT Drupal versions with no overlap are NOT duplicates
  3. Detection scope ranking — within the same class+version intersection:
     - taint > pattern (taint is more comprehensive, subsumes pattern rules)
     - More versions > fewer versions (keep the broader rule)
     - Higher confidence > lower confidence

This ensures:
  - A D7-only db_query rule and a D8+ DBTNG taint rule are both kept (different versions)
  - A D8+ taint SQLi rule subsumes a D8+ pattern SQLi rule (same class+versions, taint wins)
  - Two near-identical rules for the same CWE across D8-D11 get deduped (same class+overlap)
"""

import os
import json
import hashlib
import re

import yaml

RULES_DIR = "rules"
DEDUP_REPORT = "dedup_report.json"


_STOPWORDS = frozenset(
    [
        "a", "an", "the", "in", "on", "at", "to", "for", "of", "and", "or",
        "is", "are", "be", "by", "with", "from", "as", "that", "this", "it",
        "its", "via", "use", "using", "when", "not", "do", "does", "should",
        "must", "can", "will", "any", "all", "also", "always", "never",
        "if", "else", "then", "true", "false", "null", "new", "return",
    ]
)


def _tokenize(text: str) -> frozenset:
    if not text:
        return frozenset()
    tokens = re.findall(r"[a-z0-9_]+", text.lower())
    return frozenset(t for t in tokens if t not in _STOPWORDS and len(t) > 1)


def jaccard_similarity(rule_a: dict, rule_b: dict) -> float:
    """Return a 0–1 Jaccard similarity score between two rule dicts."""
    def _rule_tokens(rule: dict) -> frozenset:
        title_tokens = _tokenize(rule.get("title", ""))
        desc_tokens = _tokenize(rule.get("description", ""))
        return title_tokens | title_tokens | desc_tokens

    a = _rule_tokens(rule_a)
    b = _rule_tokens(rule_b)
    if not a and not b:
        return 1.0
    union = a | b
    if not union:
        return 0.0
    return len(a & b) / len(union)


def _get_drupal_versions(rule: dict) -> list:
    """Extract drupal_versions from rule metadata, return sorted list."""
    versions = rule.get("metadata", {}).get("drupal_versions", [])
    if isinstance(versions, str):
        versions = [v.strip() for v in versions.split(",") if v.strip()]
    return sorted(versions)


def _version_overlap(versions_a: list, versions_b: list) -> bool:
    """Check if two version lists have any overlap."""
    if not versions_a or not versions_b:
        return True
    return bool(set(versions_a) & set(versions_b))


def _get_dup_class(rule: dict) -> str:
    """Extract dup_class from rule metadata."""
    return rule.get("metadata", {}).get("dup_class", "")


def _detection_rank(rule: dict) -> int:
    """
    Rank detection strength. Higher = more comprehensive/preferred.
    taint (3) > patterns with pattern-either (2) > single pattern (1)
    """
    mode = rule.get("mode", "patterns")
    if mode == "taint":
        return 3
    patterns = rule.get("patterns", [])
    if patterns:
        for p in patterns:
            if isinstance(p, dict) and "pattern-either" in p:
                return 2
    return 1


def _confidence_rank(rule: dict) -> int:
    """Rank confidence. HIGH (3) > MEDIUM (2) > LOW (1)."""
    conf = rule.get("metadata", {}).get("confidence", "MEDIUM").upper()
    return {"HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(conf, 1)


def _normalize_pattern(pattern: str) -> str:
    return re.sub(r'\s+', ' ', pattern).strip()


def _extract_all_patterns(rule: dict) -> list:
    patterns = []
    def _walk(obj):
        if isinstance(obj, str):
            if obj.strip() and ('...' in obj or '(' in obj or '{{' in obj):
                patterns.append(_normalize_pattern(obj))
        elif isinstance(obj, dict):
            for k, v in obj.items():
                if k in ("pattern", "pattern-not"):
                    if isinstance(v, str):
                        patterns.append(_normalize_pattern(v))
                elif k == "pattern-either":
                    _walk(v)
                elif isinstance(v, (dict, list)):
                    _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)
    _walk(rule.get("patterns", []))
    _walk(rule.get("pattern-sources", []))
    _walk(rule.get("pattern-sinks", []))
    return patterns


def _pattern_hash(rule: dict) -> str:
    patterns = sorted(_extract_all_patterns(rule))
    combined = "|".join(patterns)
    return hashlib.sha256(combined.encode("utf-8")).hexdigest()[:16]


def _load_all_rules(rules_dir: str) -> dict:
    """Load rule files, skipping version manifest files."""
    all_rules = {}
    for root, dirs, files in os.walk(rules_dir):
        for filename in files:
            if not filename.endswith(".yaml") or filename.startswith("."):
                continue
            # Skip version manifests
            if filename.startswith("drupal-security"):
                continue
            filepath = os.path.join(root, filename)
            try:
                with open(filepath, "r") as f:
                    data = yaml.safe_load(f)
                if data and isinstance(data, dict) and "rules" in data:
                    all_rules[filepath] = data["rules"]
            except Exception as e:
                print(f"  Error reading {filepath}: {e}")
    return all_rules


def _should_remove_candidate(candidate: dict, existing: dict) -> tuple:
    """
    Determine if candidate should be removed in favor of existing.
    Returns (should_remove: bool, reason: str).

    Decision hierarchy:
      1. Different dup_class → both kept (different vulnerability classes)
      2. No version overlap → both kept (different Drupal versions)
      3. Both taint OR both pattern: broader version range wins
      4. Taint vs pattern: taint subsumes pattern ONLY if taint's versions
         are a SUPERSET of the pattern's versions (don't lose D7 coverage)
      5. Same detection rank + same versions: higher confidence wins
      6. Fallback: semantic Jaccard on message text
    """
    c_class = _get_dup_class(candidate)
    e_class = _get_dup_class(existing)
    if c_class != e_class or not c_class:
        return False, ""

    c_versions = _get_drupal_versions(candidate)
    e_versions = _get_drupal_versions(existing)

    if not _version_overlap(c_versions, e_versions):
        return False, ""

    c_rank = _detection_rank(candidate)
    e_rank = _detection_rank(existing)

    # Taint subsumes pattern ONLY if taint covers all the pattern's versions too
    # e.g., D8+ taint shouldn't subsume a D7+ pattern — D7 coverage would be lost
    if e_rank == 3 and c_rank < 3:
        if set(c_versions).issubset(set(e_versions)):
            return True, f"subsumed by taint rule {existing.get('id')} (taint covers same versions)"
        else:
            return False, ""

    if c_rank == 3 and e_rank < 3:
        if set(e_versions).issubset(set(c_versions)):
            return False, ""  # Candidate taint subsumes existing — keep candidate
        else:
            return False, ""

    # Same detection rank: broader version range wins
    if c_rank == e_rank:
        if len(e_versions) > len(c_versions):
            return True, f"narrower version range than {existing.get('id')} ({','.join(e_versions)})"
        if len(c_versions) > len(e_versions):
            return False, ""

    # Same versions, same rank: confidence
    c_conf = _confidence_rank(candidate)
    e_conf = _confidence_rank(existing)
    if e_conf > c_conf:
        return True, f"lower confidence than {existing.get('id')}"

    if c_conf > e_conf:
        return False, ""

    # Fallback: semantic similarity on message text
    c_text = candidate.get("message", "") or ""
    e_text = existing.get("message", "") or ""
    score = jaccard_similarity(
        {"title": candidate.get("id", ""), "description": c_text},
        {"title": existing.get("id", ""), "description": e_text},
    )
    if score >= 0.40:
        return True, f"semantic duplicate of {existing.get('id')} (score: {score:.2f})"

    return False, ""


def deduplicate_rules(project_root=None):
    if project_root:
        os.chdir(project_root)

    if not os.path.exists(RULES_DIR):
        print("No rules/ directory found.")
        return

    rules_map = _load_all_rules(RULES_DIR)
    all_rules = []
    for filepath, rule_list in rules_map.items():
        for rule in rule_list:
            rule["_filepath"] = filepath
        all_rules.extend(rule_list)

    if not all_rules:
        print("No rules to deduplicate.")
        return

    print(f"Loaded {len(all_rules)} rules from {len(rules_map)} files.")

    hash_map = {}
    removals = []
    deduped_by_class = {}  # dup_class -> list of kept rules

    for rule in all_rules:
        rule_id = rule.get("id", "unknown")
        filepath = rule.get("_filepath", "unknown")

        # Phase 1: Exact pattern hash
        phash = _pattern_hash(rule)
        if phash in hash_map:
            removals.append((filepath, rule_id, f"exact pattern duplicate of {hash_map[phash]}"))
            continue
        hash_map[phash] = rule_id

        # Phase 2: Class-based dedup
        dup_class = _get_dup_class(rule)
        if not dup_class:
            continue  # Rules without dup_class are always kept

        if dup_class not in deduped_by_class:
            deduped_by_class[dup_class] = []

        should_remove = False
        remove_reason = ""

        for existing in deduped_by_class[dup_class]:
            remove, reason = _should_remove_candidate(rule, existing)
            if remove:
                should_remove = True
                remove_reason = reason
                break

        if should_remove:
            removals.append((filepath, rule_id, remove_reason))
        else:
            deduped_by_class[dup_class].append(rule)

    # Delete duplicate files
    for filepath, rule_id, reason in removals:
        rel = os.path.relpath(filepath, project_root or ".")
        print(f"  ✗ {rel} / {rule_id}: {reason}")
        try:
            os.remove(filepath)
        except Exception as e:
            print(f"    Could not remove: {e}")

    kept = len(all_rules) - len(removals)
    print(f"\nDedup complete: {kept} rules kept, {len(removals)} removed.")

    # Summarize per dup_class
    print("\nRules by detection class:")
    for dup_class, rules in sorted(deduped_by_class.items()):
        version_sets = {}
        for r in rules:
            vs = ",".join(_get_drupal_versions(r))
            version_sets[vs] = version_sets.get(vs, 0) + 1
        summary = ", ".join(f"{n} [{vs}]" for vs, n in sorted(version_sets.items()))
        print(f"  {dup_class:30s} {len(rules):>2} rules — {summary}")

    report = {
        "total_loaded": len(all_rules),
        "kept": kept,
        "removed": len(removals),
        "removals": [{"filepath": fp, "rule_id": rid, "reason": r} for fp, rid, r in removals],
        "dedup_by_class": {dc: len(rules) for dc, rules in deduped_by_class.items()},
    }
    report_path = os.path.join(project_root or ".", DEDUP_REPORT)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\nDedup report written to {DEDUP_REPORT}")
