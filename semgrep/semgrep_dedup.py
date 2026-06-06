"""
semgrep_dedup.py — Canonical Semgrep rule deduplication with SA URL merging.

When two rules target the same vulnerability class (dup_class) with overlapping
Drupal versions, the stronger rule is kept and the weaker rule's SA URLs are
merged into it. This ensures one canonical rule per vulnerability class rather
than N near-duplicate rules from N different SAs.

Three-phase dedup:
  1. Exact pattern hash — identical patterns are merged (SA URLs combined)
  2. Class + version intersection — same dup_class + overlapping versions:
     merge SA URLs into the stronger rule, remove the weaker one
  3. Semantic fallback — Jaccard similarity on message text catches paraphrases

Within phase 2, the kept rule is chosen by:
  - taint > pattern (taint is more comprehensive)
  - broader version range > narrower
  - higher confidence > lower
"""

import os
import json
import hashlib
import re

import yaml

RULES_DIR = "rules"
DEDUP_REPORT = "dedup_report.json"

STOPWORDS = frozenset(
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
    return frozenset(t for t in tokens if t not in STOPWORDS and len(t) > 1)


def jaccard_similarity(rule_a: dict, rule_b: dict) -> float:
    """Return a 0-1 Jaccard similarity score between two rule dicts."""
    def _rule_tokens(rule: dict) -> frozenset:
        title_tokens = _tokenize(rule.get("id", ""))
        desc_tokens = _tokenize(rule.get("message", ""))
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
    versions = rule.get("metadata", {}).get("drupal_versions", [])
    if isinstance(versions, str):
        versions = [v.strip() for v in versions.split(",") if v.strip()]
    return sorted(versions)


def _version_overlap(versions_a: list, versions_b: list) -> bool:
    if not versions_a or not versions_b:
        return True
    return bool(set(versions_a) & set(versions_b))


def _get_dup_class(rule: dict) -> str:
    return rule.get("metadata", {}).get("dup_class", "")


def _get_sa_urls(rule: dict) -> list:
    """Get SA URLs from either source_sa_urls (list) or source_sa_url (string)."""
    meta = rule.get("metadata", {})
    urls = meta.get("source_sa_urls", [])
    if isinstance(urls, str):
        urls = [urls]
    single = meta.get("source_sa_url")
    if single and single not in urls:
        urls.append(single)
    return urls


def _set_sa_urls(rule: dict, urls: list):
    """Set source_sa_urls and remove legacy source_sa_url."""
    rule.setdefault("metadata", {})["source_sa_urls"] = sorted(set(urls))
    rule["metadata"].pop("source_sa_url", None)


def _detection_rank(rule: dict) -> int:
    """Rank detection strength. Higher = more comprehensive."""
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


def _choose_stronger(rule_a: dict, rule_b: dict) -> tuple:
    """Return (winner, loser) based on detection strength, versions, confidence."""
    a_rank = _detection_rank(rule_a)
    b_rank = _detection_rank(rule_b)
    if a_rank != b_rank:
        return (rule_a, rule_b) if a_rank > b_rank else (rule_b, rule_a)

    a_versions = _get_drupal_versions(rule_a)
    b_versions = _get_drupal_versions(rule_b)
    if len(a_versions) != len(b_versions):
        return (rule_a, rule_b) if len(a_versions) > len(b_versions) else (rule_b, rule_a)

    a_conf = _confidence_rank(rule_a)
    b_conf = _confidence_rank(rule_b)
    if a_conf != b_conf:
        return (rule_a, rule_b) if a_conf > b_conf else (rule_b, rule_a)

    # Tie: prefer the one that appeared first (arbitrary but stable)
    return (rule_a, rule_b)


def _should_merge(candidate: dict, existing: dict) -> bool:
    """Check if two rules should be merged (same vulnerability class + overlapping versions)."""
    c_class = _get_dup_class(candidate)
    e_class = _get_dup_class(existing)
    if c_class != e_class or not c_class:
        return False

    c_versions = _get_drupal_versions(candidate)
    e_versions = _get_drupal_versions(existing)
    return _version_overlap(c_versions, e_versions)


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
    merges = []
    canonical_by_class = {}  # dup_class -> list of kept rules

    for rule in all_rules:
        rule_id = rule.get("id", "unknown")
        filepath = rule.get("_filepath", "unknown")

        # Phase 1: Exact pattern hash — merge SA URLs into existing
        phash = _pattern_hash(rule)
        if phash in hash_map:
            existing_id = hash_map[phash]
            # Find the existing rule and merge SA URLs
            for kept in all_rules:
                if kept.get("id") == existing_id:
                    existing_urls = _get_sa_urls(kept)
                    new_urls = _get_sa_urls(rule)
                    _set_sa_urls(kept, existing_urls + new_urls)
                    merges.append((filepath, rule_id, f"exact pattern duplicate of {existing_id}, merged SA URLs"))
                    break
            removals.append((filepath, rule_id, f"exact pattern duplicate of {existing_id}"))
            continue
        hash_map[phash] = rule_id

        # Phase 2: Class-based dedup with SA URL merging
        dup_class = _get_dup_class(rule)
        if not dup_class:
            continue

        if dup_class not in canonical_by_class:
            canonical_by_class[dup_class] = []

        should_remove = False
        remove_reason = ""

        for existing in canonical_by_class[dup_class]:
            if _should_merge(rule, existing):
                winner, loser = _choose_stronger(rule, existing)
                # Merge SA URLs from loser into winner
                winner_urls = _get_sa_urls(winner)
                loser_urls = _get_sa_urls(loser)
                _set_sa_urls(winner, winner_urls + loser_urls)

                if winner is existing:
                    # Existing rule wins, remove candidate
                    should_remove = True
                    remove_reason = f"merged into {existing.get('id')} (same dup_class, SA URLs combined)"
                    merges.append((filepath, rule_id, remove_reason))
                    break
                else:
                    # Candidate wins, remove existing
                    existing_fp = existing.get("_filepath", "unknown")
                    existing_id = existing.get("id", "unknown")
                    removals.append((existing_fp, existing_id, f"merged into {rule_id} (stronger detection)"))
                    canonical_by_class[dup_class].remove(existing)
                    canonical_by_class[dup_class].append(rule)
                    break

        if should_remove:
            removals.append((filepath, rule_id, remove_reason))
        else:
            canonical_by_class[dup_class].append(rule)

    # Phase 3: Semantic fallback — Jaccard on message text
    # Check remaining rules without dup_class for near-duplicates
    unclassed = [r for r in all_rules if not _get_dup_class(r) and r.get("_filepath") not in [fp for fp, _, _ in removals]]
    for i, rule_a in enumerate(unclassed):
        for rule_b in unclassed[i+1:]:
            score = jaccard_similarity(rule_a, rule_b)
            if score >= 0.40:
                fp = rule_b.get("_filepath", "unknown")
                rid = rule_b.get("id", "unknown")
                removals.append((fp, rid, f"semantic duplicate of {rule_a.get('id')} (score: {score:.2f})"))

    # Deduplicate removals (same filepath might appear multiple times)
    seen_fps = set()
    unique_removals = []
    for fp, rid, reason in removals:
        if fp not in seen_fps:
            seen_fps.add(fp)
            unique_removals.append((fp, rid, reason))

    # Delete duplicate files and write back merged rules
    for filepath, rule_id, reason in unique_removals:
        rel = os.path.relpath(filepath, project_root or ".")
        print(f"  x {rel} / {rule_id}: {reason}")
        try:
            os.remove(filepath)
        except Exception as e:
            print(f"    Could not remove: {e}")

    # Write back any rules that had SA URLs merged
    for filepath, rule_list in rules_map.items():
        if filepath in seen_fps:
            continue
        # Check if any rule in this file had URLs merged
        for rule in rule_list:
            if "source_sa_urls" in rule.get("metadata", {}):
                rule.pop("_filepath", None)
                with open(filepath, "w") as f:
                    yaml.dump({"rules": rule_list}, f, default_flow_style=False, allow_unicode=True)
                break

    kept = len(all_rules) - len(unique_removals)
    print(f"\nDedup complete: {kept} rules kept, {len(unique_removals)} removed, {len(merges)} merged.")

    # Summarize per dup_class
    print("\nCanonical rules by vulnerability class:")
    for dup_class, rules in sorted(canonical_by_class.items()):
        version_sets = {}
        for r in rules:
            vs = ",".join(_get_drupal_versions(r))
            version_sets[vs] = version_sets.get(vs, 0) + 1
        summary = ", ".join(f"{n} [{vs}]" for vs, n in sorted(version_sets.items()))
        sa_count = sum(len(_get_sa_urls(r)) for r in rules)
        print(f"  {dup_class:30s} {len(rules):>2} rules, {sa_count} SA refs — {summary}")

    report = {
        "total_loaded": len(all_rules),
        "kept": kept,
        "removed": len(unique_removals),
        "merged": len(merges),
        "removals": [{"filepath": fp, "rule_id": rid, "reason": r} for fp, rid, r in unique_removals],
        "merges": [{"filepath": fp, "rule_id": rid, "reason": r} for fp, rid, r in merges],
        "dedup_by_class": {dc: len(rules) for dc, rules in canonical_by_class.items()},
    }
    report_path = os.path.join(project_root or ".", DEDUP_REPORT)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\nDedup report written to {DEDUP_REPORT}")
