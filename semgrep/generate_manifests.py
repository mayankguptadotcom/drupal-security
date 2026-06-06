"""
generate_manifests.py — Generate version-specific Semgrep manifests.

Reads all rule YAML files in rules/, checks their drupal_versions metadata,
and creates filtered manifest files (drupal-security-d10.yaml, etc.)
that import only rules applicable to each Drupal version.
"""

import os
import glob
import yaml

RULES_DIR = "rules"

VERSION_TARGETS = {
    "D7": {"label": "Drupal 7", "versions": ["D7"]},
    "D8": {"label": "Drupal 8", "versions": ["D8"]},
    "D9": {"label": "Drupal 9+", "versions": ["D9", "D10", "D11"]},
    "D10": {"label": "Drupal 10+", "versions": ["D10", "D11"]},
    "D11": {"label": "Drupal 11", "versions": ["D11"]},
}


def _load_rule_versions(filepath: str) -> list:
    try:
        with open(filepath, "r") as f:
            data = yaml.safe_load(f)
        if data and isinstance(data, dict) and "rules" in data:
            for rule in data["rules"]:
                versions = rule.get("metadata", {}).get("drupal_versions", [])
                if isinstance(versions, str):
                    versions = [v.strip() for v in versions.split(",") if v.strip()]
                return sorted(versions)
    except Exception:
        pass
    return []


def _rule_matches_version(rule_versions: list, target_versions: list) -> bool:
    if not rule_versions:
        return True
    return bool(set(rule_versions) & set(target_versions))


def generate_manifests(project_root=None):
    if project_root:
        os.chdir(project_root)

    # Find all rule files (not manifests)
    rule_files = []
    for root, dirs, files in os.walk(RULES_DIR):
        for f in files:
            if f.endswith(".yaml") and not f.startswith("drupal-security"):
                filepath = os.path.join(root, f)
                rule_files.append(filepath)

    if not rule_files:
        print("No rule files found.")
        return

    # Full manifest (all rules)
    with open(os.path.join(RULES_DIR, "drupal-security.yaml"), "w") as f:
        f.write("# Drupal Security Semgrep Rules — ALL versions\n")
        f.write("# Use: semgrep --config rules/drupal-security.yaml\n\n")
        f.write("rules:\n")
        for cat in sorted(set(os.path.relpath(os.path.dirname(rf), RULES_DIR) for rf in rule_files)):
            if cat == ".":
                continue
            f.write(f"  - rules/{cat}/*.yaml\n")

    print("Generated drupal-security.yaml (all rules)")

    # Version-specific manifests
    for target_key, target in VERSION_TARGETS.items():
        target_versions = target["versions"]
        label = target["label"]
        filename = f"drupal-security-{target_key.lower()}.yaml"
        filepath = os.path.join(RULES_DIR, filename)

        matching = []
        skipped = 0
        for rf in sorted(rule_files):
            versions = _load_rule_versions(rf)
            if _rule_matches_version(versions, target_versions):
                matching.append(rf)
            else:
                skipped += 1

        with open(filepath, "w") as f:
            f.write(f"# Drupal Security Semgrep Rules — {label} only\n")
            f.write(f"# Use: semgrep --config rules/{filename}\n\n")
            f.write("rules:\n")
            for rf in matching:
                rel = os.path.relpath(rf, RULES_DIR)
                f.write(f"  - rules/{rel}\n")

        print(f"Generated {filename}: {len(matching)} rules ({skipped} skipped for {target_key})")


if __name__ == "__main__":
    generate_manifests()
