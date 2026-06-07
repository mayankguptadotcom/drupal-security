"""
git_diff_extractor.py — Extract vulnerable→fixed code diffs from git.drupalcode.org.

Reads from pipeline.db (SQLite), resolves git tags, shallow-clones repos,
extracts diffs, and writes them to diffs/{sa_id}.diff.
Tracks progress in the database.
"""

import os
import re
import subprocess
import shutil
import sqlite3
import tempfile

DB_FILE = "pipeline.db"
DIFFS_DIR = "diffs"

DIFF_FILE_EXTS = ["*.php", "*.yml", "*.yaml", "*.module", "*.inc", "*.install", "*.theme", "*.twig"]
MAX_DIFF_SIZE_KB = 500

BARE_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
DRUPAL_TAG = re.compile(r"^(\d+)\.x-(\d+)\.(\d+)$")
PRE_RELEASE = re.compile(r"^(\d+)\.(\d+)\.(\d+)-(alpha|beta|rc|dev)\d*$", re.IGNORECASE)


def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def _construct_repo_url(project: str) -> str:
    return f"https://git.drupalcode.org/project/{project}.git"


def _repo_exists(url: str) -> bool:
    try:
        result = subprocess.run(["git", "ls-remote", "--heads", url],
                              capture_output=True, text=True, timeout=15)
        return result.returncode == 0
    except Exception:
        return False


def _fetch_all_tags(repo_url: str, cwd: str) -> set:
    tags = set()
    try:
        result = subprocess.run(["git", "ls-remote", "--tags", repo_url],
                              capture_output=True, text=True, timeout=30, cwd=cwd)
        for line in result.stdout.strip().split("\n"):
            if not line: continue
            parts = line.split("\t")
            if len(parts) >= 2:
                tag_name = parts[1].replace("refs/tags/", "")
                if not tag_name.endswith("^{}"):
                    tags.add(tag_name)
    except Exception: pass
    return tags


def _version_sort_key(tag: str) -> tuple:
    clean = tag.lstrip("v")
    m = BARE_SEMVER.match(clean)
    if m: return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 10)
    m = PRE_RELEASE.match(clean)
    if m:
        rank = {"rc": 5, "beta": 3, "alpha": 1, "dev": 0}.get(m.group(4).lower(), 0)
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)), rank)
    m = DRUPAL_TAG.match(tag) or DRUPAL_TAG.match(clean)
    if m: return (0, int(m.group(2)), int(m.group(3)), 10)
    return (0, 0, 0, -1)


def _find_latest_stable_tag(tags: set) -> str:
    stable = [(k, t) for t in tags if (k := _version_sort_key(t))[3] >= 10]
    stable.sort(reverse=True)
    return stable[0][1] if stable else None


def _tag_alternatives(version: str, all_tags: set = None) -> list:
    alternatives = [version.strip(), version.strip().replace(" ", "")]
    v = version.strip()
    clean = v.lstrip("v")
    m = BARE_SEMVER.match(clean)
    if m:
        major, minor, patch = m.groups()
        alternatives.append(f"{major}.{minor}.{patch}")
        alternatives.append(f"v{major}.{minor}.{patch}")
        # Try Drupal-style tags (8.x-1.0, 9.x-1.0, etc.)
        if all_tags:
            # Find what Drupal version prefixes exist in the tags
            drupal_prefixes = set()
            for tag in all_tags:
                dm = DRUPAL_TAG.match(tag)
                if dm:
                    drupal_prefixes.add(dm.group(1))
            for prefix in sorted(drupal_prefixes):
                alternatives.append(f"{prefix}.x-{major}.{minor}")
                alternatives.append(f"{prefix}.x-{major}.{minor}.{patch}")
        # Also try common Drupal prefixes
        for prefix in ["7", "8", "9", "10", "11"]:
            alternatives.append(f"{prefix}.x-{major}.{minor}")
            alternatives.append(f"{prefix}.x-{major}.{minor}.{patch}")
    m = DRUPAL_TAG.match(v) or DRUPAL_TAG.match(clean)
    if m:
        major, minor, patch = m.groups()
        alternatives.append(f"{major}.{minor}.{patch}")
        alternatives.append(f"v{major}.{minor}.{patch}")
    for suffix in ("-rc", "-alpha", "-beta", "-dev"):
        if suffix in v.lower():
            base = v.lower().split(suffix)[0]
            alternatives.append(base)
            base_clean = base.lstrip("v")
            mb = BARE_SEMVER.match(base_clean)
            if mb:
                a, b, c = mb.groups()
                alternatives.append(f"v{a}.{b}.{c}")
    return list(set(alternatives))


def _resolve_tags(project: str, vuln_str: str, fixed_str: str, tmp_dir: str) -> tuple:
    repo_url = _construct_repo_url(project)
    tags = _fetch_all_tags(repo_url, tmp_dir)
    if not tags: return None, None

    # Vulnerable tag
    vuln_tag = None
    vuln_vers = [v.strip() for v in (vuln_str or "").split(",") if v.strip()]
    for v in vuln_vers:
        for alt in _tag_alternatives(v, tags):
            if alt in tags:
                vuln_tag = alt
                break
        if vuln_tag: break

    # Fixed tag
    fixed_tag = None
    if fixed_str:
        for alt in _tag_alternatives(fixed_str, tags):
            if alt in tags:
                fixed_tag = alt
                break

    # If no fixed tag found, try to find the tag just after the vuln version
    if not fixed_tag and vuln_vers:
        target_key = _version_sort_key(vuln_vers[-1])
        candidates = [(_version_sort_key(t), t) for t in tags
                      if _version_sort_key(t) > target_key and _version_sort_key(t)[3] >= 10]
        if candidates: candidates.sort(); fixed_tag = candidates[0][1]

    # If still no fixed tag, use latest stable
    if not fixed_tag:
        fixed_tag = _find_latest_stable_tag(tags)

    # If no vulnerable tag found, find predecessor to the fix tag
    if not vuln_tag and fixed_tag and not vuln_vers:
        all_keys = [(_version_sort_key(t), t) for t in tags]
        fix_key = _version_sort_key(fixed_tag)
        candidates = [(k, t) for k, t in all_keys if k < fix_key]
        if candidates:
            candidates.sort(reverse=True)
            vuln_tag = candidates[0][1]

    # If vuln_tag == fixed_tag, find the predecessor
    if vuln_tag and fixed_tag and vuln_tag == fixed_tag:
        all_keys = [(_version_sort_key(t), t) for t in tags]
        fix_key = _version_sort_key(fixed_tag)
        candidates = [(k, t) for k, t in all_keys if k < fix_key]
        if candidates:
            candidates.sort(reverse=True)
            vuln_tag = candidates[0][1]

    return vuln_tag, fixed_tag


def _shallow_clone_and_diff(repo_url, vuln_tag, fixed_tag, tmp_dir):
    project_name = os.path.basename(repo_url).replace(".git", "")
    repo_dir = os.path.join(tmp_dir, project_name)
    try:
        r = subprocess.run(["git", "clone", "--depth", "1", "--branch", fixed_tag, "--single-branch",
                          repo_url, repo_dir], capture_output=True, text=True, timeout=60, cwd=tmp_dir)
        if r.returncode != 0 or not os.path.exists(os.path.join(repo_dir, ".git")): return None
        subprocess.run(["git", "fetch", "--depth", "1", "origin", f"tag/{vuln_tag}"],
                     capture_output=True, timeout=30, cwd=repo_dir)
        diff_cmd = ["git", "diff", vuln_tag, fixed_tag, "--"] + DIFF_FILE_EXTS
        r = subprocess.run(diff_cmd, capture_output=True, text=True, timeout=30, cwd=repo_dir)
        if r.returncode not in (0, 1): return None
        return r.stdout
    except Exception: return None
    finally:
        if os.path.exists(repo_dir): shutil.rmtree(repo_dir, ignore_errors=True)


def _full_clone_and_diff(repo_url, vuln_tag, fixed_tag, tmp_dir):
    project_name = os.path.basename(repo_url).replace(".git", "")
    repo_dir = os.path.join(tmp_dir, f"full-{project_name}")
    try:
        r = subprocess.run(["git", "clone", "--depth", "200", repo_url, repo_dir],
                         capture_output=True, text=True, timeout=120, cwd=tmp_dir)
        if r.returncode != 0 or not os.path.exists(os.path.join(repo_dir, ".git")): return ""
        diff_cmd = ["git", "diff", vuln_tag, fixed_tag, "--"] + DIFF_FILE_EXTS
        r = subprocess.run(diff_cmd, capture_output=True, text=True, timeout=30, cwd=repo_dir)
        return r.stdout if r.returncode in (0, 1) else ""
    except Exception: return ""
    finally:
        if os.path.exists(repo_dir): shutil.rmtree(repo_dir, ignore_errors=True)


def extract_diffs(project_root=None):
    if project_root: os.chdir(project_root)

    conn = get_db()
    os.makedirs(DIFFS_DIR, exist_ok=True)

    rows = conn.execute(
        "SELECT * FROM advisories WHERE has_fix_code = 1 AND diff_status = 'pending' LIMIT 200"
    ).fetchall()

    if not rows:
        print("No advisories need diff extraction.")
        conn.close()
        return

    print(f"Extracting diffs for {len(rows)} advisories...")
    tmp_dir = tempfile.mkdtemp(prefix="drupal-secgrep-")
    ok = skip = err = 0

    try:
        for row in rows:
            sa_id = row["sa_id"]
            project = row["project_machine_name"] or ""
            vuln_str = row["vulnerable_versions"] or ""
            fixed_str = row["fixed_version"] or ""
            fixed_str = row["fixed_version"] or ""

            if not project:
                conn.execute("UPDATE advisories SET diff_status='skipped', error_message='No project name' WHERE sa_id=?", (sa_id,))
                skip += 1
                continue

            repo_url = _construct_repo_url(project)
            if not _repo_exists(repo_url):
                alt = project.replace("_", "-")
                alt_url = _construct_repo_url(alt)
                if _repo_exists(alt_url):
                    repo_url = alt_url
                    project = alt
                else:
                    conn.execute("UPDATE advisories SET diff_status='skipped', error_message='Repo not found' WHERE sa_id=?", (sa_id,))
                    skip += 1
                    print(f"  [{sa_id}] SKIP: repo not found for {project}")
                    continue

            vuln_tag, fixed_tag = _resolve_tags(project, vuln_str, fixed_str, tmp_dir)
            if not vuln_tag or not fixed_tag:
                conn.execute("UPDATE advisories SET diff_status='skipped', error_message='Could not resolve tags' WHERE sa_id=?", (sa_id,))
                skip += 1
                print(f"  [{sa_id}] SKIP: tags not resolved ({project}: {vuln_str}→{fixed_str})")
                continue

            print(f"  [{sa_id}] {project}: {vuln_tag} → {fixed_tag}")

            diff_text = _shallow_clone_and_diff(repo_url, vuln_tag, fixed_tag, tmp_dir)
            if diff_text is None:
                diff_text = _full_clone_and_diff(repo_url, vuln_tag, fixed_tag, tmp_dir)

            if not diff_text or not diff_text.strip():
                conn.execute("UPDATE advisories SET diff_status='skipped', error_message='Empty diff' WHERE sa_id=?", (sa_id,))
                skip += 1
                continue

            size_kb = len(diff_text) / 1024
            if size_kb > MAX_DIFF_SIZE_KB:
                conn.execute("UPDATE advisories SET diff_status='skipped', error_message='Diff too large' WHERE sa_id=?", (sa_id,))
                skip += 1
                continue

            diff_path = os.path.join(DIFFS_DIR, f"{sa_id}.diff")
            with open(diff_path, "w") as f:
                f.write(diff_text)

            conn.execute(
                "UPDATE advisories SET diff_status='extracted', diff_vuln_tag=?, diff_fixed_tag=?, diff_file=? WHERE sa_id=?",
                (vuln_tag, fixed_tag, diff_path, sa_id)
            )
            ok += 1

        conn.commit()
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print(f"\nDiff extraction complete: {ok} ok, {skip} skipped, {err} errors")

    total = conn.execute("SELECT COUNT(*) FROM advisories WHERE diff_status = 'extracted'").fetchone()[0]
    print(f"  Total with diffs: {total}")
    conn.close()
