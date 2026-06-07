"""
scrape_advisories.py — Drupal.org SA scraper with project name and version extraction.

Crawls the security advisories listing page (paginated), then parses each
advisory page for project name, severity, vulnerability type, versions, and CVEs.
"""

import os, re, time, sqlite3
from xml.etree import ElementTree
import requests

SA_RSS_FEEDS = [
    ("contrib", "https://www.drupal.org/security/contrib/rss.xml"),
    ("core", "https://www.drupal.org/security/core/rss.xml"),
    ("all", "https://www.drupal.org/security/all/rss.xml/advisories"),
]

ADVISORIES_URL = "https://www.drupal.org/security/advisories"
DB_FILE = "pipeline.db"

SA_ID_RE = re.compile(r"(SA-(?:CONTRIB|CORE|VDR)-\d{4}-\d+)", re.IGNORECASE)
CVE_RE = re.compile(r"(CVE-\d{4}-\d+)", re.IGNORECASE)
VERSION_RE = re.compile(r"(\d+\.x-\d+\.\d+|\d+\.\d+\.\d+)")

PROJECT_BLACKLIST = {'drupal', 'modules', 'themes', 'issues', 'project',
                     'project_module', 'project_theme', 'project_distribution',
                     'security', 'advisories'}


def _get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = _get_db()
    conn.execute("""CREATE TABLE IF NOT EXISTS advisories (
        sa_id TEXT PRIMARY KEY, type TEXT DEFAULT 'contrib',
        title TEXT, url TEXT,
        project_machine_name TEXT, severity TEXT, vuln_type TEXT,
        vulnerable_versions TEXT, fixed_version TEXT,
        cves TEXT, pub_date TEXT, has_fix_code INTEGER DEFAULT 0,
        scraped_at TEXT,
        diff_status TEXT DEFAULT 'pending',
        diff_vuln_tag TEXT, diff_fixed_tag TEXT, diff_file TEXT,
        error_message TEXT
    )""")
    conn.commit()
    conn.close()


def _parse_rss(label, url):
    results = []
    try:
        resp = requests.get(url, timeout=15, headers={"User-Agent": "DrupalBot/1.0"})
        resp.raise_for_status()
        raw = re.sub(r'<noscript[^>]*>.*?</noscript>', '', resp.text, flags=re.DOTALL|re.IGNORECASE)
        raw = re.sub(r'&(?!amp;|lt;|gt;|quot;|apos;|#\d+;)', '&amp;', raw)
        root = ElementTree.fromstring(raw)
    except Exception:
        return results

    for item in root.findall(".//item"):
        title = item.findtext("title", "")
        link = item.findtext("link", "")
        sa_m = SA_ID_RE.search(title)
        if not sa_m: continue
        results.append({"sa_id": sa_m.group(1), "type": label, "title": title, "url": link})
    return results


def _parse_listing_page(page_num):
    """Parse a single page of the security advisories listing."""
    url = f"{ADVISORIES_URL}?page={page_num}"
    try:
        resp = requests.get(url, timeout=15, headers={"User-Agent": "DrupalBot/1.0"})
        resp.raise_for_status()
        html = resp.text
    except Exception as e:
        print(f"  Error fetching listing page {page_num}: {e}")
        return []

    results = []
    # Find advisory links: /sa-contrib-2026-042 or /sa-core-2025-003
    links = re.findall(r'href="(/sa-(contrib|core)-\d{4}-\d+)"', html)
    for path, sa_type in links:
        sa_m = SA_ID_RE.search(path.upper().replace("/SA-", "SA-"))
        if not sa_m:
            # Construct SA ID from path
            sa_id = "SA-" + path[4:].upper().replace("-", "-", 2)
            # Fix: SA-CONTRIB-2026-042 not SA-CONTRIB2026-042
            parts = sa_id.split("-")
            if len(parts) >= 4:
                sa_id = f"SA-{parts[1]}-{parts[2]}-{parts[3]}"
        else:
            sa_id = sa_m.group(1)

        full_url = f"https://www.drupal.org{path}"
        title_el = re.search(rf'href="{re.escape(path)}"[^>]*>([^<]+)<', html)
        title = title_el.group(1).strip() if title_el else sa_id

        results.append({
            "sa_id": sa_id,
            "type": sa_type,
            "title": title,
            "url": full_url,
        })

    return results


def _parse_advisory_page(url):
    try:
        resp = requests.get(url, timeout=15, headers={"User-Agent": "DrupalBot/1.0"})
        resp.raise_for_status()
        html = resp.text
    except Exception:
        return {}

    data = {}
    hl = html.lower()

    # Project machine name — third /project/{name} link after "modules" and "themes"
    project_links = re.findall(
        r'href="(?:https?://www\.drupal\.org)?/project/([^"/]+)"', html)
    for candidate in project_links:
        if candidate not in PROJECT_BLACKLIST:
            data["project_machine_name"] = candidate
            break

    # CVEs
    cves = CVE_RE.findall(html)
    if cves: data["cves"] = ",".join(sorted(set(cves)))

    # Severity
    for kw, lbl in [("critical","Critical"),("moderately critical","Moderately Critical"),
                     ("less critical","Less Critical"),("not critical","Not Critical")]:
        if kw in hl: data["severity"] = lbl; break

    # Vuln type
    for vt in ["Cross Site Scripting","Access bypass","Information Disclosure",
               "SQL Injection","Cross Site Request Forgery","Remote Code Execution",
               "Arbitrary PHP code execution","Denial of Service","Open Redirect",
               "Server-Side Request Forgery","Improper Access Control",
               "Cache Poisoning","Insufficient Validation"]:
        if vt.lower() in hl: data["vuln_type"] = vt; break

    # Versions — grab all and identify vulnerable vs fixed
    all_vers = VERSION_RE.findall(html)
    release_vers = re.findall(r'/releases/(\d+\.x-\d+\.\d+|\d+\.\d+\.\d+)', html)

    # Fixed = latest release link
    if release_vers:
        data["fixed_version"] = release_vers[-1]
    elif all_vers:
        data["fixed_version"] = all_vers[-1]  # assume last version is fix

    # Vulnerable = any version NOT equal to fixed, or explicit affected-field content
    if "affected" in hl or "vulnerable" in hl:
        m = re.search(r'field-(?:affected|sa).{0,30}versions[^>]*>.{0,200}?</div>\s*<div[^>]*>(.*?)</div>',
                      html, re.IGNORECASE|re.DOTALL)
        if m:
            cleaned = m.group(1).replace("&lt;","<").replace("&gt;",">").replace("&amp;","&")
            vuln_vers = VERSION_RE.findall(cleaned)
            if vuln_vers:
                data["vulnerable_versions"] = ",".join(vuln_vers)

    # If no vulnerable versions extracted, find the one just before fix
    fix = data.get("fixed_version", "")
    if not data.get("vulnerable_versions") and all_vers and len(all_vers) > 1:
        for v in all_vers:
            if v != fix:
                data["vulnerable_versions"] = v
                break
    # If vuln == fix, clear it so extractor finds predecessor
    if data.get("vulnerable_versions") == fix:
        data["vulnerable_versions"] = ""
    # Remove fix version from vuln list if present
    if fix and data.get("vulnerable_versions"):
        vuln_list = [v.strip() for v in data["vulnerable_versions"].split(",") if v.strip() != fix]
        data["vulnerable_versions"] = ",".join(vuln_list) if vuln_list else ""

    return data


def scrape_advisories(project_root=None, max_pages=200):
    if project_root: os.chdir(project_root)
    init_db()
    conn = _get_db()

    existing = set(r[0] for r in conn.execute("SELECT sa_id FROM advisories").fetchall())
    all_sa = {}

    # RSS feeds (fast, gets recent SAs)
    print("Scraping Drupal.org Security Advisory RSS feeds...")
    for label, url in SA_RSS_FEEDS:
        items = _parse_rss(label, url)
        print(f"  [{label}] Found {len(items)} items")
        for item in items:
            if item["sa_id"] not in all_sa:
                all_sa[item["sa_id"]] = item

    # Crawl listing pages for historical SAs
    print(f"\nCrawling advisory listing pages (0-{max_pages-1})...")
    for page_num in range(max_pages):
        if page_num % 10 == 0:
            print(f"  Page {page_num}/{max_pages} (unique SAs so far: {len(all_sa)})")
        items = _parse_listing_page(page_num)
        if not items:
            print(f"  Page {page_num}: no items found, stopping.")
            break
        for item in items:
            if item["sa_id"] not in all_sa:
                all_sa[item["sa_id"]] = item
        time.sleep(0.2)  # Rate limiting

    print(f"\nTotal unique SAs discovered: {len(all_sa)}")

    # Parse each advisory page
    to_process = [(k,v) for k,v in all_sa.items() if k not in existing]
    print(f"New SAs to parse: {len(to_process)}")

    new = 0
    for i, (sa_id, data) in enumerate(to_process):
        if i % 50 == 0 and i > 0:
            print(f"  Progress: {i}/{len(to_process)}")
        time.sleep(0.15)
        page = _parse_advisory_page(data["url"])
        project = page.get("project_machine_name","")
        fixed = page.get("fixed_version","")
        has_fix = 1 if project and fixed else 0

        conn.execute("""INSERT OR REPLACE INTO advisories
            (sa_id, type, title, url, project_machine_name, severity, vuln_type,
             vulnerable_versions, fixed_version, cves, has_fix_code, scraped_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (sa_id, data["type"], data["title"], data["url"], project,
             page.get("severity",""), page.get("vuln_type",""),
             page.get("vulnerable_versions",""), fixed,
             page.get("cves",""), has_fix, time.strftime("%Y-%m-%dT%H:%M:%SZ")))
        new += 1
        conn.commit()  # Commit each row so we don't lose progress

    conn.commit()
    total = conn.execute("SELECT COUNT(*) FROM advisories").fetchone()[0]
    fixable = conn.execute("SELECT COUNT(*) FROM advisories WHERE has_fix_code=1").fetchone()[0]

    # Summary by vulnerability type
    vuln_types = conn.execute(
        "SELECT vuln_type, COUNT(*) as cnt FROM advisories WHERE vuln_type != '' GROUP BY vuln_type ORDER BY cnt DESC"
    ).fetchall()
    print(f"\nVulnerability type distribution:")
    for vt in vuln_types:
        print(f"  {vt['vuln_type']:35s} {vt['cnt']:>4}")

    # Summary by severity
    severities = conn.execute(
        "SELECT severity, COUNT(*) as cnt FROM advisories WHERE severity != '' GROUP BY severity ORDER BY cnt DESC"
    ).fetchall()
    print(f"\nSeverity distribution:")
    for s in severities:
        print(f"  {s['severity']:25s} {s['cnt']:>4}")

    samples = conn.execute("SELECT sa_id, project_machine_name, vulnerable_versions, fixed_version, vuln_type FROM advisories WHERE has_fix_code=1 ORDER BY sa_id DESC LIMIT 10").fetchall()
    print(f"\nSample SAs (most recent):")
    for s in samples:
        print(f"  {s['sa_id']:30s} {s['project_machine_name'] or '?':25s} vuln={s['vulnerable_versions'] or '?':20s} fix={s['fixed_version']}  {s['vuln_type']}")

    print(f"\nDatabase: {total} total ({new} new), {fixable} ready for diffs")
    print(f"Stored in: {DB_FILE}")
    conn.close()
