"""
scrape_advisories.py — Drupal.org SA scraper with project name and version extraction.

Uses RSS feeds + advisory page HTML parsing. Extracts project machine names
by filtering /project/{name} links and resolving versions from structured
fields + release links.
"""

import os, re, time, sqlite3
from xml.etree import ElementTree
import requests

SA_RSS_FEEDS = [
    ("contrib", "https://www.drupal.org/security/contrib/rss.xml"),
    ("core", "https://www.drupal.org/security/core/rss.xml"),
]

DB_FILE = "pipeline.db"

SA_ID_RE = re.compile(r"(SA-(?:CONTRIB|CORE)-\d{4}-\d+)", re.IGNORECASE)
CVE_RE = re.compile(r"(CVE-\d{4}-\d+)", re.IGNORECASE)
VERSION_RE = re.compile(r"(\d+\.x-\d+\.\d+|\d+\.\d+\.\d+)")

PROJECT_BLACKLIST = {'drupal', 'modules', 'themes', 'issues', 'project',
                     'project_module', 'project_theme', 'project_distribution'}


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
               "Server-Side Request Forgery","Improper Access Control"]:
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


def scrape_advisories(project_root=None, max_pages=3):
    if project_root: os.chdir(project_root)
    init_db()
    conn = _get_db()

    existing = set(r[0] for r in conn.execute("SELECT sa_id FROM advisories").fetchall())
    all_sa = {}

    # RSS feeds
    print("Scraping Drupal.org Security Advisory RSS feeds...")
    for label, url in SA_RSS_FEEDS:
        items = _parse_rss(label, url)
        print(f"  [{label}] Found {len(items)} items")
        for item in items:
            if item["sa_id"] not in all_sa:
                all_sa[item["sa_id"]] = item

    # API pagination for depth
    if len(all_sa) < 200:
        print(f"Total unique SAs from feeds: {len(all_sa)} — fetching API history...")
        for page in range(max_pages):
            try:
                resp = requests.get("https://www.drupal.org/api-d7/node.json",
                    params={"type": "security_advisory", "limit": 100, "page": page},
                    timeout=15, headers={"User-Agent": "DrupalBot/1.0"})
                nodes = resp.json().get("list", [])
                if not nodes: break
                for node in nodes:
                    sa_id = node.get("field_sa_identifier","")
                    if not sa_id: continue
                    if sa_id not in all_sa:
                        all_sa[sa_id] = {"sa_id": sa_id,
                            "type": "contrib" if "CONTRIB" in sa_id else "core",
                            "title": node.get("title",""),
                            "url": node.get("url", f"https://www.drupal.org/node/{node['nid']}")}
                print(f"  Page {page}: {len(nodes)} nodes, unique: {len(all_sa)}")
            except Exception: pass
            time.sleep(0.3)

    # Parse each advisory page
    to_process = [(k,v) for k,v in all_sa.items() if k not in existing]
    print(f"\nParsing {len(to_process)} advisory pages...")

    new = 0
    for i, (sa_id, data) in enumerate(to_process):
        if i % 25 == 0 and i > 0: print(f"  Progress: {i}/{len(to_process)}")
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

    conn.commit()
    total = conn.execute("SELECT COUNT(*) FROM advisories").fetchone()[0]
    fixable = conn.execute("SELECT COUNT(*) FROM advisories WHERE has_fix_code=1").fetchone()[0]

    samples = conn.execute("SELECT sa_id, project_machine_name, vulnerable_versions, fixed_version, vuln_type FROM advisories WHERE has_fix_code=1 LIMIT 10").fetchall()
    print(f"\nSample SAs:")
    for s in samples:
        print(f"  {s['sa_id']:30s} {s['project_machine_name'] or '?':25s} vuln={s['vulnerable_versions'] or '?':20s} fix={s['fixed_version']}  {s['vuln_type']}")

    print(f"\nDatabase: {total} total ({new} new), {fixable} ready for diffs")
    print(f"Stored in: {DB_FILE}")
    conn.close()
