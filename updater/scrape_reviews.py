"""
scrape_reviews.py — Data-only scraper for Drupal.org project application reviews.

Fetches issues and security-relevant comments from Drupal.org, then writes them
to scraped_reviews.json for analysis by the AI agent. No LLM calls are made here.
"""

import json
import os
import time
from drupal_api import fetch_issues, get_security_comments_for_issues
from fetch_issues import fetch_rss_issues

OUTPUT_PATH = "../scraped_reviews.json"


def scrape_historical(pages_count=6, issues_per_page=50, start_page=0):
    """
    Scrape a range of project application issue pages and their security
    comments, writing results to scraped_reviews.json.

    Args:
        pages_count:    Number of pages to fetch.
        issues_per_page: Issues per API page (max 50).
        start_page:     First page index to fetch (0-based). Use this to
                        continue past previously processed pages.
                        e.g. start_page=20, pages_count=20 → pages 20-39.
    """
    end_page = start_page + pages_count
    print(f"--- Scraping Historical Reviews (pages {start_page}–{end_page - 1}, {issues_per_page} issues/page) ---")

    all_issues = []
    for page in range(start_page, end_page):
        print(f"Fetching page {page}...")
        issues = fetch_issues(limit=issues_per_page, page=page)
        if not issues:
            print("No more issues returned.")
            break
        all_issues.extend(issues)
        time.sleep(0.2)

    print(f"Fetched {len(all_issues)} issues total.")
    _extract_and_write(all_issues)


def scrape_recent():
    """
    Scrape the current RSS feed of project application reviews and write
    security-relevant comments to scraped_reviews.json.
    """
    print("--- Scraping Recent Reviews (RSS feed) ---")
    issues = fetch_rss_issues()
    if not issues:
        print("No issues found in RSS feed.")
        return
    _extract_and_write(issues)


def _extract_and_write(issues):
    """
    Shared helper: filter issues for security comments and write output.
    """
    security_comments_by_issue = get_security_comments_for_issues(issues, max_workers=6)
    print(f"Found {len(security_comments_by_issue)} issues with security-relevant comments.")

    if not security_comments_by_issue:
        print("No security-relevant comments found.")
        return

    # Serialise to a clean list format for easy agent consumption
    output = []
    for nid, data in security_comments_by_issue.items():
        output.append({
            "nid": nid,
            "title": data["title"],
            "url": data["url"],
            "top_reviewer_tier": data.get("top_reviewer_tier", "public"),
            "security_comments": [
                {
                    "author": c["author"],
                    "reviewer_tier": c.get("reviewer_tier", "public"),
                    "body": c["body"],
                    "created": c.get("created"),
                }
                for c in data["comments"]
            ],
        })

    with open(OUTPUT_PATH, "w") as f:
        json.dump(output, f, indent=2)

    abs_path = os.path.abspath(OUTPUT_PATH)
    print(f"\nScraped {len(output)} issues → written to: {abs_path}")
    print("\nNext steps:")
    print("  1. Your AI agent will read scraped_reviews.json and dynamic_rules.json")
    print("  2. The agent extracts new rules (it IS the LLM — no API key needed)")
    print("  3. The agent updates dynamic_rules.json")
    print("  4. Run: ./run_updater.py --compile  to rebuild SKILL.md")
