import requests
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

DRUPAL_API_BASE = "https://www.drupal.org/api-d7"
PROJECT_APPLICATIONS_NID = "1025112"

# ---------------------------------------------------------------------------
# Reviewer credibility registry
# ---------------------------------------------------------------------------
# Drupal Security Team members and well-known, prolific application reviewers
# who consistently give high-quality, technically accurate security feedback.
# When a comment comes from one of these accounts the extracted rule receives
# a "high" confidence boost regardless of other signals.
#
# How to update this list:
#   - Drupal Security Team roster: https://www.drupal.org/drupal-security-team
#   - Project Application reviewers: https://www.drupal.org/project/projectapplications
#   Add Drupal.org usernames (lowercase) as you discover trusted contributors.
DRUPAL_SECURITY_TEAM = frozenset(
    [
        # Core Drupal Security Team (public roster as of 2025)
        "greggles", "mlhess", "cilefen", "drumm", "hestenet",
        "catch", "alwaysworking", "dsnopek", "droplet", "tim.plunkett",
        "mglaman", "volkswagenchick", "pwolanin", "dsnopek",
        # Prolific & trusted application security reviewers
        "nicxvan", "rfay", "johnath", "dpi", "klausi",
    ]
)

# Reviewers who are active in the projectapplications queue but whose feedback
# should be treated as community-level (not security team level).
# Leave empty — absence from DRUPAL_SECURITY_TEAM is sufficient signal.
# This constant exists as a hook for future tiered weighting.
TRUSTED_COMMUNITY_REVIEWERS: frozenset = frozenset()


def get_reviewer_tier(username: str) -> str:
    """
    Return the credibility tier for a given Drupal.org username.

    Tiers:
      "security_team"  — Drupal Security Team member (highest trust)
      "community"      — Known trusted community reviewer
      "public"         — General commenter (default)
    """
    name = (username or "").lower().strip()
    if name in DRUPAL_SECURITY_TEAM:
        return "security_team"
    if name in TRUSTED_COMMUNITY_REVIEWERS:
        return "community"
    return "public"

SECURITY_KEYWORDS = [
    "security", "exploit", "vulnerab", "xss", "csrf", "sqli", "injection", 
    "sanit", "escape", "access check", "bypass", "permission", "auth", 
    "token", "encode", "db_query", "db_select", "database query", "concatenate",
    "accesscheck", "route access", "custom_access", "Html::escape", "Xss::filter",
    "UrlHelper", "stripDangerous", "render", "unsafe", "insecure", "malicious",
    "session", "privilege", "roles"
]

def contains_security_context(text):
    if not text:
        return False
    text_lower = text.lower()
    return any(keyword in text_lower for keyword in SECURITY_KEYWORDS)

def fetch_issues(limit=50, page=0):
    """
    Fetch a page of project application issues from Drupal.org REST API.
    """
    url = f"{DRUPAL_API_BASE}/node.json"
    params = {
        "type": "project_issue",
        "field_project": PROJECT_APPLICATIONS_NID,
        "limit": limit,
        "sort": "changed",
        "direction": "DESC",
        "page": page
    }
    try:
        response = requests.get(url, params=params, timeout=15)
        response.raise_for_status()
        data = response.json()
        return data.get("list", [])
    except Exception as e:
        print(f"Error fetching issues on page {page}: {e}")
        return []

def fetch_comments_for_issue(issue_nid):
    """
    Fetch all comment bodies for a given issue.
    """
    url = f"{DRUPAL_API_BASE}/comment.json"
    params = {
        "node": issue_nid,
        "limit": 100
    }
    comments = []
    page = 0
    while True:
        try:
            params["page"] = page
            response = requests.get(url, params=params, timeout=15)
            response.raise_for_status()
            data = response.json()
            comment_list = data.get("list", [])
            if not comment_list:
                break
            for c in comment_list:
                body_field = c.get("comment_body")
                body = ""
                if isinstance(body_field, dict):
                    body = body_field.get("value", "")
                elif isinstance(body_field, list) and len(body_field) > 0:
                    if isinstance(body_field[0], dict):
                        body = body_field[0].get("value", "")
                    else:
                        body = str(body_field[0])
                        
                author = c.get("name", "anonymous")
                cid = c.get("cid")
                comments.append({
                    "cid": cid,
                    "author": author,
                    "reviewer_tier": get_reviewer_tier(author),
                    "body": body,
                    "created": c.get("created")
                })
            # If there's no next page, or we received fewer than limit, we are done
            if "next" not in data or len(comment_list) < params["limit"]:
                break
            page += 1
            time.sleep(0.1) # Be gentle on Drupal.org
        except Exception as e:
            print(f"Error fetching comments for issue {issue_nid} on page {page}: {e}")
            break
    return comments

def get_security_comments_for_issues(issues, max_workers=5):
    """
    Fetch and filter security comments for a list of issues using a thread pool.
    """
    results = {}
    total = len(issues)
    print(f"Starting comment extraction for {total} issues...")
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_issue = {
            executor.submit(fetch_comments_for_issue, issue["nid"]): issue 
            for issue in issues
        }
        
        completed_count = 0
        for future in as_completed(future_to_issue):
            issue = future_to_issue[future]
            issue_nid = issue["nid"]
            completed_count += 1
            if completed_count % 10 == 0 or completed_count == total:
                print(f"Progress: {completed_count}/{total} issues fetched.")
            
            try:
                comments = future.result()
                # Filter for comments that are relevant to security
                security_comments = [c for c in comments if contains_security_context(c["body"])]

                if security_comments:
                    # Determine the highest reviewer tier present in this issue's comments.
                    # Order: security_team > community > public
                    tier_rank = {"security_team": 2, "community": 1, "public": 0}
                    top_tier = max(
                        security_comments,
                        key=lambda c: tier_rank.get(c.get("reviewer_tier", "public"), 0),
                    ).get("reviewer_tier", "public")

                    results[issue_nid] = {
                        "title": issue["title"],
                        "url": issue.get("url", f"https://www.drupal.org/node/{issue_nid}"),
                        "top_reviewer_tier": top_tier,
                        "comments": security_comments,
                    }
                time.sleep(0.1)  # Throttling to protect the server
            except Exception as e:
                print(f"Exception retrieving comments for issue {issue_nid}: {e}")
                
    return results
