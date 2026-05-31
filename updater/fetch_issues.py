import requests
import xml.etree.ElementTree as ET
import re

RSS_URL = "https://www.drupal.org/project/issues/rss/projectapplications?categories=All"

def get_issue_nid_from_url(url):
    """
    Extract issue Node ID (NID) from a Drupal issue URL or GUID.
    Example: https://www.drupal.org/project/projectapplications/issues/3591523
    Returns '3591523'
    """
    match = re.search(r'/issues/(\d+)', url)
    if match:
        return match.group(1)
    match_nid = re.search(r'/node/(\d+)', url)
    if match_nid:
        return match_nid.group(1)
    return None

def fetch_rss_issues():
    """
    Fetch and parse the Drupal project applications RSS feed.
    Returns a list of issue dicts containing 'nid', 'title', and 'url'.
    """
    print(f"Polling Drupal.org RSS feed: {RSS_URL}")
    try:
        response = requests.get(RSS_URL, timeout=15)
        response.raise_for_status()
        
        # Parse XML — Python's ElementTree does NOT expand external entities or
        # load external DTDs, so it is not vulnerable to XXE by default. No
        # additional flag (equivalent to LIBXML_NONET) is needed here.
        # See: https://docs.python.org/3/library/xml.etree.elementtree.html#xml-vulnerabilities
        root = ET.fromstring(response.content)
        items = root.findall(".//item")
        
        issues = []
        for item in items:
            title = item.find("title").text if item.find("title") is not None else "Unknown Title"
            link = item.find("link").text if item.find("link") is not None else ""
            guid = item.find("guid").text if item.find("guid") is not None else ""
            
            nid = get_issue_nid_from_url(link) or get_issue_nid_from_url(guid)
            if nid:
                issues.append({
                    "nid": nid,
                    "title": title,
                    "url": link or guid
                })
                
        print(f"Successfully retrieved {len(issues)} issues from the RSS feed.")
        return issues
    except Exception as e:
        print(f"Error fetching/parsing RSS: {e}")
        return []

if __name__ == "__main__":
    issues = fetch_rss_issues()
    for idx, iss in enumerate(issues[:5], 1):
        print(f"[{idx}] NID: {iss['nid']} - Title: {iss['title']}")
