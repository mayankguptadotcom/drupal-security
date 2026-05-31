import json
import time
from drupal_api import fetch_issues, get_security_comments_for_issues

def main():
    print("Fetching recent issues to extract security reviews...")
    # Fetch 80 recent issues (about 1-2 months of review history)
    all_issues = []
    for page in range(2):
        print(f"Fetching page {page} of issues...")
        issues = fetch_issues(limit=50, page=page)
        if not issues:
            break
        all_issues.extend(issues)
        time.sleep(0.2)
        
    print(f"Fetched {len(all_issues)} issues.")
    
    # Extract comments in parallel
    security_comments_by_issue = get_security_comments_for_issues(all_issues, max_workers=6)
    
    # Save raw comments for manual extraction
    output_path = "raw_comments.json"
    with open(output_path, "w") as f:
        json.dump(security_comments_by_issue, f, indent=2)
        
    print(f"Successfully saved {len(security_comments_by_issue)} issues with security comments to {output_path}!")

if __name__ == "__main__":
    main()
