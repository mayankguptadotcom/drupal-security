import json
import time
from bs4 import BeautifulSoup
from drupal_api import fetch_issues, fetch_comments_for_issue, contains_security_context

HIGH_SIGNAL_REVIEWERS = [
    "avpaderno", "vishal.kadam", "dww", "batigolix", "bbu23", "seonic", "scontzen", "circuitcipher"
]

def main():
    print("--- DEEP SCRAPER: Scanning 1,000 Recent Project Applications ---")
    
    # 1. Fetch 1,000 Issues (20 pages of 50 issues)
    all_issues = []
    pages_count = 20
    issues_per_page = 50
    
    for page in range(pages_count):
        print(f"Fetching page {page + 1}/{pages_count} of issues from Drupal.org...")
        issues = fetch_issues(limit=issues_per_page, page=page)
        if not issues:
            print("No more issues found.")
            break
        all_issues.extend(issues)
        time.sleep(0.15) # Gentle throttling
        
    total_issues = len(all_issues)
    print(f"Retrieved {total_issues} issues in total.")
    
    # 2. Parallel Comment Fetching & Filtering (using ThreadPool)
    from concurrent.futures import ThreadPoolExecutor, as_completed
    
    results = {}
    print(f"Starting parallel comment fetch using ThreadPool (8 workers)...")
    
    with ThreadPoolExecutor(max_workers=8) as executor:
        future_to_issue = {
            executor.submit(fetch_comments_for_issue, issue["nid"]): issue 
            for issue in all_issues
        }
        
        completed = 0
        for future in as_completed(future_to_issue):
            issue = future_to_issue[future]
            nid = issue["nid"]
            completed += 1
            if completed % 50 == 0 or completed == total_issues:
                print(f"Progress: {completed}/{total_issues} issues processed.")
                
            try:
                comments = future.result()
                high_signal_comments = []
                
                for c in comments:
                    author = c["author"]
                    body = c["body"]
                    
                    # Ignore boilerplate/templates
                    if "Thank you for applying!" in body or "Issue priorities" in body:
                        continue
                        
                    # Check if it contains security keywords or is posted by a prominent reviewer
                    if contains_security_context(body) or author in HIGH_SIGNAL_REVIEWERS:
                        soup = BeautifulSoup(body, "html.parser")
                        bullets = soup.find_all("li")
                        code_blocks = soup.find_all("pre")
                        
                        # We only keep the comment if it has structure (bullets or code blocks)
                        # which represents an actual code review rather than chitchat.
                        if bullets or code_blocks:
                            # Clean HTML tags to plain text to make it extremely readable
                            text = soup.get_text().strip()
                            high_signal_comments.append({
                                "cid": c["cid"],
                                "author": author,
                                "body": text[:2000] # Limit size per comment
                            })
                            
                if high_signal_comments:
                    results[nid] = {
                        "title": issue["title"],
                        "url": issue.get("url", f"https://www.drupal.org/node/{nid}"),
                        "comments": high_signal_comments
                    }
                    
                time.sleep(0.05) # Settle down rate-limiter
            except Exception as e:
                print(f"Error processing issue {nid}: {e}")
                
    # 3. Save findings to a local deep file
    output_path = "deep_raw_comments.json"
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)
        
    print(f"\nCompleted Deep Scraping!")
    print(f"Found {len(results)} issues with actionable, high-signal security review comments.")
    print(f"Saved aggregated output to {output_path}!")

if __name__ == "__main__":
    main()
