import json
import re

def analyze():
    print("Analyzing 656 scraped issues with security reviews...")
    with open("deep_raw_comments.json", "r") as f:
        data = json.load(f)
        
    print(f"Total issues loaded: {len(data)}")
    
    # We want to identify comments that focus on specific, advanced security issues:
    # E.g., CSRF bypass, session injection, dangerous functions like eval/unserialize,
    # settings.php hardcodings, or permission bypasses.
    
    keywords_targets = {
        "xss_sanitization": ["xss", "escape", "sanitize", "twig_escape", "filter_xss"],
        "sql_injection": ["sql", "db_query", "db_select", "select", "placeholder", "db_insert"],
        "access_check": ["access", "accesscheck", "route", "requirement", "permission"],
        "serialization_danger": ["serialize", "unserialize", "json_decode", "eval", "dangerous"],
        "tempstore_csrf": ["tempstore", "private", "session", "csrf", "token"]
    }
    
    matches = {k: [] for k in keywords_targets}
    
    for nid, issue in data.items():
        title = issue.get("title", "")
        url = issue.get("url", "")
        comments = issue.get("comments", [])
        
        for c in comments:
            body = c.get("body", "")
            body_lower = body.lower()
            
            for category, kws in keywords_targets.items():
                if any(kw in body_lower for kw in kws):
                    # Save the context
                    matches[category].append({
                        "nid": nid,
                        "title": title,
                        "url": url,
                        "author": c.get("author"),
                        "text": body
                    })
                    
    for category, items in matches.items():
        print(f"Category '{category}': found {len(items)} matching comments.")
        
    # Let's save a summary of unique points
    summary_path = "high_signal_summary.json"
    with open(summary_path, "w") as out:
        json.dump(matches, out, indent=2)
        
    print(f"Saved matched summaries to {summary_path}!")

if __name__ == "__main__":
    analyze()
