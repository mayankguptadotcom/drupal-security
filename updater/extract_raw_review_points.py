import json
import re
from bs4 import BeautifulSoup

def extract_clean_points():
    with open("raw_comments.json", "r") as f:
        data = json.load(f)
        
    extracted_points = []
    
    for nid, issue in data.items():
        title = issue.get("title", "")
        url = issue.get("url", "")
        comments = issue.get("comments", [])
        
        for comment in comments:
            author = comment.get("author", "")
            body = comment.get("body", "")
            
            # Skip automated thank you messages
            if "Thank you for applying!" in body or "Issue priorities" in body:
                continue
                
            soup = BeautifulSoup(body, "html.parser")
            
            # Find bullet points or code blocks
            bullets = soup.find_all("li")
            code_blocks = soup.find_all("pre")
            
            if bullets or code_blocks:
                clean_text = soup.get_text()
                # Clean up multiple newlines
                clean_text = re.sub(r'\n+', '\n', clean_text).strip()
                
                # Check if it contains some typical review words
                if any(kw in clean_text.lower() for kw in ["standard", "security", "xss", "csrf", "query", "inject", "escape", "access"]):
                    extracted_points.append({
                        "nid": nid,
                        "title": title,
                        "url": url,
                        "author": author,
                        "points": clean_text[:1500] # Grab first 1500 chars of high signal text
                    })
                    
    print(f"Extracted {len(extracted_points)} high signal review snippets!")
    with open("high_signal_reviews.json", "w") as out:
        json.dump(extracted_points, out, indent=2)

if __name__ == "__main__":
    extract_clean_points()
