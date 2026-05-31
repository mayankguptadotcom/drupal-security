import json

def search_csrf():
    with open("high_signal_summary.json", "r") as f:
        data = json.load(f)
        
    print("\n=== ADVANCED SEARCH: CSRF & API bypass ===")
    count = 0
    for cat, items in data.items():
        for item in items:
            text_lower = item["text"].lower()
            if "csrf" in text_lower or "bypass" in text_lower or "untrusted" in text_lower:
                if any(k in item["title"] for k in ["Momento", "Taxonaut", "Auto Taxonomy Menu"]):
                    continue
                print(f"\n[{cat}] NID: {item['nid']}, Title: {item['title']}, URL: {item['url']}")
                print(f"Author: {item['author']}")
                print(f"Text: {item['text'][:1200]}...")
                count += 1
                if count >= 4:
                    return

if __name__ == "__main__":
    search_csrf()
