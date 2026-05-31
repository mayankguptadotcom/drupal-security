import json

def search_advanced():
    with open("high_signal_summary.json", "r") as f:
        data = json.load(f)
        
    print("\n=== ADVANCED SEARCH: unserialize / eval / tempstore ===")
    count = 0
    # Search across all categories
    for cat, items in data.items():
        for item in items:
            text_lower = item["text"].lower()
            if "unserialize" in text_lower or "eval(" in text_lower or "tempstore" in text_lower or "private_tempstore" in text_lower:
                print(f"\n[{cat}] NID: {item['nid']}, Title: {item['title']}, URL: {item['url']}")
                print(f"Author: {item['author']}")
                print(f"Text: {item['text'][:1500]}...")
                count += 1
                if count >= 4:
                    return

if __name__ == "__main__":
    search_advanced()
