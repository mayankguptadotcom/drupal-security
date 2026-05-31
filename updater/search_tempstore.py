import json

def search_tempstore():
    with open("high_signal_summary.json", "r") as f:
        data = json.load(f)
        
    print("\n=== ADVANCED SEARCH: tempstore ===")
    count = 0
    for cat, items in data.items():
        for item in items:
            text_lower = item["text"].lower()
            if "tempstore" in text_lower or "private_tempstore" in text_lower:
                # Let's skip Momento if it was already matched
                if "Momento" in item["title"]:
                    continue
                print(f"\n[{cat}] NID: {item['nid']}, Title: {item['title']}, URL: {item['url']}")
                print(f"Author: {item['author']}")
                print(f"Text: {item['text'][:1200]}...")
                count += 1
                if count >= 3:
                    return

if __name__ == "__main__":
    search_tempstore()
