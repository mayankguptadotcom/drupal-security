import json

def print_samples():
    with open("high_signal_summary.json", "r") as f:
        data = json.load(f)
        
    print("\n=== SAMPLES OF 'serialization_danger' ===")
    for idx, item in enumerate(data.get("serialization_danger", [])[:3], 1):
        print(f"\nSample {idx} (NID: {item['nid']}, Title: {item['title']}, URL: {item['url']})")
        print(f"Author: {item['author']}")
        print(f"Text snippet: {item['text'][:1200]}...")
        
    print("\n=== SAMPLES OF 'tempstore_csrf' ===")
    for idx, item in enumerate(data.get("tempstore_csrf", [])[:3], 1):
        print(f"\nSample {idx} (NID: {item['nid']}, Title: {item['title']}, URL: {item['url']})")
        print(f"Author: {item['author']}")
        print(f"Text snippet: {item['text'][:1200]}...")

if __name__ == "__main__":
    print_samples()
