import os
import json
import time
from drupal_api import fetch_issues, get_security_comments_for_issues
from llm_extractor import extract_new_rules, generate_prompt_markdown
from build_skill import build_skill
from rule_dedup import filter_new_rules

DB_PATH = "../dynamic_rules.json"

def batch_dict(data, size):
    """
    Split a dictionary into smaller batches.
    """
    it = iter(data)
    for i in range(0, len(data), size):
        yield {k: data[k] for k in islice(it, size)}

# Let's import islice from itertools
from itertools import islice

def seed_historical_rules(pages_count=6, issues_per_page=50, batch_size=15):
    """
    Paginates through recent project applications, extracts security reviews,
    and either sends them to Gemini (if API key present) or generates a prompt for the user.
    """
    print(f"--- Seeding Historical Security Rules ---")
    print(f"Target: Scanning {pages_count} pages of {issues_per_page} issues (up to {pages_count * issues_per_page} issues).")
    
    # 1. Fetch Issues
    all_issues = []
    for page in range(pages_count):
        print(f"Fetching page {page} of issues...")
        issues = fetch_issues(limit=issues_per_page, page=page)
        if not issues:
            print("No more issues returned.")
            break
        all_issues.extend(issues)
        time.sleep(0.2) # Throttling
        
    print(f"Successfully fetched {len(all_issues)} issues from the applications queue.")
    
    # 2. Extract Security-Related Comments
    security_comments_by_issue = get_security_comments_for_issues(all_issues, max_workers=6)
    print(f"Found {len(security_comments_by_issue)} issues with comments matching security keywords.")
    
    if not security_comments_by_issue:
        print("No security-related comments found in the fetched issues.")
        return
        
    # 3. Load Existing Rules
    current_rules = []
    if os.path.exists(DB_PATH):
        try:
            with open(DB_PATH, "r") as f:
                current_rules = json.load(f)
        except Exception:
            current_rules = []
            
    # 4. Check API Key
    has_key = bool(os.environ.get("GEMINI_API_KEY"))
    
    if not has_key:
        print("\n[KEYLESS MODE] No GEMINI_API_KEY detected. Generating copy-paste LLM prompt...")
        prompt_content = generate_prompt_markdown(current_rules, security_comments_by_issue)
        prompt_file = "../updater_prompt.md"
        with open(prompt_file, "w") as f:
            f.write(prompt_content)
        print(f"Success! Standalone prompt generated at: {os.path.abspath(prompt_file)}")
        print("Please:")
        print(" 1. Copy the contents of 'updater_prompt.md'")
        print(" 2. Paste them into any LLM of your choice (Gemini, Claude, ChatGPT, etc.)")
        print(" 3. Save the LLM's JSON array output into 'dynamic_rules.json'")
        print(" 4. Run './run_updater.py --compile' to generate your updated SKILL.md!")
        return

    # 5. Batch and Process with LLM
    print(f"Processing in batches of {batch_size} issues to optimize LLM performance...")
    new_extracted_count = 0
    
    for i, batch in enumerate(batch_dict(security_comments_by_issue, batch_size), 1):
        print(f"\n--- Processing LLM Batch {i} ({len(batch)} issues) ---")
        new_rules = extract_new_rules(current_rules, batch)
        if new_rules:
            print(f"Extracted {len(new_rules)} new rules from batch {i}!")
            # Semantic dedup: rejects paraphrases of existing rules, not just identical titles
            unique_new = filter_new_rules(new_rules, current_rules)
            if unique_new:
                current_rules.extend(unique_new)
                new_extracted_count += len(unique_new)
                with open(DB_PATH, "w") as f:
                    json.dump(current_rules, f, indent=2)
                print(f"Accepted {len(unique_new)} unique rule(s) from batch {i} (rejected {len(new_rules) - len(unique_new)} as duplicates).")
            else:
                print(f"All rules from batch {i} were detected as duplicates — skipping.")
        else:
            print(f"No new rules extracted from batch {i}.")
            
        time.sleep(1.0) # Rate limiting friendly
        
    print(f"\nSuccessfully finished seeding! Extracted {new_extracted_count} new dynamic rules.")
    
    # 6. Build SKILL.md
    build_skill()

if __name__ == "__main__":
    seed_historical_rules()
