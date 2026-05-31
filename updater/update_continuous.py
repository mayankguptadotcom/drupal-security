import os
import json
import time
from fetch_issues import fetch_rss_issues
from drupal_api import get_security_comments_for_issues
from llm_extractor import extract_new_rules, generate_prompt_markdown
from build_skill import build_skill
from rule_dedup import filter_new_rules

DB_PATH = "../dynamic_rules.json"

def run_continuous_update():
    """
    Continuous updater meant to run on cron. Fetches RSS feed, extracts comments,
    and either runs Gemini API (if key present) or outputs a prompt for copy-pasting.
    """
    print("--- Starting Continuous Drupal Security Skill Update ---")
    
    # 1. Fetch recent issues from RSS
    issues = fetch_rss_issues()
    if not issues:
        print("No issues found in RSS feed. Exiting.")
        return
        
    # 2. Get security comments
    security_comments_by_issue = get_security_comments_for_issues(issues, max_workers=5)
    print(f"Found {len(security_comments_by_issue)} issues with security comments in the RSS feed.")
    
    if not security_comments_by_issue:
        print("No security-relevant comments found in the RSS batch. Done.")
        return
        
    # 3. Load existing rules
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

    # 5. Extract new rules using Gemini LLM
    print("Analyzing recent comments using Gemini LLM...")
    new_rules = extract_new_rules(current_rules, security_comments_by_issue)
    
    if new_rules:
        print(f"Extracted {len(new_rules)} new rules from the RSS comments!")
        unique_new = filter_new_rules(new_rules, current_rules)
        if unique_new:
            current_rules.extend(unique_new)
            with open(DB_PATH, "w") as f:
                json.dump(current_rules, f, indent=2)
            print(f"Appended {len(unique_new)} new rule(s) (rejected {len(new_rules) - len(unique_new)} as duplicates).")
            build_skill()
        else:
            print("No new unique rules were found; all extracted rules were semantic duplicates.")
    else:
        print("No new rules extracted.")
        
    print("Continuous update complete!")

if __name__ == "__main__":
    run_continuous_update()
