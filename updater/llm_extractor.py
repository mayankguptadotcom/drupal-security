import os
import json
import google.generativeai as genai

MODEL_NAME = "gemini-1.5-flash"

SYSTEM_PROMPT = """
You are an expert Drupal Security Reviewer and static analysis engineer.
Your task is to analyze security review comments from the Drupal.org project applications queue and extract concrete, actionable security coding rules that custom Drupal modules must follow.

You will be provided with:
1. The list of existing rules (to avoid duplicates or redundancies).
2. A batch of filtered comments from recent Drupal.org security reviews.

For each security review comment, identify if it contains a security recommendation or best practice that:
- Is NOT already covered by the existing rules.
- Is specific to Drupal APIs (e.g., database abstraction, XSS/sanitization, access checks, form api, security bypasses).
- Is actionable (e.g., "Use route requirement X", "Do not do Y in controllers", "Use service Z instead of calling global \\Drupal").
- Is NOT just a simple coding style warning (e.g., indentation, missing docblocks, unless they directly cause a PHPStan/Security issue).

If you find such a recommendation, formulate it as a structured rule:
- **title**: A concise title of the rule (e.g., "Do not bypass entity access checks in entity queries").
- **description**: A clear explanation of the security risk and why this rule exists.
- **insecure_example**: Code snippet demonstrating the insecure pattern.
- **secure_example**: Code snippet demonstrating the secure pattern.
- **source_url**: The Drupal.org issue URL where this review feedback was found.

Output must be a valid JSON list of objects matching the above schema. If no new rules are found, return an empty list `[]`. Do not return any other text, markdown formatting, or explanations outside of the JSON block.
"""

def extract_new_rules(current_rules, new_issue_data):
    """
    Passes current rules and new comments to the Gemini API to extract new, unique security rules.
    """
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        print("Warning: GEMINI_API_KEY environment variable not set. Skipping LLM rule extraction.")
        return []

    genai.configure(api_key=api_key)
    model = genai.GenerativeModel(
        model_name=MODEL_NAME,
        system_instruction=SYSTEM_PROMPT
    )

    # Format the input data
    formatted_current_rules = json.dumps(current_rules, indent=2)
    
    # Format new issue comments for the LLM
    new_comments_str = ""
    for nid, data in new_issue_data.items():
        tier = data.get("top_reviewer_tier", "public")
        tier_label = {
            "security_team": "⭐ Drupal Security Team reviewer present",
            "community": "✓ Trusted community reviewer present",
            "public": "General community",
        }.get(tier, "General community")
        new_comments_str += f"\n--- Issue NID: {nid} [{tier_label}] ---\n"
        new_comments_str += f"Title: {data['title']}\n"
        new_comments_str += f"URL: {data['url']}\n"
        new_comments_str += "Security Comments:\n"
        for idx, comment in enumerate(data["comments"], 1):
            comment_tier = comment.get("reviewer_tier", "public")
            author_label = comment["author"]
            if comment_tier == "security_team":
                author_label += " [Security Team]"
            elif comment_tier == "community":
                author_label += " [Trusted Reviewer]"
            new_comments_str += f"[{idx}] {author_label}: {comment['body']}\n"

    prompt = f"""
Existing Rules (DO NOT DUPLICATE THESE):
{formatted_current_rules}

New Review Comments to Analyze:
{new_comments_str}

Extract any new unique security rules from the comments above and return them in JSON format as a list of objects.
"""

    try:
        response = model.generate_content(
            prompt,
            generation_config={"response_mime_type": "application/json"}
        )
        
        raw_text = response.text.strip()
        new_rules = json.loads(raw_text)
        return new_rules
    except Exception as e:
        print(f"Error calling Gemini API: {e}")
        return []

def generate_prompt_markdown(current_rules, new_issue_data):
    """
    Generates a full Markdown prompt that the user can copy-paste into any LLM.
    """
    formatted_current_rules = json.dumps(current_rules, indent=2)
    
    new_comments_str = ""
    for nid, data in new_issue_data.items():
        tier = data.get("top_reviewer_tier", "public")
        tier_label = {
            "security_team": "⭐ Drupal Security Team reviewer present",
            "community": "✓ Trusted community reviewer present",
            "public": "General community",
        }.get(tier, "General community")
        new_comments_str += f"\n--- Issue NID: {nid} [{tier_label}] ---\n"
        new_comments_str += f"Title: {data['title']}\n"
        new_comments_str += f"URL: {data['url']}\n"
        new_comments_str += "Security Comments:\n"
        for idx, comment in enumerate(data["comments"], 1):
            comment_tier = comment.get("reviewer_tier", "public")
            author_label = comment["author"]
            if comment_tier == "security_team":
                author_label += " [Security Team]"
            elif comment_tier == "community":
                author_label += " [Trusted Reviewer]"
            new_comments_str += f"[{idx}] {author_label}: {comment['body']}\n"
            
    prompt = f"""# Drupal Security Rule Extraction Prompt

Please copy the entirety of this file and paste it into any advanced LLM of your choice (e.g. Gemini, Claude, or ChatGPT).

---

## Instructions (System Prompt)
{SYSTEM_PROMPT.strip()}

---

## Existing Rules (Do NOT Duplicate These)
```json
{formatted_current_rules}
```

---

## New Review Comments to Analyze
{new_comments_str}

---

## Expected Output Format
Analyze the comments above, identify any new secure coding rules, and output them in a valid JSON list format. Return ONLY the JSON array.
"""
    return prompt

