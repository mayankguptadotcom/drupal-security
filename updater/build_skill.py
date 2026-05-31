import os
import json

def format_rules_to_markdown(rules):
    """
    Format list of rule dicts into readable markdown.
    """
    if not rules:
        return "*No dynamic rules currently loaded.*"

    markdown_parts = []
    for idx, rule in enumerate(rules, 1):
        title = rule.get("title", f"Rule {idx}")
        desc = rule.get("description", "No description provided.")
        insecure = rule.get("insecure_example", "").strip()
        secure = rule.get("secure_example", "").strip()
        source = rule.get("source_url", "")
        date_added = rule.get("date_added", "")
        source_author = rule.get("source_author", "")
        confidence = rule.get("confidence", "")

        part = f"### {idx}. {title}\n\n"
        part += f"**Description**:\n{desc}\n\n"

        if insecure:
            part += f"**Insecure Example**:\n```php\n{insecure}\n```\n\n"

        if secure:
            part += f"**Secure Example**:\n```php\n{secure}\n```\n\n"

        meta_parts = []
        if source:
            meta_parts.append(f"[Drupal.org Issue]({source})")
        if date_added:
            meta_parts.append(f"Added: {date_added}")
        if source_author:
            meta_parts.append(f"Source: {source_author}")
        if confidence:
            confidence_badge = {"high": "✅ High", "medium": "⚠️ Medium", "low": "🔍 Low"}.get(
                confidence.lower(), confidence
            )
            meta_parts.append(f"Confidence: {confidence_badge}")

        if meta_parts:
            part += f"**References**: {' · '.join(meta_parts)}\n\n"

        markdown_parts.append(part)

    return "\n---\n\n".join(markdown_parts)

def build_skill():
    """
    Compiles dynamic_rules.json into skill-template/SKILL.md.j2 to create SKILL.md.
    """
    template_path = "../skill-template/SKILL.md.j2"
    rules_json_path = "../dynamic_rules.json"
    output_path = "../SKILL.md"
    
    if not os.path.exists(template_path):
        print(f"Error: Template not found at {template_path}")
        return
        
    if not os.path.exists(rules_json_path):
        # Create an empty rules file if it doesn't exist
        with open(rules_json_path, "w") as f:
            json.dump([], f)
            
    with open(rules_json_path, "r") as f:
        try:
            rules = json.load(f)
        except Exception as e:
            print(f"Error reading {rules_json_path}: {e}")
            rules = []
            
    dynamic_markdown = format_rules_to_markdown(rules)
    
    with open(template_path, "r") as f:
        template_content = f.read()
        
    skill_content = template_content.replace("{{ DYNAMIC_RULES }}", dynamic_markdown)
    
    with open(output_path, "w") as f:
        f.write(skill_content)
        
    print(f"Successfully generated {output_path} with {len(rules)} dynamic security rules!")

if __name__ == "__main__":
    build_skill()
