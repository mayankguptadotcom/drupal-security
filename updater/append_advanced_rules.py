import json
import os
import sys

# Ensure we always execute from the directory of this script so relative parent paths work perfectly
script_dir = os.path.dirname(os.path.abspath(__file__))
os.chdir(script_dir)
sys.path.insert(0, script_dir)

from build_skill import build_skill

DB_PATH = "../dynamic_rules.json"

new_rules = [
  {
    "title": "Prevent Sensitive Information Disclosure via Arbitrary Environment Variable Exposure",
    "description": "Allowing administrators or users to input arbitrary key names to read from the system environment ($_ENV or getenv()) is a severe security risk. Attackers with administrative or form-saving access can use this to read and disclose highly sensitive keys (such as DATABASE_PASSWORD, API_KEYS, JWT_SECRET, or STRIPE_PRIVATE_KEY) stored in server variables. Always whitelist allowed environment variable names and restrict arbitrary getenv calls.",
    "insecure_example": "// Insecure: User gets to specify which env key to read from the form config\n$env_key = $config->get('configured_env_key');\n$env_value = $_ENV[$env_key] ?? '';\nreturn ['#markup' => \"Variable value: \" . Html::escape($env_value)];",
    "secure_example": "$env_key = $config->get('configured_env_key');\n// Secure: Whitelist exactly which env variables are safe to output\n$allowed_env_whitelist = ['APP_ENV', 'DRUPAL_ENV', 'CI_COMMIT_REF_NAME'];\n\nif (in_array($env_key, $allowed_env_whitelist, TRUE)) {\n  $env_value = $_ENV[$env_key] ?? '';\n  return ['#markup' => \"Variable value: \" . Html::escape($env_value)];\n}\nreturn ['#markup' => \"Access to variable '{$env_key}' is restricted.\"];",
    "source_url": "https://www.drupal.org/project/projectapplications/issues/3569572"
  },
  {
    "title": "Prevent PHP Object Injection via Unsafe unserialize()",
    "description": "Using native PHP unserialize() on untrusted user inputs or unsanitized cached structures can trigger PHP Object Injection attacks. If a POP (Property Oriented Programming) gadget chain exists in the codebase (e.g., inside vendor libraries), it can allow remote code execution (RCE). Always prefer safe interchange formats like JSON, or if unserialize() is strictly required, disable class instantiation by setting the allowed_classes option to FALSE.",
    "insecure_example": "// Insecure: Direct unserialization allows class instantiation and POP chains\n$data = unserialize($raw_input_data);",
    "secure_example": "// Secure Option A: Use JSON format instead of native serialization\n$data = json_decode($raw_input_data, TRUE);\n\n// Secure Option B (Fallback): If unserialize is required, block class instantiation\n$data = unserialize($raw_input_data, ['allowed_classes' => FALSE]);",
    "source_url": "https://www.drupal.org/project/projectapplications/issues/3431451"
  },
  {
    "title": "Secure Sensitive Uploads with Private Storage and Filename Entropy",
    "description": "Personally identifiable information (PII), biometric media, medical uploads, or financial attachments must be kept secure. Always default their storage to the private:// URI scheme. The system must refuse to silently fall back to public:// if private:// is not configured, and must increase filename entropy using secure random hashes or UUIDs to prevent attackers from enumerating or brute-forcing file paths if public storage is explicitly enabled.",
    "insecure_example": "// Insecure: Hardcoded public scheme and predictable filenames\n$file = File::create([\n  'uri' => 'public://captures/image_' . time() . '.png',\n  'uid' => \\Drupal::currentUser()->id(),\n]);\n$file->save();",
    "secure_example": "// Secure: Default to private, enforce loud error on failure, use UUID for high entropy\n$scheme = \\Drupal::config('my_module.settings')->get('storage_scheme') ?: 'private';\n\nif ($scheme === 'private' && !str_starts_with(\\Drupal::service('stream_wrapper_manager')->getViaScheme('private'), 'private')) {\n  throw new \\RuntimeException('Private files directory is not configured in settings.php. Operation aborted.');\n}\n\n$uuid = \\Drupal::service('uuid')->generate();\n$filename = \"biometric_capture_{$uuid}.png\";\n\n$file = File::create([\n  'uri' => \"{$scheme}://captures/{$filename}\",\n  'uid' => \\Drupal::currentUser()->id() ?: 1,\n]);\n$file->save();",
    "source_url": "https://www.drupal.org/project/projectapplications/issues/3563373"
  }
]

def append_and_build():
    if os.path.exists(DB_PATH):
        with open(DB_PATH, "r") as f:
            try:
                current = json.load(f)
            except Exception:
                current = []
    else:
        current = []
        
    added = 0
    for rule in new_rules:
        # Avoid exact duplicates
        if not any(r.get("title").lower() == rule["title"].lower() for r in current):
            current.append(rule)
            added += 1
            
    with open(DB_PATH, "w") as f:
        json.dump(current, f, indent=2)
        
    print(f"Appended {added} new rules to {DB_PATH}.")
    build_skill()

if __name__ == "__main__":
    append_and_build()
