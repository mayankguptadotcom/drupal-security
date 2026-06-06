"""
build_semgrep_skill.py — Compile semgrep-skill/SKILL.md.j2 → semgrep-skill/SKILL.md.

Lightweight build script for the Semgrep agent skill.
"""

import os


def build_skill(project_root=None):
    if project_root:
        os.chdir(project_root)

    template_path = os.path.join("semgrep-skill", "SKILL.md.j2")
    output_path = os.path.join("semgrep-skill", "SKILL.md")

    if not os.path.exists(template_path):
        print(f"Error: Template not found at {template_path}")
        return

    with open(template_path, "r") as f:
        content = f.read()

    with open(output_path, "w") as f:
        f.write(content)

    print(f"Built {output_path}")
