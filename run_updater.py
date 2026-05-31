#!/usr/bin/env python3
import os
import sys
import subprocess
import argparse

def check_and_bootstrap_venv():
    """
    Checks if running in a virtual environment.
    If not, bootstraps a local .venv and re-runs itself inside it.
    This bypasses PEP 668 "externally-managed-environment" issues on macOS/Homebrew.
    """
    # sys.prefix != sys.base_prefix is standard for virtualenvs
    if sys.prefix != sys.base_prefix or 'VIRTUAL_ENV' in os.environ:
        return # Already inside venv

    venv_dir = os.path.abspath(".venv")
    venv_python = os.path.join(venv_dir, "bin", "python3") if os.name != "nt" else os.path.join(venv_dir, "Scripts", "python.exe")
    
    if not os.path.exists(venv_python):
        print("Creating an isolated Python virtual environment at .venv...")
        try:
            subprocess.check_call([sys.executable, "-m", "venv", venv_dir])
            print("Virtual environment created successfully.")
        except Exception as e:
            print(f"Error creating virtual environment: {e}", file=sys.stderr)
            sys.exit(1)
            
    # Re-execute the current script using the virtual environment python
    try:
        sys.exit(subprocess.call([venv_python] + sys.argv))
    except Exception as e:
        print(f"Error executing script within virtual environment: {e}", file=sys.stderr)
        sys.exit(1)

def check_dependencies():
    """
    Checks if dependencies in updater/requirements.txt are installed within the venv.
    Installs them automatically if missing.
    """
    print("Verifying python dependencies...")
    try:
        import requests
        import google.generativeai
        import bs4
        print("All dependencies are verified.")
    except ImportError:
        print("Missing dependencies. Installing automatically via pip inside .venv...")
        requirements_path = os.path.join("updater", "requirements.txt")
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", "-r", requirements_path])
            print("Dependencies successfully installed!")
        except Exception as e:
            print(f"Error installing dependencies: {e}", file=sys.stderr)
            sys.exit(1)

def main():
    # 1. Bootstrap Python virtual environment first
    check_and_bootstrap_venv()

    # 2. Parse command arguments
    parser = argparse.ArgumentParser(
        description="Ever-Updating Drupal Security Skill Orchestrator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Primary workflow (no API key needed — your AI agent is the LLM):
  --scrape          Fetch recent RSS reviews  →  scraped_reviews.json
  --scrape-history  Fetch last ~300 historical reviews  →  scraped_reviews.json
  --compile         Merge dynamic_rules.json + template  →  SKILL.md

Legacy workflow (requires GEMINI_API_KEY):
  --update          RSS scrape + Gemini extraction + compile
  --seed            Historical scrape + Gemini extraction + compile
        """,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--scrape",
        action="store_true",
        help="[PRIMARY] Scrape recent RSS reviews to scraped_reviews.json (no LLM, agent analyzes)",
    )
    group.add_argument(
        "--scrape-history",
        action="store_true",
        help="[PRIMARY] Scrape last ~300 historical reviews to scraped_reviews.json (no LLM)",
    )
    group.add_argument(
        "--compile",
        action="store_true",
        help="Compile dynamic_rules.json + skill template into SKILL.md",
    )
    group.add_argument(
        "--seed",
        action="store_true",
        help="[Legacy/Gemini] Historical seeding via Gemini API (requires GEMINI_API_KEY)",
    )
    group.add_argument(
        "--update",
        action="store_true",
        help="[Legacy/Gemini] Incremental update via Gemini API (requires GEMINI_API_KEY)",
    )

    parser.add_argument(
        "--start-page",
        type=int,
        default=0,
        metavar="N",
        help="First page index to fetch with --scrape-history (0-based, default: 0). "
             "Use 20 to continue past the first 1000 issues.",
    )
    parser.add_argument(
        "--pages",
        type=int,
        default=20,
        metavar="N",
        help="Number of pages to fetch with --scrape-history (default: 20 = ~1000 issues).",
    )

    args = parser.parse_args()

    # 3. Check and install dependencies inside virtual environment
    check_dependencies()

    # 4. Add 'updater' to sys.path so scripts can find siblings
    updater_dir = os.path.abspath("updater")
    sys.path.insert(0, updater_dir)
    os.chdir(updater_dir)

    # 5. Warn if Gemini key is absent and a legacy mode is requested
    if (args.seed or args.update) and not os.environ.get("GEMINI_API_KEY"):
        print("\n[Notice] No GEMINI_API_KEY environment variable detected.")
        print("Falling back to keyless prompt-generation mode.")
        print("Consider using --scrape instead: your AI agent does the analysis natively.\n")

    # 6. Orchestrate
    if args.scrape:
        from scrape_reviews import scrape_recent
        scrape_recent()
    elif getattr(args, "scrape_history", False):
        from scrape_reviews import scrape_historical
        scrape_historical(pages_count=args.pages, start_page=args.start_page)
    elif args.compile:
        from build_skill import build_skill
        build_skill()
    elif args.seed:
        from seed_history import seed_historical_rules
        seed_historical_rules()
    elif args.update:
        from update_continuous import run_continuous_update
        run_continuous_update()

if __name__ == "__main__":
    main()
