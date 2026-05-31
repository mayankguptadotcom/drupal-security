#!/usr/bin/env bash
# install.sh — Install the Drupal Security Skill into an AI coding tool

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_FILE="$SCRIPT_DIR/SKILL.md"

# Colours
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

if [[ ! -f "$SKILL_FILE" ]]; then
  echo -e "${RED}Error: SKILL.md not found at $SKILL_FILE${RESET}"
  echo "Run './run_updater.py --compile' first to generate SKILL.md."
  exit 1
fi

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}║   Drupal Security Skill — Installer              ║${RESET}"
echo -e "${BOLD}╚══════════════════════════════════════════════════╝${RESET}"
echo ""

# ── Install mode: global skill vs project file ──────────────────────────────
echo -e "${BOLD}How do you want to install?${RESET}"
echo ""
echo -e "  ${BOLD}g)${RESET} Global skill   — install once, available in every project"
echo -e "  ${BOLD}p)${RESET} Project file   — install into a specific Drupal project directory"
echo ""
read -rp "Enter your choice [g/p]: " INSTALL_MODE

install_skill() {
  local dest="$1"
  local dest_dir
  dest_dir="$(dirname "$dest")"

  if [[ ! -d "$dest_dir" ]]; then
    mkdir -p "$dest_dir"
    echo -e "  Created directory: ${CYAN}$dest_dir${RESET}"
  fi

  if [[ -f "$dest" ]]; then
    local existing_size
    existing_size=$(wc -c < "$dest")
    if [[ "$existing_size" -gt 100 ]]; then
      read -rp "  $(echo -e "${YELLOW}$dest already exists (${existing_size} bytes). Overwrite? [y/N]:${RESET} ")" CONFIRM
      if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
        echo -e "  ${YELLOW}Skipped: $dest${RESET}"
        return
      fi
    fi
  fi

  cp "$SKILL_FILE" "$dest"
  local skill_lines
  skill_lines=$(wc -l < "$SKILL_FILE")
  echo -e "  ${GREEN}✔ Installed${RESET} (${skill_lines} lines) → ${CYAN}$dest${RESET}"
}

echo ""

# ════════════════════════════════════════════════════════
#  GLOBAL SKILL INSTALL
# ════════════════════════════════════════════════════════
if [[ "$INSTALL_MODE" =~ ^[Gg]$ ]]; then
  echo -e "${BOLD}Which tool's global skill directory?${RESET}"
  echo ""
  echo -e "  ${BOLD}1)${RESET} Gemini CLI     (Recommended) → ~/.gemini/skills/drupal-security/SKILL.md"
  echo -e "                              Invoke with: ${CYAN}@drupal-security${RESET}"
  echo -e "  ${BOLD}2)${RESET} GitHub Copilot CLI → User prompts folder as .instructions.md"
  echo -e "                              Auto-loaded in every VS Code workspace"
  echo -e "  ${BOLD}3)${RESET} Both"
  echo ""
  read -rp "Enter your choice [1-3]: " GLOBAL_CHOICE

  case "$GLOBAL_CHOICE" in
    1)
      echo -e "${BOLD}Installing as Gemini CLI global skill...${RESET}"
      install_skill "$HOME/.gemini/skills/drupal-security/SKILL.md"
      echo ""
      echo -e "  ${BOLD}Usage:${RESET} In any Gemini CLI session type:"
      echo -e "    ${CYAN}@drupal-security review this module for security issues${RESET}"
      echo -e "    ${CYAN}@drupal-security write a secure form alter hook${RESET}"
      ;;
    2)
      COPILOT_PROMPTS="$HOME/Library/Application Support/Code/User/prompts"
      echo -e "${BOLD}Installing as Copilot CLI global .instructions.md...${RESET}"
      install_skill "$COPILOT_PROMPTS/drupal-security.instructions.md"
      echo ""
      echo -e "  ${BOLD}Usage:${RESET} Auto-loaded by VS Code Copilot in every workspace."
      ;;
    3)
      echo -e "${BOLD}Installing globally for Gemini CLI and Copilot CLI...${RESET}"
      install_skill "$HOME/.gemini/skills/drupal-security/SKILL.md"
      COPILOT_PROMPTS="$HOME/Library/Application Support/Code/User/prompts"
      install_skill "$COPILOT_PROMPTS/drupal-security.instructions.md"
      echo ""
      echo -e "  ${BOLD}Gemini CLI:${RESET}  ${CYAN}@drupal-security <your prompt>${RESET}"
      echo -e "  ${BOLD}Copilot CLI:${RESET} Auto-loaded in every VS Code workspace."
      ;;
    *)
      echo -e "${RED}Invalid choice. Exiting.${RESET}"
      exit 1
      ;;
  esac

# ════════════════════════════════════════════════════════
#  PROJECT FILE INSTALL
# ════════════════════════════════════════════════════════
elif [[ "$INSTALL_MODE" =~ ^[Pp]$ ]]; then
  while true; do
    read -rp "$(echo -e "${BOLD}Enter the path to your Drupal project${RESET} [default: current directory]: ")" TARGET_DIR
    TARGET_DIR="${TARGET_DIR:-$(pwd)}"
    TARGET_DIR="${TARGET_DIR/#\~/$HOME}"
    if [[ -d "$TARGET_DIR" ]]; then
      break
    else
      echo -e "${YELLOW}Directory '$TARGET_DIR' does not exist. Please try again.${RESET}"
    fi
  done

  echo ""
  echo -e "Installing into: ${CYAN}$TARGET_DIR${RESET}"
  echo ""
  echo -e "${BOLD}Which AI tool(s)?${RESET}"
  echo ""
  echo -e "  ${BOLD}1)${RESET} GitHub Copilot CLI   → .github/copilot-instructions.md"
  echo -e "  ${BOLD}2)${RESET} Claude Code          → CLAUDE.md"
  echo -e "  ${BOLD}3)${RESET} Gemini CLI           → GEMINI.md  (project-scoped)"
  echo -e "  ${BOLD}4)${RESET} Cursor               → .cursorrules"
  echo -e "  ${BOLD}5)${RESET} All of the above"
  echo -e "  ${BOLD}6)${RESET} Custom path"
  echo ""
  read -rp "Enter your choice [1-6]: " CHOICE

  case "$CHOICE" in
    1)
      echo -e "${BOLD}Installing for GitHub Copilot CLI...${RESET}"
      install_skill "$TARGET_DIR/.github/copilot-instructions.md"
      echo ""
      echo -e "  ${BOLD}Next step:${RESET} VS Code auto-loads this when Copilot is active in this project."
      ;;
    2)
      echo -e "${BOLD}Installing for Claude Code...${RESET}"
      install_skill "$TARGET_DIR/CLAUDE.md"
      echo ""
      echo -e "  ${BOLD}Next step:${RESET} Claude Code reads CLAUDE.md automatically from the project root."
      ;;
    3)
      echo -e "${BOLD}Installing for Gemini CLI (project-scoped)...${RESET}"
      install_skill "$TARGET_DIR/GEMINI.md"
      echo ""
      echo -e "  ${BOLD}Next step:${RESET} Run ${CYAN}gemini${RESET} from inside this project directory."
      ;;
    4)
      echo -e "${BOLD}Installing for Cursor...${RESET}"
      install_skill "$TARGET_DIR/.cursorrules"
      echo ""
      echo -e "  ${BOLD}Next step:${RESET} Restart Cursor if already open in this project."
      ;;
    5)
      echo -e "${BOLD}Installing for all tools...${RESET}"
      install_skill "$TARGET_DIR/.github/copilot-instructions.md"
      install_skill "$TARGET_DIR/CLAUDE.md"
      install_skill "$TARGET_DIR/GEMINI.md"
      install_skill "$TARGET_DIR/.cursorrules"
      echo ""
      echo -e "  ${BOLD}All four files created.${RESET} Each AI tool picks up its respective file automatically."
      ;;
    6)
      read -rp "$(echo -e "${BOLD}Enter the full destination path:${RESET} ")" CUSTOM_DEST
      CUSTOM_DEST="${CUSTOM_DEST/#\~/$HOME}"
      echo -e "${BOLD}Installing to custom path...${RESET}"
      install_skill "$CUSTOM_DEST"
      ;;
    *)
      echo -e "${RED}Invalid choice. Exiting.${RESET}"
      exit 1
      ;;
  esac

else
  echo -e "${RED}Invalid choice. Exiting.${RESET}"
  exit 1
fi

echo ""
echo -e "${BOLD}${GREEN}Done!${RESET}"
echo ""
echo -e "Example prompts to try:"
echo -e "  • ${CYAN}\"Review this Drupal module for security issues\"${RESET}"
echo -e "  • ${CYAN}\"Write a secure Drupal form alter hook\"${RESET}"
echo -e "  • ${CYAN}\"Check this code against OWASP rules\"${RESET}"
echo ""
echo -e "To keep the skill up to date (quarterly is fine):"
echo -e "  ${CYAN}./run_updater.py --scrape${RESET}"
echo -e "  Then ask your agent: ${CYAN}\"update the security skill\"${RESET}"
echo -e "  Then: ${CYAN}./run_updater.py --compile && ./install.sh${RESET}"
echo ""
