"""
pipeline_state.py — Single source of truth for per-SA pipeline progress.

Instead of ad-hoc booleans scattered across sa_advisories.json, this provides
a structured state machine with content-based invalidation. Each SA goes through:

  pending → diff_extracted → rules_generated → validated → deduped → published

Each stage records a content hash of its inputs. If inputs change (new version
published, advisory edited), the hash mismatches and that stage is invalidated.
"""

import os
import json
import hashlib
import time
from collections import OrderedDict

STATE_FILE = "pipeline_state.json"

STAGES = OrderedDict([
    ("scraped", "invalidate_on_sa_content"),
    ("diff_extracted", "invalidate_on_version_change"),
    ("rules_generated", "invalidate_on_diff_content"),
    ("validated", "invalidate_on_rule_content"),
    ("benchmarked", "invalidate_on_corpus_change"),
    ("deduped", "invalidate_on_rule_count"),
    ("published", "never_invalidated"),
])

# Conditions under which each stage is invalidated
STAGE_INVALIDATION = {
    "scraped": ["sa_title", "sa_url", "project", "project_machine_name"],
    "diff_extracted": ["vulnerable_versions", "fixed_version", "vuln_tag", "fixed_tag"],
    "rules_generated": ["diff_file_hash"],
    "validated": ["rule_file_paths"],
    "benchmarked": ["rule_file_paths", "corpus_manifest_hash"],
    "deduped": ["rule_count"],
    "published": [],  # Once published, only force-republish invalidates
}


def load_state():
    """Load the pipeline state file."""
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, "r") as f:
            try:
                return json.load(f)
            except Exception:
                pass
    return {"advisories": {}, "metadata": {"version": 1, "last_run": None, "total_sas": 0}}


def save_state(state):
    state["metadata"]["last_run"] = time.strftime("%Y-%m-%dT%H:%M:%SZ")
    state["metadata"]["total_sas"] = len(state["advisories"])
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2, default=str)


def compute_input_hash(sa: dict, fields: list) -> str:
    """Compute a stable hash of specific fields in an SA dict."""
    if not fields:
        return "never-changes"
    combined = ""
    for field in sorted(fields):
        val = sa.get(field)
        combined += f"{field}:{json.dumps(val, sort_keys=True, default=str)};"
    return hashlib.sha256(combined.encode()).hexdigest()[:12]


def compute_file_hash(filepath: str) -> str:
    """Compute SHA256 hash of a file. Returns '' if file doesn't exist."""
    if not os.path.exists(filepath):
        return ""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:12]


def get_sa_progress(sa: dict, state: dict) -> str:
    """
    Get the current progress stage for an SA.
    Returns the last completed stage name, or 'pending' if none.
    """
    sa_id = sa.get("sa_id")
    if not sa_id or sa_id not in state.get("advisories", {}):
        return "pending"

    sa_state = state["advisories"][sa_id]
    for stage in reversed(list(STAGES.keys())):
        stage_data = sa_state.get(stage, {})
        if stage_data.get("completed"):
            if _is_stage_valid(sa, sa_state, stage):
                return stage
            else:
                # Invalidated — progress falls back to previous valid stage
                continue
    return "pending"


def _is_stage_valid(sa: dict, sa_state: dict, stage: str) -> bool:
    """Check if a completed stage is still valid based on input hashes."""
    invalidation_fields = STAGE_INVALIDATION.get(stage, [])
    stage_data = sa_state.get(stage, {})

    if not invalidation_fields:
        return True

    current_hash = compute_input_hash(sa, invalidation_fields)
    stored_hash = stage_data.get("input_hash", "")
    return current_hash == stored_hash


def mark_stage(sa_id: str, stage: str, sa: dict, state: dict, extra: dict = None):
    """
    Mark an SA as having completed a pipeline stage.
    Records: timestamp, input hash (for invalidation), and any extra metadata.
    """
    if sa_id not in state["advisories"]:
        state["advisories"][sa_id] = {}

    sa_state = state["advisories"][sa_id]
    invalidation_fields = STAGE_INVALIDATION.get(stage, [])
    input_hash = compute_input_hash(sa, invalidation_fields)

    sa_state[stage] = {
        "completed": True,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input_hash": input_hash,
    }

    if extra:
        sa_state[stage].update(extra)

    # Clear all later stages (they're now invalid)
    found_current = False
    for s in STAGES.keys():
        if s == stage:
            found_current = True
        elif found_current and s in sa_state:
            del sa_state[s]


def force_invalidate(sa_id: str, state: dict):
    """Force an SA to re-run from the beginning."""
    if sa_id in state["advisories"]:
        del state["advisories"][sa_id]


def get_sas_at_stage(state: dict, stage: str) -> list:
    """Return SA IDs that are at (or need to progress past) a specific stage."""
    sas = []
    for sa_id, sa_state in state.get("advisories", {}).items():
        current = _last_stage(sa_state)
        stage_order = list(STAGES.keys())
        try:
            current_idx = stage_order.index(current)
            target_idx = stage_order.index(stage)
            if current_idx < target_idx:
                sas.append(sa_id)
        except ValueError:
            sas.append(sa_id)
    return sas


def _last_stage(sa_state: dict) -> str:
    """Get the last completed stage for an SA state entry."""
    for stage in reversed(list(STAGES.keys())):
        stage_data = sa_state.get(stage, {})
        if stage_data.get("completed"):
            return stage
    return "pending"


def summary(state: dict) -> dict:
    """Return a progress summary across all SAs."""
    counts = {"pending": 0}
    for stage in STAGES.keys():
        counts[stage] = 0

    for sa_id, sa_state in state.get("advisories", {}).items():
        last = _last_stage(sa_state)
        counts[last] = counts.get(last, 0) + 1

    total = sum(counts.values()) - counts.get("pending", 0)
    counts["total"] = total
    return counts
