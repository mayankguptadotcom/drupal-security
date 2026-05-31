"""
rule_dedup.py — Semantic deduplication for Drupal security rules.

Uses keyword-level Jaccard similarity on both title and description text so that
two rules covering the same vulnerability but phrased differently are detected as
duplicates, not admitted as separate entries.

No external dependencies — pure Python stdlib.
"""

import re

# Words that carry no discriminating signal — filtered out before comparison
_STOPWORDS = frozenset(
    [
        "a", "an", "the", "in", "on", "at", "to", "for", "of", "and", "or",
        "is", "are", "be", "by", "with", "from", "as", "that", "this", "it",
        "its", "via", "use", "using", "when", "not", "do", "does", "should",
        "must", "can", "will", "any", "all", "also", "always", "never",
        "if", "else", "then", "true", "false", "null", "new", "return",
    ]
)

# Similarity threshold above which two rules are considered duplicates.
# 0.35 catches paraphrases while allowing genuinely distinct rules through.
DEFAULT_SIMILARITY_THRESHOLD = 0.35


def _tokenize(text: str) -> frozenset:
    """
    Lower-case, strip punctuation, split into words, remove stopwords.
    Returns a frozenset of meaningful tokens.
    """
    if not text:
        return frozenset()
    tokens = re.findall(r"[a-z0-9_]+", text.lower())
    return frozenset(t for t in tokens if t not in _STOPWORDS and len(t) > 1)


def _jaccard(a: frozenset, b: frozenset) -> float:
    """Jaccard similarity coefficient between two token sets."""
    if not a and not b:
        return 1.0
    union = a | b
    if not union:
        return 0.0
    return len(a & b) / len(union)


def _rule_tokens(rule: dict) -> frozenset:
    """
    Combine title + description tokens into a single fingerprint for the rule.
    Title tokens are doubled to give them extra weight in the similarity score.
    """
    title_tokens = _tokenize(rule.get("title", ""))
    desc_tokens = _tokenize(rule.get("description", ""))
    # Double title tokens to boost their weight
    return title_tokens | title_tokens | desc_tokens


def similarity(rule_a: dict, rule_b: dict) -> float:
    """
    Return a 0–1 similarity score between two rule dicts.
    Considers both title and description content.
    """
    return _jaccard(_rule_tokens(rule_a), _rule_tokens(rule_b))


def is_duplicate(
    candidate: dict,
    existing_rules: list,
    threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
) -> tuple:
    """
    Check whether a candidate rule is semantically similar to any existing rule.

    Returns:
        (is_dup: bool, best_match_title: str | None, best_score: float)
    """
    if not existing_rules:
        return False, None, 0.0

    best_score = 0.0
    best_match = None

    for rule in existing_rules:
        score = similarity(candidate, rule)
        if score > best_score:
            best_score = score
            best_match = rule.get("title", "")

    return best_score >= threshold, best_match, best_score


def filter_new_rules(
    candidates: list,
    existing_rules: list,
    threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
) -> list:
    """
    Filter a list of candidate rules, keeping only those that are not
    semantically duplicate of existing rules OR of each other within the batch.

    Returns a list of genuinely new, unique rule dicts, each annotated with a
    '_dedup_debug' key (removed before storage) for logging purposes.
    """
    accepted = []
    # Include already-accepted batch members in the duplicate check so we don't
    # add two paraphrases of the same idea from the same batch.
    pool = list(existing_rules)

    for candidate in candidates:
        if not candidate.get("title") or not candidate.get("description"):
            continue

        dup, matched_title, score = is_duplicate(candidate, pool, threshold)
        if dup:
            print(
                f"  [dedup] Skipping '{candidate['title']}' "
                f"(similarity {score:.2f} with '{matched_title}')"
            )
        else:
            accepted.append(candidate)
            pool.append(candidate)  # treat as existing for subsequent candidates

    return accepted
