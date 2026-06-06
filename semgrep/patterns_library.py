"""
patterns_library.py — Reusable pattern fragments for Drupal Semgrep rules.

Semgrep has no import/include mechanism for patterns — each YAML file must
be fully self-contained. This library serves as the single source of truth
for all shared sources, sinks, and sanitizers. The rule_seeder.py composes
these fragments into complete rule YAML files.

When a new Drupal API ships or a new user-input source is discovered,
updating it here propagates to ALL taint-mode rules at regeneration time.

Categories:
  sources/      — User input entry points (taint sources)
  sinks/        — Dangerous output locations (taint sinks)
  sanitizers/   — Functions that break the taint chain safely
  composites/   — Convenience wrappers for common source/sink/sanitizer combos
"""


# ============================================================================
# SOURCES — Where untrusted data enters the application
# ============================================================================

SOURCES_USER_INPUT_BASIC = [
    # Drupal-correct request patterns only.
    # Direct superglobals ($_GET, $_POST, $_REQUEST, $_COOKIE) are
    # banned by DrupalPractice. Code using them will be caught by
    # PHPCS, not by Semgrep — our taint rules should reflect the
    # Drupal-recommended entry points.
    #
    # See: DrupalPractice.General.Globals sniff in drupal/coder
    {"pattern": "$REQUEST->query->get(...)"},
    {"pattern": "$REQUEST->request->get(...)"},
    {"pattern": "$REQUEST->getContent()"},
    {"pattern": "$REQUEST->query->all()"},
    {"pattern": "$REQUEST->request->all()"},
    {"pattern": "$STACK->getCurrentRequest()->query->get(...)"},
    {"pattern": "$STACK->getCurrentRequest()->request->get(...)"},
    {"pattern": "$STACK->getCurrentRequest()->getContent()"},
]

SOURCES_USER_INPUT_REQUEST = []  # Merged into BASIC above — kept for backward compat

SOURCES_USER_INPUT_FORM = [
    {"pattern": "$FORM_STATE->getValue(...)"},
    {"pattern": "$FORM_STATE->getValues()"},
]

SOURCES_USER_INPUT_CONFIG = [
    {"pattern": "$CONFIG->get(...)"},
    {"pattern": "\\Drupal::config(...)->get(...)"},
    {"pattern": "$THIS->getConfiguration()[...]"},
    {"pattern": "\\Drupal::state()->get(...)"},
]

SOURCES_USER_INPUT_ENTITY = [
    {"pattern": "$ENTITY->get($FIELD)->value"},
    {"pattern": "$ENTITY->{$FIELD}->value"},
    {"pattern": "$ENTITY->label()"},
    {"pattern": "$ENTITY->get($FIELD)->getValue()"},
]

SOURCES_USER_INPUT_ROUTE = [
    {"pattern": "$ROUTE_MATCH->getParameter(...)"},
]

# ============================================================================
# Composite source groups
# ============================================================================

# Standard set: Request object + Form API
SOURCES_STANDARD = (
    SOURCES_USER_INPUT_BASIC +
    SOURCES_USER_INPUT_REQUEST +
    SOURCES_USER_INPUT_FORM
)

# Extended set: everything including config/entity/route params
SOURCES_EXTENDED = (
    SOURCES_STANDARD +
    SOURCES_USER_INPUT_CONFIG +
    SOURCES_USER_INPUT_ENTITY +
    SOURCES_USER_INPUT_ROUTE
)

# For SQL injection: Form + Request + superglobals (no config/entity)
# For unserialize: same set — these are HTTP attack surfaces
SOURCES_SQL_INJECTION = (
    SOURCES_USER_INPUT_BASIC +
    SOURCES_USER_INPUT_REQUEST +
    SOURCES_USER_INPUT_FORM
)

# For unserialize: any user input source
SOURCES_DESERIALIZE = SOURCES_EXTENDED


# ============================================================================
# SINKS — Where untrusted data becomes dangerous
# ============================================================================

SINKS_XSS_MARKUP = [
    {"pattern": "[..., '#markup' => $DATA, ...]"},
]

SINKS_XSS_OPTIONS = [
    {"pattern": "[..., '#options' => $DATA, ...]"},
]

SINKS_XSS_INLINE_SCRIPT = [
    {"pattern": "['#tag' => 'script', ..., '#value' => $DATA, ...]"},
]

SINKS_XSS_ECHO = [
    {"pattern": "echo $DATA"},
    {"pattern": "print $DATA"},
]

SINKS_XSS_RESPONSE = [
    {"pattern": "new Response($DATA)"},
    {"pattern": "new JsonResponse($DATA)"},
    {"pattern": "new RedirectResponse($DATA)"},
]

SINKS_SQL_INJECTION_DBTNG = [
    {"pattern": "$QUERY->where($STR . $VAR)"},
    {"pattern": "$QUERY->where($STR . $VAR . ...)"},
    {"pattern": "$QUERY->orderBy($STR . $VAR)"},
    {"pattern": "$QUERY->having($STR . $VAR)"},
    {"pattern": "db_query($STR . $VAR)"},
    {"pattern": "\\Drupal::database()->query($STR . $VAR)"},
    {"pattern": "$DB->select(...)->where($STR . $VAR)"},
    {"pattern": "$DB->insert(...)->fields([..., $COL => $STR . $VAR, ...])"},
]

SINKS_SQL_INJECTION_PLAIN = [
    {"pattern": "$DB->query(\"SELECT ... \" . $VAR . \" ...\")"},
    {"pattern": "$DB->query('SELECT ... ' . $VAR . ' ...')"},
]

SINKS_UNSERIALIZE = [
    {"pattern": "unserialize($DATA)"},
]

SINKS_COMMAND_INJECTION = [
    {"pattern": "exec($CMD)"},
    {"pattern": "shell_exec($CMD)"},
    {"pattern": "system($CMD)"},
    {"pattern": "passthru($CMD)"},
    {"pattern": "proc_open($CMD, ...)"},
]

SINKS_FILE_OPERATIONS = [
    {"pattern": "file_get_contents($PATH)"},
    {"pattern": "file_put_contents($PATH, ...)"},
    {"pattern": "fopen($PATH, ...)"},
]

SINKS_REDIRECT = [
    {"pattern": "new RedirectResponse($DEST)"},
    {"pattern": "new \\Symfony\\Component\\HttpFoundation\\RedirectResponse($DEST)"},
]

SINKS_RENDER_TITLE = [
    {"pattern": "[..., '#title' => $DATA, ...]"},
    {"pattern": "[..., '#description' => $DATA, ...]"},
]


# ============================================================================
# SANITIZERS — Functions that safely escape/validate data
# ============================================================================

SANITIZERS_XSS_HTML = [
    {"pattern": "Html::escape(...)"},
    {"pattern": "check_plain(...)"},
]

SANITIZERS_XSS_FILTER = [
    {"pattern": "Xss::filter(...)"},
    {"pattern": "Xss::filterAdmin(...)"},
]

SANITIZERS_XSS_MARKUP = [
    {"pattern": "Markup::create(...)"},
]

SANITIZERS_XSS_TRANSLATION = [
    {"pattern": "new TranslatableMarkup(...)"},
    {"pattern": "t(...)"},
    {"pattern": "$THIS->t(...)"},
]

SANITIZERS_XSS_RENDER = [
    {"patterns": [{"pattern-either": [
        {"pattern": "[..., '#plain_text' => $VAR, ...]"},
    ]}]},
]

SANITIZERS_XSS_JSON = [
    {"pattern": "json_encode($VAR)"},
]

SANITIZERS_SQL_PLACEHOLDER = [
    {"pattern": "(int) $VAR"},
    {"pattern": "(string) $VAR"},
    {"pattern": "$DB->escapeLike(...)"},
    {"pattern": "$QUERY->condition(...)"},
    {"pattern": "\\Drupal::database()->condition(...)"},
]

# XSS sanitizers for taint mode: any of these breaks the chain
SANITIZERS_XSS_FULL = (
    SANITIZERS_XSS_HTML +
    SANITIZERS_XSS_FILTER +
    SANITIZERS_XSS_MARKUP +
    SANITIZERS_XSS_TRANSLATION +
    SANITIZERS_XSS_RENDER +
    SANITIZERS_XSS_JSON
)

SANITIZERS_SQL_FULL = SANITIZERS_SQL_PLACEHOLDER


# ============================================================================
# COMPOSITE HELPERS — Build complete source/sink/sanitizer blocks
# ============================================================================

def taint_source_block(patterns: list) -> dict:
    """Build a pattern-sources block for taint mode."""
    if not patterns:
        raise ValueError("taint_source_block requires at least one pattern")
    return {"patterns": [{"pattern-either": patterns}]}


def taint_sink_block(patterns: list) -> dict:
    """Build a pattern-sinks block for taint mode."""
    if not patterns:
        raise ValueError("taint_sink_block requires at least one pattern")
    return {"patterns": [{"pattern-either": patterns}]}


def taint_sanitizer_list(patterns: list) -> list:
    """Build a pattern-sanitizers list from flat or nested pattern dicts."""
    sanitizers = []
    for p in patterns:
        if isinstance(p, dict) and "patterns" in p:
            sanitizers.append(p)
        elif isinstance(p, dict) and "pattern" in p:
            sanitizers.append(p)
        else:
            sanitizers.append({"pattern": str(p)}) if isinstance(p, str) else None
    return sanitizers
