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
    # Cookies and headers are user-controlled and often overlooked
    {"pattern": "$REQUEST->cookies->get(...)"},
    {"pattern": "$REQUEST->headers->get(...)"},
    # Static access pattern used in hooks and procedural code
    {"pattern": "\\Drupal::request()->query->get(...)"},
    {"pattern": "\\Drupal::request()->request->get(...)"},
    {"pattern": "\\Drupal::request()->getContent()"},
    # Via RequestStack service injection
    {"pattern": "$STACK->getCurrentRequest()->query->get(...)"},
    {"pattern": "$STACK->getCurrentRequest()->request->get(...)"},
    {"pattern": "$STACK->getCurrentRequest()->getContent()"},
    {"pattern": "$STACK->getCurrentRequest()->cookies->get(...)"},
    {"pattern": "$STACK->getCurrentRequest()->headers->get(...)"},
]

SOURCES_USER_INPUT_REQUEST = []  # Merged into BASIC above — kept for backward compat

SOURCES_USER_INPUT_FORM = [
    {"pattern": "$FORM_STATE->getValue(...)"},
    {"pattern": "$FORM_STATE->getValues()"},
    # getUserInput() bypasses FormState validation — extremely dangerous
    {"pattern": "$FORM_STATE->getUserInput()"},
    {"pattern": "$FORM_STATE->getSubmitValues()"},
    {"pattern": "$FORM_STATE->getValueArray(...)"},
]

SOURCES_USER_INPUT_CONFIG = [
    {"pattern": "$CONFIG->get(...)"},
    {"pattern": "\\Drupal::config(...)->get(...)"},
    {"pattern": "$THIS->getConfiguration()[...]"},
    {"pattern": "\\Drupal::state()->get(...)"},
    # getRawData() returns the entire unprocessed config array
    {"pattern": "$CONFIG->getRawData()"},
]

SOURCES_USER_INPUT_ENTITY = [
    {"pattern": "$ENTITY->get($FIELD)->value"},
    {"pattern": "$ENTITY->{$FIELD}->value"},
    {"pattern": "$ENTITY->label()"},
    {"pattern": "$ENTITY->get($FIELD)->getValue()"},
    # getString() returns field value as string — still tainted
    {"pattern": "$ENTITY->get($FIELD)->getString()"},
    # Common named fields
    {"pattern": "$ENTITY->body->value"},
    {"pattern": "$ENTITY->title->value"},
    # DB query results are stored taint (stored XSS)
    {"pattern": "$RESULT->fetchField()"},
    {"pattern": "$RESULT->fetchAssoc()"},
    {"pattern": "$RESULT->fetchCol()"},
    {"pattern": "$RESULT->fetchAll()"},
    {"pattern": "\\Drupal::database()->query(...)->fetchField()"},
]

SOURCES_USER_INPUT_ROUTE = [
    # Both the processed parameter and the raw (unprocessed) version
    {"pattern": "$ROUTE_MATCH->getParameter(...)"},
    {"pattern": "$ROUTE_MATCH->getRawParameter(...)"},
    # Via request attributes bag (where Symfony stores route params)
    {"pattern": "$REQUEST->attributes->get(...)"},
    {"pattern": "$STACK->getCurrentRequest()->attributes->get(...)"},
]

# External/decoded data — not direct HTTP input but still untrusted
SOURCES_EXTERNAL_DECODED = [
    # Decoded data: attacker can control the encoded form
    {"pattern": "base64_decode(...)"},
    {"pattern": "json_decode(...)"},
    # File uploads: filename and content are fully attacker-controlled
    {"pattern": "$REQUEST->files->get(...)"},
    {"pattern": "$FILE->getFilename()"},
    {"pattern": "$FILE->getClientOriginalName()"},
]

# D7 superglobals — banned in D8+ but still common in D7 contrib
SOURCES_D7_SUPERGLOBALS = [
    {"pattern": "$_GET[$KEY]"},
    {"pattern": "$_POST[$KEY]"},
    {"pattern": "$_REQUEST[$KEY]"},
    {"pattern": "$_COOKIE[$KEY]"},
    {"pattern": "$_SERVER[$KEY]"},
    # D7 path argument helper
    {"pattern": "arg($N)"},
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

# Full set: extended + decoded external data
SOURCES_FULL = (
    SOURCES_EXTENDED +
    SOURCES_EXTERNAL_DECODED
)

# For SQL injection: Form + Request (no config/entity — those are stored taint,
# handled separately to reduce FPs in admin SQL builders)
SOURCES_SQL_INJECTION = (
    SOURCES_USER_INPUT_BASIC +
    SOURCES_USER_INPUT_REQUEST +
    SOURCES_USER_INPUT_FORM +
    SOURCES_USER_INPUT_ROUTE
)

# For unserialize/deserialization: any user input including decoded data
SOURCES_DESERIALIZE = SOURCES_FULL

# For XSS — includes stored (entity/DB) sources for stored XSS coverage
SOURCES_XSS = SOURCES_FULL

# For path traversal and file ops — request + form + route
SOURCES_PATH = (
    SOURCES_USER_INPUT_BASIC +
    SOURCES_USER_INPUT_FORM +
    SOURCES_USER_INPUT_ROUTE
)

# D7-specific: superglobals + form API
SOURCES_D7 = (
    SOURCES_D7_SUPERGLOBALS +
    SOURCES_USER_INPUT_FORM
)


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

# Drupal messenger — renders HTML in page without escaping
SINKS_XSS_MESSENGER = [
    {"pattern": "\\Drupal::messenger()->addMessage($DATA)"},
    {"pattern": "\\Drupal::messenger()->addMessage($DATA, ...)"},
    {"pattern": "\\Drupal::messenger()->addError($DATA)"},
    {"pattern": "\\Drupal::messenger()->addWarning($DATA)"},
    {"pattern": "\\Drupal::messenger()->addStatus($DATA)"},
    {"pattern": "$MESSENGER->addMessage($DATA)"},
    {"pattern": "$MESSENGER->addMessage($DATA, ...)"},
    {"pattern": "drupal_set_message($DATA)"},
    {"pattern": "drupal_set_message($DATA, ...)"},
]

# Dangerous render-array callable keys — user-controlled values become PHP callables
SINKS_RCE_RENDER_KEYS = [
    {"pattern": "['#pre_render' => $DATA]"},
    {"pattern": "['#post_render' => $DATA]"},
    {"pattern": "['#validate' => $DATA]"},
    {"pattern": "['#submit' => $DATA]"},
    {"pattern": "['#process' => $DATA]"},
    {"pattern": "['#lazy_builder' => $DATA]"},
    {"pattern": "['#theme' => $DATA]"},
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
    # addExpression() evaluates raw SQL fragments
    {"pattern": "$QUERY->addExpression($STR . $VAR)"},
]

SINKS_SQL_INJECTION_PLAIN = [
    {"pattern": "$DB->query(\"SELECT ... \" . $VAR . \" ...\")"},
    {"pattern": "$DB->query('SELECT ... ' . $VAR . ' ...')"},
]

SINKS_UNSERIALIZE = [
    {"pattern": "unserialize($DATA)"},
    {"pattern": "unserialize(base64_decode($DATA))"},
]

SINKS_COMMAND_INJECTION = [
    {"pattern": "exec($CMD)"},
    {"pattern": "shell_exec($CMD)"},
    {"pattern": "system($CMD)"},
    {"pattern": "passthru($CMD)"},
    {"pattern": "proc_open($CMD, ...)"},
    # Symfony Process with array command can still be injected if array is user-built
    {"pattern": "new \\Symfony\\Component\\Process\\Process([$CMD, ...])"},
]

SINKS_FILE_OPERATIONS = [
    {"pattern": "file_get_contents($PATH)"},
    {"pattern": "file_put_contents($PATH, ...)"},
    {"pattern": "fopen($PATH, ...)"},
    {"pattern": "readfile($PATH)"},
    {"pattern": "include($PATH)"},
    {"pattern": "include_once($PATH)"},
    {"pattern": "require($PATH)"},
    {"pattern": "require_once($PATH)"},
    {"pattern": "opendir($PATH)"},
    {"pattern": "scandir($PATH)"},
    {"pattern": "unlink($PATH)"},
    {"pattern": "copy($PATH, ...)"},
    {"pattern": "rename($PATH, ...)"},
]

SINKS_REDIRECT = [
    {"pattern": "new RedirectResponse($DEST)"},
    {"pattern": "new TrustedRedirectResponse($DEST)"},
    {"pattern": "new \\Symfony\\Component\\HttpFoundation\\RedirectResponse($DEST)"},
    {"pattern": "\\Drupal\\Core\\Url::fromUri($DEST)"},
    {"pattern": "Url::fromUri($DEST)"},
    {"pattern": "$RESPONSE->setTargetUrl($DEST)"},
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
    {"pattern": "\\Drupal\\Component\\Utility\\Html::escape(...)"},
    {"pattern": "check_plain(...)"},
]

SANITIZERS_XSS_FILTER = [
    {"pattern": "Xss::filter(...)"},
    {"pattern": "Xss::filterAdmin(...)"},
    {"pattern": "filter_xss(...)"},
    {"pattern": "filter_xss_admin(...)"},
]

SANITIZERS_XSS_MARKUP = [
    # NOTE: Markup::create() is only safe if the input is already sanitized.
    # Used here because in taint mode, data that has passed through Html::escape()
    # or Xss::filter() first is legitimately wrapped in Markup::create().
    {"pattern": "Markup::create(...)"},
]

SANITIZERS_XSS_TRANSLATION = [
    {"pattern": "new TranslatableMarkup(...)"},
    # t() with @var or %var placeholders escapes the values
    # WARNING: t() with !var does NOT escape — rule t-function-unsafe-placeholder catches this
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
    {"pattern": "json_encode($VAR, ...)"},
]

# Access control sanitizers — break taint chain for access checks
SANITIZERS_ACCESS_CHECK = [
    {"pattern": "$ENTITY->access(...)"},
    {"pattern": "$ENTITY->access('view', ...)"},
    {"pattern": "$ENTITY->access('update', ...)"},
    {"pattern": "$ENTITY->access('delete', ...)"},
    {"pattern": "\\Drupal::currentUser()->hasPermission(...)"},
    {"pattern": "$ACCOUNT->hasPermission(...)"},
]

# Redirect sanitizers — safe URL validation
SANITIZERS_REDIRECT = [
    {"pattern": "UrlHelper::isExternal(...)"},
    {"pattern": "\\Drupal\\Component\\Utility\\UrlHelper::isExternal(...)"},
    {"pattern": "\\Drupal\\Core\\Url::fromUserInput(...)"},
    {"pattern": "Url::fromUserInput(...)"},
]

# Path sanitizers — prevent directory traversal
SANITIZERS_PATH = [
    {"pattern": "basename(...)"},
    {"pattern": "realpath(...)"},
    {"pattern": "\\Drupal\\Component\\FileSystem\\FileSystem::basename(...)"},
]

SANITIZERS_SQL_PLACEHOLDER = [
    # Integer cast IS safe for numeric IDs — eliminates injection entirely
    {"pattern": "(int) $VAR"},
    {"pattern": "intval(...)"},
    # escapeLike only safe for LIKE wildcards, not general SQL
    {"pattern": "$DB->escapeLike(...)"},
    # condition() uses proper parameterization
    {"pattern": "$QUERY->condition(...)"},
    {"pattern": "\\Drupal::database()->condition(...)"},
    # NOTE: (string) cast is NOT a SQL sanitizer — a string can contain SQL injection.
    # It is intentionally excluded from this list.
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
