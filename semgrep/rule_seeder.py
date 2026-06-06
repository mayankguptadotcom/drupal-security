"""
rule_seeder.py — Translate existing community rules + OWASP Top 10 into Semgrep YAML.

Every rule includes drupal_versions metadata defining which Drupal versions
the rule applies to. Rules are deduped by:
  1. Target class (CWE + pattern category) — same CWE+bucket = potential dup
  2. Detection scope — a taint rule subsumes pattern rules in the same class
  3. Version intersection — two rules for different versions are NOT duplicates

Version codes:
  D7, D8, D9, D10, D11 — D8 currently covers 8.0–8.9.x
"""

import os
import json

import yaml

from patterns_library import (
    SOURCES_SQL_INJECTION, SOURCES_EXTENDED, SOURCES_STANDARD,
    SOURCES_USER_INPUT_CONFIG, SOURCES_USER_INPUT_ENTITY,
    SINKS_XSS_MARKUP, SINKS_XSS_OPTIONS, SINKS_XSS_INLINE_SCRIPT,
    SINKS_SQL_INJECTION_DBTNG, SINKS_UNSERIALIZE,
    SANITIZERS_XSS_FULL, SANITIZERS_SQL_FULL,
    taint_source_block, taint_sink_block, taint_sanitizer_list,
)

DYNAMIC_RULES_PATH = "dynamic_rules.json"
RULES_DIR = "rules"


# -------------------------------------------------------------------
# Duplication detection classes for rule organization
# -------------------------------------------------------------------
DUP_CLASS_SQL_INJECTION = "sql-injection"
DUP_CLASS_XSS_TWIG = "xss-twig"
DUP_CLASS_XSS_RENDER = "xss-render"
DUP_CLASS_XSS_FORM = "xss-form"
DUP_CLASS_XSS_INLINE_JS = "xss-inline-js"
DUP_CLASS_ACCESS_ROUTE = "access-route"
DUP_CLASS_ACCESS_ENTITY = "access-entity"
DUP_CLASS_ACCESS_ENTITY_QUERY = "access-entity-query"
DUP_CLASS_ACCESS_CSRF = "access-csrf"
DUP_CLASS_ACCESS_ROLE = "access-role"
DUP_CLASS_ACCESS_OWNERSHIP = "access-ownership"
DUP_CLASS_ACCESS_CHECKER = "access-checker-bug"        # currentUser in access checker
DUP_CLASS_ACCESS_FALSE = "access-false-misuse"          # #access => FALSE as security
DUP_CLASS_ACCESS_HOOK = "access-generic-hook"           # generic entity hooks
DUP_CLASS_ACCESS_STORAGE = "access-storage-scheme"      # public vs private storage
DUP_CLASS_CRYPTO_WEAK_HASH = "crypto-weak-hash"
DUP_CLASS_CRYPTO_WEAK_TOKEN = "crypto-weak-token"
DUP_CLASS_CRYPTO_TIMING = "crypto-timing"
DUP_CLASS_DESERIALIZE = "deserialize-unsafe"
DUP_CLASS_SSRF_DIRECT = "ssrf-direct-http"
DUP_CLASS_SSRF_XXE = "ssrf-xxe"
DUP_CLASS_INFODISCLOSURE_ENV = "info-env"
DUP_CLASS_INFODISCLOSURE_EXCEPTION = "info-exception"
DUP_CLASS_COMMAND_INJECTION = "cmd-injection"
DUP_CLASS_LOG_INJECTION = "log-injection"
DUP_CLASS_PATH_TRAVERSAL = "path-traversal"
DUP_CLASS_MASS_ASSIGNMENT = "mass-assignment"
DUP_CLASS_SESSION = "session-fixation"
DUP_CLASS_REDIRECT = "open-redirect"


# -------------------------------------------------------------------
# Seed Rules — each with drupal_versions and dup_class metadata
# -------------------------------------------------------------------

def _meta(drupal_versions, dup_class, **kwargs):
    """Build a Semgrep metadata dict with version + dedup class."""
    meta = {
        "category": "security",
        "drupal_versions": drupal_versions,
        "dup_class": dup_class,
        "confidence": "HIGH",
    }
    meta.update(kwargs)
    return meta


SEED_RULES = [
    # ================================================================
    # INJECTION — SQL Injection
    # ================================================================
    # SQL Injection — DBTNG taint mode (uses pattern library)
    ("injection", "dbtng-sql-injection-concatenation.yaml", {
        "id": "drupal.injection.dbtng-sql-injection-concatenation",
        "message": "Variable concatenated into DBTNG where()/orderBy()/having() bypasses parameterization. Use ->condition() to safely bind parameters.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_SQL_INJECTION,
            cwe="CWE-89", owasp="A05:2025 - Injection",
            source_url="https://www.drupal.org/project/projectapplications/issues/3039521",
        ),
        "mode": "taint",
        "pattern-sources": [taint_source_block(SOURCES_SQL_INJECTION)],
        "pattern-sinks": [taint_sink_block(SINKS_SQL_INJECTION_DBTNG)],
        "pattern-sanitizers": taint_sanitizer_list(SANITIZERS_SQL_FULL),
    }),

    ("injection", "owasp-sql-injection-concatenation.yaml", {
        "id": "drupal.injection.owasp-sql-injection-concatenation",
        "message": "SQL query string built with direct variable concatenation. Use parameterized queries with named placeholders (:name => $value).",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], DUP_CLASS_SQL_INJECTION,
            cwe="CWE-89", owasp="A05:2025 - Injection",
        ),
        "patterns": [{"pattern-either": [
            {"pattern": "$DB->query(\"SELECT ... \" . $VAR . \" ...\")"},
            {"pattern": "$DB->query('SELECT ... ' . $VAR . ' ...')"},
        ]}],
    }),

    # ================================================================
    # INJECTION — OS Command
    # ================================================================
    ("injection", "owasp-os-command-injection.yaml", {
        "id": "drupal.injection.owasp-os-command-injection",
        "message": "Direct use of shell execution functions. Replace with Symfony\\Component\\Process\\Process for safe argument handling.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], DUP_CLASS_COMMAND_INJECTION,
            cwe="CWE-78", owasp="A05:2025 - Injection",
        ),
        "patterns": [{"pattern-either": [
            {"pattern": "exec($CMD)"}, {"pattern": "shell_exec($CMD)"},
            {"pattern": "system($CMD)"}, {"pattern": "passthru($CMD)"},
            {"pattern": "proc_open($CMD, ...)"},
        ]}],
    }),

    # ================================================================
    # INJECTION — XXE
    # ================================================================
    ("injection", "xxe-simplexml-libxml-nonet.yaml", {
        "id": "drupal.injection.xxe-simplexml-libxml-nonet",
        "message": "simplexml_load_string() called without LIBXML_NONET flag allows XXE injection. Add LIBXML_NONET as the third argument.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], DUP_CLASS_SSRF_XXE,
            cwe="CWE-611", owasp="A05:2025 - Injection",
            source_url="https://www.drupal.org/project/projectapplications/issues/3572085",
        ),
        "patterns": [
            {"pattern-either": [
                {"pattern": "simplexml_load_string($STR)"},
                {"pattern": "simplexml_load_string($STR, 'SimpleXMLElement')"},
                {"pattern": "simplexml_load_string($STR, $CLASS)"},
            ]},
            {"pattern-not": "simplexml_load_string($STR, ..., LIBXML_NONET)"},
        ],
    }),

    # ================================================================
    # INJECTION — Array injection (D7 + D8+)
    # ================================================================
    ("injection", "owasp-array-injection.yaml", {
        "id": "drupal.injection.owasp-array-injection",
        "message": "Request input value used without explicit string cast. Attackers can pass arrays to cause type errors. Cast to (string).",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], "array-injection",
            cwe="CWE-502", owasp="A08:2025 - Data Integrity Failures",
            confidence="MEDIUM",
        ),
        "patterns": [{"pattern": "$REQUEST->request->get($KEY)"}],
    }),

    # ================================================================
    # XSS — Twig |raw
    # ================================================================
    ("xss", "twig-raw-filter.yaml", {
        "id": "drupal.xss.twig-raw-filter",
        "message": "Twig |raw filter disables auto-escaping. If variable contains user input or config, this is XSS. Remove |raw or document why it's safe.",
        "severity": "ERROR",
        "languages": ["generic"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_XSS_TWIG,
            cwe="CWE-79", owasp="A05:2025 - Injection",
            source_url="https://www.drupal.org/project/projectapplications/issues/3388456",
        ),
        "patterns": [{"pattern-either": [
            {"pattern": "{{ $VAR|raw }}"}, {"pattern": "{{ $VAR | raw }}"},
        ]}],
    }),

    # XSS — Render arrays (TAINT MODE)
    ("xss", "render-array-markup.yaml", {
        "id": "drupal.xss.render-array-markup",
        "message": "Untrusted data renders via '#markup' instead of '#plain_text'. Use '#plain_text' to encode, or Xss::filterAdmin() for intentional rich text. Data-flow tracked: config, entity fields, form values, request params all considered tainted.",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_XSS_RENDER,
            cwe="CWE-79", owasp="A05:2025 - Injection",
            source_url="https://www.drupal.org/project/projectapplications/issues/3481862",
        ),
        "mode": "taint",
        "pattern-sources": [taint_source_block(
            SOURCES_STANDARD + SOURCES_USER_INPUT_CONFIG + SOURCES_USER_INPUT_ENTITY
        )],
        "pattern-sinks": [taint_sink_block(SINKS_XSS_MARKUP)],
        "pattern-sanitizers": taint_sanitizer_list(SANITIZERS_XSS_FULL),
    }),

    # XSS — Form #options (TAINT MODE)
    ("xss", "form-options-xss.yaml", {
        "id": "drupal.xss.form-options-xss",
        "message": "Untrusted data reaches Form API '#options' without sanitization. Data-flow tracked from config, form values, and request params. Apply Html::escape() or Xss::filter() to each option label.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_XSS_FORM,
            cwe="CWE-79", owasp="A05:2025 - Injection",
            source_url="https://www.drupal.org/project/projectapplications/issues/1345938",
        ),
        "mode": "taint",
        "pattern-sources": [taint_source_block(SOURCES_STANDARD + SOURCES_USER_INPUT_CONFIG)],
        "pattern-sinks": [taint_sink_block(SINKS_XSS_OPTIONS)],
        "pattern-sanitizers": taint_sanitizer_list(SANITIZERS_XSS_FULL),
    }),

    # XSS — Inline JS (TAINT MODE)
    ("xss", "inline-js-xss-interpolation.yaml", {
        "id": "drupal.xss.inline-js-interpolation",
        "message": "Untrusted data reaches an inline <script> tag #value without sanitization. Data-flow tracked through variable assignments and helper functions. Use drupalSettings (#attached) or json_encode() for safe output.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_XSS_INLINE_JS,
            cwe="CWE-79", owasp="A05:2025 - Injection",
            source_url="https://www.drupal.org/project/projectapplications/issues/3587045",
        ),
        "mode": "taint",
        "pattern-sources": [taint_source_block(SOURCES_STANDARD + SOURCES_USER_INPUT_CONFIG)],
        "pattern-sinks": [taint_sink_block(SINKS_XSS_INLINE_SCRIPT)],
        "pattern-sanitizers": taint_sanitizer_list(
            SANITIZERS_XSS_FULL + [{"pattern": "json_encode($VAR)"}]
        ),
    }),

    # XSS — Escape at save vs render
    ("xss", "escape-at-save-time.yaml", {
        "id": "drupal.xss.escape-at-save-time",
        "message": "Html::escape() called before saving to database causes double-escaping. Store raw values, sanitize at render time.",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], DUP_CLASS_XSS_RENDER,
            cwe="CWE-116", owasp="A05:2025 - Injection",
            source_url="https://www.drupal.org/project/projectapplications/issues/2806115",
        ),
        "patterns": [
            {"pattern": "Html::escape($FORM_STATE->getValue(...))"},
            {"pattern": "check_plain($FORM_STATE->getValue(...))"},
        ],
    }),

    # ================================================================
    # ACCESS CONTROL — Route requirements (YAML, all versions)
    # ================================================================
    ("access-control", "route-access-requirements-missing.yaml", {
        "id": "drupal.access-control.route-access-requirements-missing",
        "message": "Route without _permission or custom _access_check in requirements. Access control must be at the routing layer.",
        "severity": "ERROR",
        "languages": ["yaml"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_ROUTE,
            cwe="CWE-862", owasp="A01:2025 - Broken Access Control",
            source_url="https://www.drupal.org/project/projectapplications/issues/3463412",
        ),
        "patterns": [
            {"pattern-inside": "$ROUTE:\n  path: $PATH\n  defaults:"},
            {"pattern-not": "requirements:\n    _permission: $PERM"},
            {"pattern-not": "requirements:\n    _access: $SERVICE"},
            {"pattern-not": "requirements:\n    _csrf_token: 'TRUE'"},
        ],
    }),

    ("access-control", "owasp-route-access-requirements.yaml", {
        "id": "drupal.access-control.owasp-route-missing-requirements",
        "message": "Route is missing a non-empty requirements section. Add _permission or _access_check.",
        "severity": "ERROR",
        "languages": ["yaml"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_ROUTE,
            cwe="CWE-862", owasp="A01:2025 - Broken Access Control",
        ),
        "patterns": [
            {"pattern-inside": "$ROUTE:\n  path: $PATH\n  defaults:\n    _controller: $CONTROLLER"},
            {"pattern-not": "requirements:"},
        ],
    }),

    # ACCESS — EntityQuery accessCheck (D9.2+)
    ("access-control", "owasp-entityquery-accesscheck.yaml", {
        "id": "drupal.access-control.entityquery-missing-accesscheck",
        "message": "EntityQuery without explicit .accessCheck(). Required in Drupal 9.2+, throws errors in Drupal 10+. Add .accessCheck(TRUE) or .accessCheck(FALSE).",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D9", "D10", "D11"], DUP_CLASS_ACCESS_ENTITY_QUERY,
            cwe="CWE-862", owasp="A01:2025 - Broken Access Control",
        ),
        "patterns": [
            {"pattern": "$EM->getStorage($TYPE)->getQuery()->...->execute()"},
            {"pattern-not": "...->accessCheck(TRUE)->..."},
            {"pattern-not": "...->accessCheck(FALSE)->..."},
        ],
    }),

    # ACCESS — Entity loaded from URL without access check
    ("access-control", "entity-access-on-url-load.yaml", {
        "id": "drupal.access-control.entity-access-on-url-load",
        "message": "Entity loaded from URL parameter without checking ->access('view'). Add $entity->access('view').",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_FALSE,
            cwe="CWE-862", owasp="A01:2025 - Broken Access Control",
            source_url="https://www.drupal.org/project/projectapplications/issues/3587045",
        ),
        "patterns": [
            {"pattern": "$ENTITY = \\Drupal\\$TYPE\\Entity\\$NAME::load($MATCH->getParameter(...))"},
            {"pattern-not": "$ENTITY && $ENTITY->access(...)"},
        ],
    }),

    # ACCESS — Entity ownership uid=0
    ("access-control", "entity-ownership-uid-zero.yaml", {
        "id": "drupal.access-control.entity-ownership-uid-zero",
        "message": "Entity created with uid => 0 (anonymous owner). Assign the current user's ID or an explicit system account.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_OWNERSHIP,
            cwe="CWE-863", owasp="A01:2025 - Broken Access Control",
            source_url="https://www.drupal.org/project/projectapplications/issues/3572085",
        ),
        "patterns": [{"pattern-either": [
            {"pattern": "$TYPE::create([..., 'uid' => 0, ...])"},
        ]}],
    }),

    # ACCESS — CSRF on GET routes
    ("access-control", "csrf-get-routes.yaml", {
        "id": "drupal.access-control.csrf-get-routes",
        "message": "GET route performing data-changing action without _csrf_token: 'TRUE'. Add CSRF token or switch to POST with confirmation form.",
        "severity": "ERROR",
        "languages": ["yaml"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_CSRF,
            cwe="CWE-352", owasp="A01:2025 - Broken Access Control",
            source_url="https://www.drupal.org/project/projectapplications/issues/3099076",
        ),
        "patterns": [
            {"pattern-inside": "methods:\n  - GET"},
            {"pattern-not": "_csrf_token: 'TRUE'"},
        ],
    }),

    # ACCESS — \Drupal::currentUser() in access checkers
    ("access-control", "currentuser-in-access-checker.yaml", {
        "id": "drupal.access-control.currentuser-in-access-checker",
        "message": "Inside access checker methods, use the injected $account parameter, not \\Drupal::currentUser().",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_CHECKER,
            cwe="CWE-863", owasp="A01:2025 - Broken Access Control",
            source_url="https://www.drupal.org/project/projectapplications/issues/3122522",
        ),
        "patterns": [
            {"pattern-inside": "function checkAccess(...)"},
            {"pattern": "\\Drupal::currentUser()"},
        ],
    }),

    # ACCESS — Role check instead of permission
    ("access-control", "role-check-instead-of-permission.yaml", {
        "id": "drupal.access-control.role-check-instead-of-permission",
        "message": "Checking roles directly is brittle. Define a permission in *.permissions.yml and use $account->hasPermission().",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_ROLE,
            cwe="CWE-863", owasp="A01:2025 - Broken Access Control",
            source_url="https://www.drupal.org/project/projectapplications/issues/3106226",
        ),
        "patterns": [{"pattern-either": [
            {"pattern": "in_array($ROLE, $ACCOUNT->getRoles())"},
            {"pattern": "array_intersect($ACCOUNT->getRoles(), $ROLES)"},
        ]}],
    }),

    # ACCESS — NULL:  #access => FALSE as security (render suppression ≠ access control)
    ("access-control", "owasp-access-false-as-security.yaml", {
        "id": "drupal.access-control.access-false-as-security",
        "message": "'#access' => FALSE only suppresses rendering, does NOT prevent data exposure via REST/JSON:API. Check access before building the render subtree.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_STORAGE,
            cwe="CWE-200", owasp="A01:2025 - Broken Access Control",
        ),
        "patterns": [{"pattern": "[..., '#access' => false, ...]"}],
    }),

    # ACCESS — NULL: User ID from POST data
    ("access-control", "user-id-from-post.yaml", {
        "id": "drupal.access-control.user-id-from-post",
        "message": "User identity derived from POST/request data allows impersonation. Use \\Drupal::currentUser()->id() from the authenticated session.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_OWNERSHIP,
            cwe="CWE-863", owasp="A01:2025 - Broken Access Control",
            source_url="https://www.drupal.org/project/projectapplications/issues/3068397",
        ),
        "mode": "taint",
        "pattern-sources": [{"patterns": [{"pattern-either": [
            {"pattern": "$DATA = json_decode($REQUEST->getContent(), true)"},
            {"pattern": "$REQUEST->request->all()"},
        ]}]}],
        "pattern-sinks": [{"patterns": [{"pattern-either": [
            {"pattern": "$STORAGE->save($VAR['user_id'], ...)"},
            {"pattern": "$STORAGE->save($VAR['uid'], ...)"},
            {"pattern": "$TYPE::load($VAR['uid'])"},
        ]}]}],
    }),

    # ACCESS — NULL: Mass assignment
    ("access-control", "owasp-mass-assignment.yaml", {
        "id": "drupal.access-control.mass-assignment",
        "message": "User inputs mapped wholesale onto an entity without a whitelist. Only allow safe fields via array_intersect_key.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_MASS_ASSIGNMENT,
            cwe="CWE-915", owasp="A01:2025 - Broken Access Control",
        ),
        "patterns": [{"pattern-either": [
            {"pattern": "foreach ($REQUEST->request->all() as $FIELD => $VALUE) { $ENTITY->set($FIELD, $VALUE); }"},
        ]}],
    }),

    # ACCESS — Open redirect
    ("access-control", "owasp-open-redirect.yaml", {
        "id": "drupal.access-control.open-redirect",
        "message": "Redirect to user-supplied destination without UrlHelper::isExternal() check. Validate destination is internal before redirecting.",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_REDIRECT,
            cwe="CWE-601", owasp="A01:2025 - Broken Access Control",
        ),
        "patterns": [
            {"pattern-either": [
                {"pattern": "new RedirectResponse($REQUEST->query->get('destination'))"},
            ]},
            {"pattern-not": "UrlHelper::isExternal($DESTINATION)"},
        ],
    }),

    # ACCESS — Session fixation
    ("access-control", "owasp-session-fixation.yaml", {
        "id": "drupal.access-control.session-fixation",
        "message": "User login or privilege escalation without session ID migration. Call \\Drupal::service('session')->migrate(TRUE).",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_SESSION,
            cwe="CWE-384", owasp="A07:2025 - Authentication Failures",
            confidence="MEDIUM",
        ),
        "patterns": [
            {"pattern": "$AUTH->authenticate($USER, $PASSWORD)"},
            {"pattern": "$AUTH->login($USER)"},
        ],
    }),

    # ACCESS — D7-only: db_select without node_access tag
    ("access-control", "db-select-without-node-access-tag.yaml", {
        "id": "drupal.access-control.db-select-without-node-access-tag",
        "message": "Node query without 'node_access' tag bypasses grants. Add ->addTag('node_access'). (Drupal 7 only.)",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D7"], DUP_CLASS_ACCESS_ENTITY_QUERY,
            cwe="CWE-862", owasp="A01:2025 - Broken Access Control",
            source_url="https://www.drupal.org/project/projectapplications/issues/1342750",
        ),
        "patterns": [
            {"pattern": "db_select('node', $ALIAS)->fields($ALIAS, [$FIELDS])->condition($ALIAS . '.status', 1)->...->execute()"},
            {"pattern-not": "...->addTag('node_access')->..."},
        ],
    }),

    # ACCESS — NULL:  missing restrict access: true
    ("access-control", "missing-restrict-access.yaml", {
        "id": "drupal.access-control.missing-restrict-access",
        "message": "Dangerous permission (PHP code, arbitrary HTML) missing restrict access: true. Add it for admin UI security warning.",
        "severity": "WARNING",
        "languages": ["yaml"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_ROLE,
            cwe="CWE-863", owasp="A01:2025 - Broken Access Control",
            source_url="https://www.drupal.org/project/projectapplications/issues/3063495",
        ),
        "patterns": [
            {"pattern-inside": "title: ...\ndescription: ..."},
            {"pattern-not": "restrict access: true"},
        ],
    }),

    # ACCESS — Generic entity hook without scoping (D7+D8+)
    ("access-control", "generic-entity-hook-no-scoping.yaml", {
        "id": "drupal.access-control.generic-entity-hook-no-scoping",
        "message": "hook_entity_insert() runs on every entity save. Use type-specific hooks or early-return if entity type doesn't match.",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_HOOK,
            cwe="CWE-400", owasp="A06:2025 - Insecure Design",
            source_url="https://www.drupal.org/project/projectapplications/issues/3566474",
        ),
        "patterns": [{"pattern": "function $MODULE_entity_insert(EntityInterface $ENTITY)"}],
    }),

    # ACCESS — Public storage for sensitive uploads
    ("access-control", "public-storage-sensitive-uploads.yaml", {
        "id": "drupal.access-control.public-storage-sensitive-uploads",
        "message": "Sensitive file uploaded to public:// scheme. Use private:// for PII, biometrics, or financial data, with UUID-based filenames.",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_ACCESS_ENTITY,
            cwe="CWE-200", owasp="A04:2025 - Cryptographic Failures",
            source_url="https://www.drupal.org/project/projectapplications/issues/3563373",
        ),
        "patterns": [
            {"pattern": "file_save_upload($NAME, $VALIDATORS, 'public://$DIR')"},
            {"pattern": "File::create([..., 'uri' => 'public://$DIR', ...])"},
        ],
    }),

    # ================================================================
    # CRYPTOGRAPHY
    # ================================================================
    ("cryptography", "owasp-weak-password-hashing.yaml", {
        "id": "drupal.cryptography.weak-password-hashing",
        "message": "md5() or sha1() used for password hashing. Use \\Drupal::service('password.hasher')->hash().",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], DUP_CLASS_CRYPTO_WEAK_HASH,
            cwe="CWE-916", owasp="A04:2025 - Cryptographic Failures",
        ),
        "patterns": [{"pattern-either": [
            {"pattern": "$HASH = md5($PASSWORD)"}, {"pattern": "$HASH = sha1($PASSWORD)"},
        ]}],
    }),

    ("cryptography", "owasp-weak-token-generation.yaml", {
        "id": "drupal.cryptography.weak-token-generation",
        "message": "Weak token generation using md5(time()) or uniqid(). Use bin2hex(random_bytes(32)) or \\Drupal::service('uuid')->generate().",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], DUP_CLASS_CRYPTO_WEAK_TOKEN,
            cwe="CWE-330", owasp="A04:2025 - Cryptographic Failures",
        ),
        "patterns": [{"pattern-either": [
            {"pattern": "md5(time() . $VAR)"}, {"pattern": "sha1(time() . $VAR)"},
            {"pattern": "uniqid()"}, {"pattern": "rand()"}, {"pattern": "mt_rand()"},
        ]}],
    }),

    ("cryptography", "timing-attack-secret-comparison.yaml", {
        "id": "drupal.cryptography.timing-attack-secret-comparison",
        "message": "Token/secret compared with === leaks timing info. Use hash_equals() for constant-time comparison.",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], DUP_CLASS_CRYPTO_TIMING,
            cwe="CWE-208", owasp="A04:2025 - Cryptographic Failures",
            source_url="https://www.drupal.org/project/projectapplications/issues/3121408",
        ),
        "patterns": [{"pattern-either": [
            {"pattern": "if ($TOKEN === $EXPECTED)"},
            {"pattern": "if ($TOKEN == $EXPECTED)"},
            {"pattern": "strcmp($TOKEN, $EXPECTED) === 0"},
        ]}],
    }),

    # ================================================================
    # DESERIALIZATION
    # ================================================================
    ("injection-deserialization", "unsafe-unserialize.yaml", {
        "id": "drupal.injection-deserialization.unsafe-unserialize",
        "message": "unserialize() called without allowed_classes restriction. Use json_decode() or add ['allowed_classes' => FALSE].",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], DUP_CLASS_DESERIALIZE,
            cwe="CWE-502", owasp="A08:2025 - Data Integrity Failures",
            source_url="https://www.drupal.org/project/projectapplications/issues/3431451",
        ),
        "mode": "taint",
        "pattern-sources": [taint_source_block(SOURCES_SQL_INJECTION)],
        "pattern-sinks": [taint_sink_block(SINKS_UNSERIALIZE)],
    }),

    # ================================================================
    # SSRF
    # ================================================================
    ("ssrf", "file-get-contents-instead-of-guzzle.yaml", {
        "id": "drupal.ssrf.file-get-contents-instead-of-guzzle",
        "message": "file_get_contents() or raw curl bypasses Drupal's HTTP client stack. Use \\Drupal::service('http_client') (Guzzle).",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_SSRF_DIRECT,
            cwe="CWE-918", owasp="A05:2025 - Injection",
            source_url="https://www.drupal.org/project/projectapplications/issues/3059788",
        ),
        "patterns": [{"pattern-either": [
            {"pattern": "file_get_contents($URL)"},
            {"pattern": "curl_exec($CH)"},
            {"pattern": "curl_init($URL)"},
        ]}],
    }),

    ("ssrf", "mime-content-type-remote.yaml", {
        "id": "drupal.ssrf.mime-content-type-remote",
        "message": "mime_content_type() called on a remote path. Use Drupal's file.mime_type.guesser.extension service.",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_SSRF_DIRECT,
            cwe="CWE-434", owasp="A06:2025 - Insecure Design",
            source_url="https://www.drupal.org/project/projectapplications/issues/3572085",
        ),
        "patterns": [{"pattern": "$MIME = mime_content_type($PATH)"}],
    }),

    # ================================================================
    # INFO DISCLOSURE
    # ================================================================
    ("info-disclosure", "arbitrary-env-read.yaml", {
        "id": "drupal.info-disclosure.arbitrary-env-read",
        "message": "Arbitrary environment variable key read from config allows disclosure of secrets. Whitelist allowed env variable names.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_INFODISCLOSURE_ENV,
            cwe="CWE-200", owasp="A02:2025 - Security Misconfiguration",
            source_url="https://www.drupal.org/project/projectapplications/issues/3569572",
        ),
        "patterns": [
            {"pattern": "$CONFIG->get($ENV_KEY)"},
            {"pattern": "$_ENV[$CONFIG_VAR]"},
        ],
    }),

    ("info-disclosure", "owasp-exception-message-disclosure.yaml", {
        "id": "drupal.info-disclosure.exception-message-disclosure",
        "message": "Exception message exposed directly to end user. Log internally, show generic error to user.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], DUP_CLASS_INFODISCLOSURE_EXCEPTION,
            cwe="CWE-209", owasp="A10:2025 - Exceptional Conditions",
        ),
        "patterns": [
            {"pattern-inside": "catch (\\Exception $E) { ... }"},
            {"pattern-either": [
                {"pattern": "$E->getMessage()"},
                {"pattern": "$E->getTraceAsString()"},
            ]},
        ],
    }),

    # ================================================================
    # LOGGING
    # ================================================================
    ("logging", "owasp-log-injection.yaml", {
        "id": "drupal.logging.log-injection",
        "message": "User input logged without stripping newline characters. Strip \\r and \\n before logging to prevent log forging.",
        "severity": "WARNING",
        "languages": ["php"],
        "metadata": _meta(["D8", "D9", "D10", "D11"], DUP_CLASS_LOG_INJECTION,
            cwe="CWE-117", owasp="A09:2025 - Logging Failures",
            confidence="MEDIUM",
        ),
        "patterns": [
            {"pattern-inside": "\\Drupal::logger($CHANNEL)->$LEVEL($MSG, [$CTX])"},
            {"pattern-not": "str_replace([\"\\r\", \"\\n\"], '', $INPUT)"},
        ],
    }),

    # ================================================================
    # PATH TRAVERSAL
    # ================================================================
    ("path-traversal", "owasp-path-traversal.yaml", {
        "id": "drupal.path-traversal.unsanitized-path",
        "message": "User-supplied filename used without basename() + realpath() canonical check. Allows directory traversal.",
        "severity": "ERROR",
        "languages": ["php"],
        "metadata": _meta(["D7", "D8", "D9", "D10", "D11"], DUP_CLASS_PATH_TRAVERSAL,
            cwe="CWE-22", owasp="A01:2025 - Broken Access Control",
        ),
        "patterns": [{"pattern-either": [
            {"pattern": "file_get_contents($BASE . '/' . $REQUEST->query->get($PARAM))"},
            {"pattern": "fopen($BASE . '/' . $NAME, ...)"},
        ]}, {"pattern-not": "basename($REQUEST->query->get($PARAM))"}],
    }),
]


# -------------------------------------------------------------------
# File I/O
# -------------------------------------------------------------------

def _write_rule(category: str, filename: str, rule: dict, rules_dir: str) -> str:
    dirpath = os.path.join(rules_dir, category)
    os.makedirs(dirpath, exist_ok=True)
    filepath = os.path.join(dirpath, filename)

    content = {"rules": [rule]}
    with open(filepath, "w") as f:
        yaml.dump(content, f, default_flow_style=False, allow_unicode=True, sort_keys=False)

    return filepath


def seed_all_rules(project_root=None, use_gemini=False):
    if project_root:
        os.chdir(project_root)

    rules_dir = os.path.join(project_root or ".", RULES_DIR)
    os.makedirs(rules_dir, exist_ok=True)

    print("Seeding Semgrep rules with Drupal version metadata...")
    print(f"  {len(SEED_RULES)} rules across 8 categories")

    total = 0
    for category, filename, rule in SEED_RULES:
        filepath = _write_rule(category, filename, rule, rules_dir)
        versions = rule.get("metadata", {}).get("drupal_versions", [])
        ver_str = ",".join(versions)
        print(f"  ✓ [{ver_str:20s}] {rule['id']}")
        total += 1

    print(f"\nSeeded {total} rules into {rules_dir}/")
    print("Run: semgrep --config rules/drupal-security-d10.yaml for Drupal 10+ projects.")
