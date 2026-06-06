# Drupal Security Taxonomy

Comprehensive taxonomy of Drupal-specific taint sources, sinks, sanitizers,
and dangerous patterns for static analysis. Derived from:
- Psalm plugin for Drupal (mortenson/psalm-plugin-drupal) stubs
- Mortenson's RenderArrayTainter dangerous keys list
- Drupal.org Security Advisories (SA-CONTRIB, SA-CORE)
- OWASP Top 10 (2025)
- Drupal at your Fingertips (https://www.drupalatyourfingertips.com) — real-world Drupal code patterns

---

## Taint Sources (User Input)

### Request API
```
$request->query->get(...)           # GET parameter
$request->request->get(...)         # POST parameter
$request->getContent()              # Raw request body
$request->query->all()              # All GET parameters
$request->request->all()            # All POST parameters
$request->server->get(...)          # Server variables ($_SERVER)
$request->headers->get(...)         # Request headers
\Drupal::request()->query->get(...) # Static request access
$stack->getCurrentRequest()->...    # Via RequestStack service
$_GET, $_POST, $_REQUEST            # Superglobals (banned in Drupal, but still appear)
```

### Form API
```
$form_state->getValue($key)         # Single form value
$form_state->getValues()            # All form values
$form_state->getUserInput()         # Raw user input (bypasses validation)
$form_state->getSubmitValues()      # Submitted values
$form_state->getValueArray($key)    # Array form value
```

### Entity API
```
$entity->get($field_name)           # Returns FieldItemListInterface
$entity->get($field_name)->value    # Field value (string)
$entity->get($field_name)->getString() # Field as string
$entity->getTitle()                 # Entity title
$entity->label()                    # Entity label
$entity->body->value                # Body field
$entity->field_*->value             # Any field value
$entity->id()                       # Entity ID
$entity->bundle()                   # Entity bundle
$entity->toLink()->getUrl()->toString() # Entity URL
```

### Configuration API
```
$config->get($key)                  # Configuration value (can be admin-configured)
$config->getRawData()               # All configuration data
\Drupal::config($name)->get($key)   # Static config access
```

### Route Parameters
```
$request->attributes->get($param)   # Route parameter
$route_match->getParameter($name)   # RouteMatch parameter
$node = $route_match->getParameter('node') # Entity from route
```

### External/Decoded Data
```
base64_decode($data)                # Decoded base64
json_decode($data)                  # Parsed JSON
simplexml_load_string($data)        # Parsed XML
$doc->loadXML($data)                # Parsed XML (DOMDocument)
unserialize($data)                  # Deserialized PHP
$_COOKIE[$name]                     # Cookie value
$_SESSION[$key]                     # Session value
$_SERVER[$key]                      # Server variable
```

### File Upload
```
$files = $request->files->get(...)  # Uploaded files
$file->getFilename()                # Uploaded filename
$file->getRealPath()                # File path
```

---

## Taint Sinks

### SQL Injection Sinks
```
$connection->query($query)          # Raw SQL query
$connection->queryRange($query)     # Range query
$connection->queryTemporary($query) # Temporary table query
$query->condition($field, $value)   # WHERE condition
$query->where($snippet)             # Raw WHERE snippet
$query->where($snippet, $args)      # WHERE with placeholders
$query->addExpression($expression)  # SQL expression
$query->orderBy($field)             # ORDER BY
$query->having($snippet)            # HAVING clause
$query->groupBy($field)             # GROUP BY
$query->join($table, $alias, $condition) # JOIN
$query->leftJoin(...)               # LEFT JOIN
$query->innerJoin(...)              # INNER JOIN
$query->addJoin(...)                # Add join
db_query($query)                    # Legacy db_query (D7)
db_select($table)                   # Legacy db_select (D7)
```

### XSS/HTML Output Sinks
```
echo $data                          # Direct PHP output
print $data                         # Direct PHP output
echo '...' . $data                  # String concatenation output
printf($format, $data)              # Formatted output
```

### Render Array XSS Sinks
```
$build['#markup'] = $data           # Markup (NOT auto-escaped)
$build['#template'] = $data         # Twig template string
$build['#children'] = $data         # Render children
Markup::create($data)               # Create Markup object (trusts input)
new FormattableMarkup($data, [])    # FormattableMarkup (trusts input)
new TranslatableMarkup($data)       # TranslatableMarkup (trusts input)
new PluralTranslatableMarkup(...)   # PluralTranslatableMarkup
```

### Render Array RCE Sinks (Dangerous Keys)
These keys accept callable references. User input here = Remote Code Execution.
```
$build['#pre_render'] = $callbacks     # Pre-render callbacks
$build['#post_render'] = $callbacks    # Post-render callbacks
$build['#validate'] = $callbacks       # Validation callbacks
$build['#submit'] = $callbacks         # Submit callbacks
$build['#process'] = $callbacks        # Processing callbacks
$build['#after_build'] = $callbacks    # After-build callbacks
$build['#element_validate'] = $callbacks # Element validation
$build['#access_callback'] = $callback # Access callback
$build['#ajax'] = $ajax_settings       # AJAX settings (contains callback)
$build['#lazy_builder'] = $callable    # Lazy builder callable
$build['#value_callback'] = $callable  # Value callback
$build['#file_value_callbacks'] = $callbacks # File callbacks
$build['#date_date_callbacks'] = $callbacks # Date callbacks
$build['#date_time_callbacks'] = $callbacks # Time callbacks
$build['#captcha_validate'] = $callback # CAPTCHA validation
```

### Render Array Safe Keys (Auto-escaped or Not Output)
```
$build['#plain_text'] = $data       # Plain text (auto-escaped)
$build['#allowed_tags'] = $tags     # Allowed HTML tags
$build['#cache'] = $cache           # Cache settings
$build['#attributes'] = $attrs      # HTML attributes
$build['#theme'] = $theme           # Theme hook
$build['#type'] = $type             # Element type
$build['#title'] = $title           # Title (auto-escaped)
$build['#description'] = $desc      # Description (auto-escaped)
$build['#weight'] = $weight         # Weight (integer)
```

### Renderer Sinks
```
$renderer->render($elements)        # Render array
$renderer->renderRoot($elements)    # Render root
$renderer->renderPlain($elements)   # Render plain text
$renderer->renderPlaceholder(...)   # Render placeholder
\Drupal::service('renderer')->render($elements)
```

### Deserialization Sinks
```
unserialize($data)                  # PHP deserialization
unserialize(base64_decode($data))   # Encoded deserialization
```

### XXE Sinks
```
$doc->loadXML($data)                # DOMDocument XML parsing
$doc->loadXML($data, 0)             # Without LIBXML_NONET
simplexml_load_string($data)        # SimpleXML
simplexml_load_file($file)          # SimpleXML from file
$xml = new SimpleXMLElement($data)  # SimpleXML constructor
```

### SSRF Sinks
```
file_get_contents($url)             # Remote URL fetch
curl_exec($ch)                      # cURL execution
fopen($url, 'r')                    # Remote file open
get_headers($url)                   # HTTP headers
```

### Command Injection Sinks
```
exec($cmd)                          # Command execution
system($cmd)                        # Command execution
passthru($cmd)                      # Command execution
shell_exec($cmd)                    # Shell execution
proc_open($cmd, ...)                # Process open
popen($cmd, ...)                    # Process open
pcntl_exec($path)                   # Process execution
```

### Path Traversal Sinks
```
fopen($path, ...)                   # File open
file_get_contents($path)            # File read
file_put_contents($path, ...)       # File write
include($path)                      # Include file
require($path)                      # Require file
include_once($path)                 # Include once
require_once($path)                 # Require once
readfile($path)                     # Read file
copy($src, $dst)                    # Copy file
move_uploaded_file($src, $dst)      # Move uploaded file
unlink($path)                       # Delete file
rmdir($path)                        # Remove directory
```

### Log Injection Sinks
```
\Drupal::logger($channel)->info($message)
\Drupal::logger($channel)->warning($message)
\Drupal::logger($channel)->error($message)
\Drupal::logger($channel)->notice($message)
watchdog($type, $message)           # Legacy watchdog (D7)
```

---

## Taint Sanitizers

### HTML Sanitization
```
Html::escape($text)                 # HTML entity encoding (& < > " ')
Xss::filter($string)                # XSS filtering (removes dangerous tags)
Xss::filterAdmin($string)           # Admin XSS filtering (allows more tags)
Html::cleanCssIdentifier($id)       # CSS identifier sanitization
Html::getId($id)                    # HTML ID sanitization
Html::serialize($dom)               # DOM serialization
strip_tags($string)                 # Strip all HTML tags
htmlspecialchars($string)            # PHP native HTML encoding
```

### SQL Sanitization
```
$connection->escapeLike($string)    # LIKE escape (escapes % _ \)
$db_like = db_like($string)         # Legacy LIKE escape (D7)
# Placeholder parameters in queries
$query->condition('name', ':placeholder', $value) # Parameterized query
```

### URL Sanitization
```
UrlHelper::stripDangerousProtocols($url)  # Remove javascript: etc.
UrlHelper::isValid($url)                  # URL validation
UrlHelper::externalIsLocal($url, $base)   # Check if external
filter_var($url, FILTER_VALIDATE_URL)     # PHP URL validation
filter_var($url, FILTER_VALIDATE_EMAIL)   # Email validation
filter_var($ip, FILTER_VALIDATE_IP)       # IP validation
```

### Input Validation
```
is_numeric($value)                  # Numeric check
ctype_alpha($string)                # Alphabetic check
preg_match($pattern, $input)        # Regex validation
filter_var($value, FILTER_SANITIZE_STRING) # String sanitization
mb_strlen($string)                  # Length check
```

### Drupal-Specific Sanitization
```
Markup::create($string)             # Mark as safe (NOT a sanitizer — trust marker)
$t = t('@text', ['@text' => $val])  # Translation (auto-escapes @placeholder)
$t = t('!text', ['!text' => $val])  # Translation (NO escaping — dangerous)
$t = t('%text', ['%text' => $val])  # Translation (HTML-escaped + emphasis)
SafeMarkup::set($string)            # Mark as safe (deprecated, D8 only)
```

---

## Drupal-Specific Security Patterns

### 1. Render Array Security
- `#plain_text` = safe (auto-escaped by Twig)
- `#markup` = XSS risk (NOT auto-escaped)
- `#template` with user input = XSS risk
- `#pre_render`, `#validate`, `#submit`, `#process`, `#after_build`, `#element_validate`, `#access_callback`, `#ajax`, `#lazy_builder` = RCE risk (callable references)

### 2. Entity Access
- Always call `$entity->access('view', $account)` before exposing entity data
- Check field-level access: `$entity->get($field)->access('view', $account)`
- EntityQuery needs explicit `->accessCheck(TRUE)` or `->accessCheck(FALSE)`
- `$entity->isPublished()` is NOT access control — it's status checking
- **Common pattern**: Many Drupal examples use `->accessCheck(FALSE)` for internal queries (cron, migrations, admin tools). This is acceptable when the query result is not exposed to unprivileged users. Our rules should distinguish between user-facing and internal contexts.

### 3. Route Security
- State-changing routes need `_csrf_token: 'TRUE'` in requirements
- AJAX endpoints need CSRF token validation
- Use `_permission` or `_role` for access control
- `_user_is_logged_in: 'TRUE'` is NOT sufficient for state-changing routes

### 4. Form Security
- `$form_state->getValue()` is a taint source — always validate
- Use `#element_validate` for custom validation
- Use `#maxlength`, `#min`, `#max`, `#pattern` for constraints
- `$form_state->set('value', ...)` bypasses validation — avoid
- `#type => 'textfield'` with `#maxlength` provides server-side enforcement

### 5. Database Security
- Always use placeholders: `$query->condition('name', $value)` not concatenation
- Use `db_like()` for LIKE conditions
- Use `IN` conditions for arrays: `$query->condition('nid', $nids, 'IN')`
- `$query->addExpression()` with concatenation = SQL injection
- `$query->where()` with concatenation = SQL injection

### 6. Twig Security
- `{{ value|raw }}` = XSS (bypasses auto-escaping)
- `{{ value }}` = safe (auto-escaped in Drupal 8+)
- `{{ value|escape }}` = explicitly escaped
- `<tag attr={{ value }}>` = XSS (unquoted attribute)
- `{% autoescape false %}` = XSS risk
- `{{ content.field_name }}` = safe (render array, auto-escaped)
- `{{ content.field_name|raw }}` = XSS risk

### 7. CSRF Protection
- All state-changing operations need CSRF tokens
- Route requirements: `_csrf_token: 'TRUE'`
- Programmatic: `\Drupal::csrfToken()->get($path)`
- AJAX: Add token to drupalSettings or X-CSRF-Token header
- GET requests should NOT have side effects

### 8. Access Control
- Routes: Use `_permission`, `_role`, `_custom_access`
- Entity operations: `$entity->access('view'/'update'/'delete')`
- EntityQuery: `->accessCheck(TRUE)` (respects access) or `->accessCheck(FALSE)` (bypass, use carefully)
- Views: Use specific permissions, not `access content`
- File uploads: Validate file type, size, and permissions

### 9. Serialization Security
- Never `unserialize()` user input — use `json_decode()` instead
- If `unserialize()` is unavoidable, use `['allowed_classes' => FALSE]`
- `base64_decode(unserialize(...))` is a common attack vector
- Cookies and query parameters should never contain serialized data

### 10. XML Security
- Always use `LIBXML_NONET` flag with `loadXML()` / `loadHTML()`
- Use `LIBXML_NOBLANKS` to prevent XXE via blank nodes
- Disable external entity loading: `libxml_disable_entity_loader(true)`
- Validate XML against a schema before parsing

---

## Common False Positive Patterns

These patterns appear frequently in Drupal code and are generally safe. Rules should
account for these to avoid excessive false positives.

### EntityQuery with accessCheck(FALSE)
```php
// Common in cron, migrations, admin tools — acceptable when result is not user-facing
$query = $storage->getQuery()->accessCheck(FALSE)->condition('type', 'article');
```

### Hardcoded render array callbacks
```php
// Safe — callback is a class reference, not user input
$build['#pre_render'] = [MyClass::class, 'preRender'];
$build['#validate'] = ['::validateForm'];
```

### Config values in admin forms
```php
// Config values displayed in admin forms are typically safe (admin-only access)
$form['site_name'] = ['#type' => 'textfield', '#default_value' => $config->get('name')];
```

### Entity fields in Twig templates
```php
// Twig auto-escapes by default — {{ content.field_name }} is safe
// Only |raw is dangerous
```
