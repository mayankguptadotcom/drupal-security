---
name: drupal-security
description: >-
  Drupal secure coding rules mapped to OWASP Top 10 (2025). Invoke whenever reviewing
  Drupal module code, writing secure Drupal PHP, auditing access control, or checking
  for SQL injection, XSS, CSRF, or other vulnerabilities in Drupal projects.
---

# Drupal Security & Best Practices Skill (OWASP Top 10 - 2025 Hardened)

## Overview
This skill is designed to guide developers and agents in writing pristine, secure, and idiomatic Drupal modules. It maps directly to the international **OWASP Top 10 (2025)** secure coding standard, optimized for Drupal Core and Contributed module architectures.

---

## How To Use This Skill
When auditing Drupal code, always verify that the code complies with:
1. **The Static Standards:** Ensure PHPCS passes standard `Drupal` and `DrupalPractice` rulesets, and PHPStan reaches Level 8.
2. **The OWASP 2025 Core Rules:** Apply the base security principles listed below.
3. **The Dynamic Rules:** Apply the community-sourced rules fetched dynamically from Drupal.org issue queues.

---

## OWASP Top 10 (2025) Hardened Security Rules

### A01:2025 – Broken Access Control

#### A. Route and Entity Access
- **Rule**: Every route defined in `*.routing.yml` MUST have a non-empty `requirements` section.
- **Rule**: Enforce access checks on CRUD operations (`'update'`, `'delete'`, `'create'`) before modifying entities.
- **Insecure**:
  ```yaml
  my_module.admin:
    path: '/admin/config/my-module'
    defaults:
      _controller: '\Drupal\my_module\Controller\AdminController::content'
  ```
- **Secure**:
  ```yaml
  my_module.admin:
    path: '/admin/config/my-module'
    defaults:
      _controller: '\Drupal\my_module\Controller\AdminController::content'
    requirements:
      _permission: 'administer my module configuration'
  ```

#### B. Field-Level Access Control
- **Rule**: Check field-level access (`$entity->field_name->access('view')`) before displaying sensitive custom fields.
- **Insecure**:
  ```php
  $render['ssn'] = $node->field_ssn->view(); // Exposed unconditionally!
  ```
- **Secure**:
  ```php
  if ($node->field_ssn->access('view', $account)) {
    $render['ssn'] = $node->field_ssn->view();
  }
  ```

#### C. Mass Assignment Prevention (CWE-915)
- **Rule**: Never map user-supplied inputs wholesale onto entities. Always enforce a strict whitelist.
- **Insecure**:
  ```php
  foreach ($request->request->all() as $field => $value) {
    $entity->set($field, $value); // Allows modifying uid, status, or any protected field
  }
  ```
- **Secure**:
  ```php
  $allowed_fields = ['field_bio', 'field_phone'];
  $inputs = $request->request->all();
  foreach (array_intersect_key($inputs, array_flip($allowed_fields)) as $field => $value) {
    $entity->set($field, $value);
  }
  ```

#### D. Open Redirect Prevention (CWE-601)
- **Rule**: Never redirect to user-supplied URLs without validation. Block external redirects using `UrlHelper::isExternal()`.
- **Insecure**:
  ```php
  $destination = $request->query->get('destination');
  return new RedirectResponse($destination);
  ```
- **Secure**:
  ```php
  use Drupal\Component\Utility\UrlHelper;
  use Symfony\Component\HttpFoundation\RedirectResponse;
  use Drupal\Core\Url;

  $destination = $request->query->get('destination', '<front>');
  if (UrlHelper::isExternal($destination)) {
    $destination = '<front>'; // Fallback to homepage if external link detected
  }
  return new RedirectResponse(Url::fromUserInput($destination)->setAbsolute()->toString());
  ```

#### E. Access Suppression in Render Arrays
- **Rule**: Avoid utilizing `'#access' => FALSE` in render arrays to secure confidential data; setting access to FALSE only hides it visually but does not prevent data processing or endpoint exposure. Ensure access is checked before the subtree is built.
- **Insecure**:
  ```php
  // Insecure: the sensitive subtree is still built and may be exposed via REST/JSON API
  $build['secret_data'] = [
    '#type' => 'markup',
    '#markup' => $entity->field_secret->value,
    '#access' => FALSE, // Only hides rendering — does NOT prevent endpoint exposure
  ];
  ```
- **Secure**:
  ```php
  // Secure: only build the subtree when the user actually has access
  if ($entity->access('view', $account) && $account->hasPermission('view secret data')) {
    $build['secret_data'] = [
      '#type' => 'markup',
      '#markup' => $entity->field_secret->value,
    ];
  }
  // If $build['secret_data'] is never set, it cannot leak via any endpoint.
  ```

---

### A02:2025 – Security Misconfiguration

#### A. Host Header Injection Prevention
- **Rule**: Enforce trusted host configurations in `settings.php` to prevent Host header poisoning.
- **Guideline**: Ensure `$settings['trusted_host_patterns']` is populated in production environments.

#### B. Prevent PHP Execution in Assets Directory
- **Rule**: Never allow PHP scripts to be executed from public storage directories (e.g. `public://`). Ensure a robust `.htaccess` (or Nginx equivalent) is deployed to public folders.

#### C. Sanitize Production Error Levels
- **Rule**: Disable direct PHP error output on production servers to prevent information leakage of system paths or database structures.
- **Guideline**: In `settings.php`, set:
  ```php
  $config['system.logging']['error_level'] = 'hide';
  ```

#### D. Commit Risk of Local Overrides
- **Rule**: Never commit environment-specific or credentials-containing configuration files like `settings.local.php` to version control. Always list them in `.gitignore`.

#### E. File Permissions Hardening
- **Rule**: Ensure strict file system permissions inside production environments. Active configuration files like `settings.php` and `settings.local.php` should be set to read-only (`444` or `400`) during deployments.

#### F. HTTP Security Response Headers & Fingerprint Removal
- **Rule**: Implement standard HTTP security response headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options`, `Referrer-Policy`) and disable version disclosures like the `X-Generator: Drupal` header.
- **Guideline**: Implement these headers declaratively using the community-standard `SecKit` (Security Kit) module.

#### G. Secure update.php and install.php
- **Rule**: Ensure direct access to update/install scripts is restricted on production servers.
- **Guideline**: Verify `$settings['update_free_access']` is explicitly set to `FALSE` in `settings.php`.

---

### A03:2025 – Software Supply Chain Failures

#### A. Dependency Vulnerability Audits
- **Rule**: Always perform dependency audits on the local codebase and CI pipelines.
- **Guideline**: Run `composer audit` and `drush pm:security` during local audits and as blocking stages in GitLab CI/GitHub Actions.
- **Guideline**: Run transitive dependency checks recursively to map risks inside the full dependency tree, not just direct packages.

#### B. Composer Plugins & Shell Vetting
- **Rule**: Never execute unvetted third-party Composer plugin scripts during installations, as they run arbitrary code with build-server privileges.
- **Guideline**: Disable plugins on automated or insecure environments using `composer install --no-plugins` or strictly whitelist trusted run hooks using `composer config allow-plugins`.

#### C. Semantic Version Pinning
- **Rule**: Enforce strict lockfile integrity checking in CI and use conservative version constraints (pinning exact versions or narrow minor ranges `~X.Y.Z`) instead of loose constraints `^` to prevent untrusted transitive releases from breaking builds.

---

### A04:2025 – Cryptographic Failures

#### A. Strong Password Hashing
- **Rule**: Never use insecure hashing algorithms like `md5()` or `sha1()` for sensitive structures or credentials. Always use Drupal's built-in password hashing service.
- **Insecure**:
  ```php
  $hashed = md5($password);
  ```
- **Secure**:
  ```php
  $hasher = \Drupal::service('password.hasher');
  $hashed = $hasher->hash($password);
  ```

#### B. Cookie Security Hardening
- **Rule**: Force strict session cookie flags in `settings.php` for production environments.
- **Guideline**: Ensure cookies are flagged secure and httponly:
  ```ini
  ini_set('session.cookie_secure', '1');
  ini_set('session.cookie_httponly', '1');
  ```

#### C. Database Encryption at Rest
- **Rule**: Encrypt sensitive data fields at rest (e.g. personally identifiable information, biometrics, bank details) before storage in the database.
- **Guideline**: Use the community `Encrypt` and `Key` modules to define cryptographic configurations for field-level encryption.

#### D. Cryptographically Secure Token Generation
- **Rule**: Never generate unique identifiers or temporary security tokens using weak pseudo-random patterns like `md5(time())`. Use PHP's cryptographically secure random generator or Drupal's UUID service.
- **Insecure**:
  ```php
  $token = md5(time() . $user_id);
  ```
- **Secure**:
  ```php
  $token = bin2hex(random_bytes(32));
  // Or:
  $token = \Drupal::service('uuid')->generate();
  ```

---

### A05:2025 – Injection

#### A. SQL Injection
- **Rule**: Never concatenate raw input directly into database queries. Always use parametrized placeholders.
- **Insecure**:
  ```php
  $database->query("SELECT * FROM {my_table} WHERE name = '" . $user_input . "'");
  ```
- **Secure**:
  ```php
  $database->query("SELECT * FROM {my_table} WHERE name = :name", [':name' => $user_input]);
  ```

#### B. OS Command Injection
- **Rule**: Prohibit direct system executions via native functions like `exec()`, `shell_exec()`, `passthru()`, or `system()`. Always use Symfony's `Process` component with discrete arguments.
- **Insecure**:
  ```php
  $safe_branch = escapeshellarg($user_provided_branch);
  $output = shell_exec("git log " . $safe_branch); // Still susceptible to arg injection or shell exploits
  ```
- **Secure**:
  ```php
  use Symfony\Component\Process\Process;

  $process = new Process(['git', 'log', $user_provided_branch]);
  $process->mustRun();
  $output = $process->getOutput();
  ```

#### C. Regular Expression Denial of Service (ReDoS)
- **Rule**: Never pass untrusted user-controlled input directly into regular expression pattern compilers without validation or strict sanitization to prevent backtracking-based Denial of Service (ReDoS).

---

### A06:2025 – Insecure Design

#### A. Secure-by-Default File Uploads
- **Rule**: All file uploads must be secured using explicit validators and restricted target schemes.
- **Insecure**:
  ```php
  $file = file_save_upload('upload_field', [], 'public://uploads'); // Unrestricted uploads
  ```
- **Secure**:
  ```php
  use Drupal\Component\Utility\Environment;
  use Drupal\Core\File\FileSystemInterface;

  $validators = [
    'file_validate_extensions' => ['png jpg jpeg pdf'],
    'file_validate_size' => [Environment::getUploadMaxSize()],
  ];
  
  $file = file_save_upload(
    'upload_field', 
    $validators, 
    'private://uploads', // Default to private storage scheme
    0, 
    FileSystemInterface::EXISTS_RENAME
  );
  ```

---

### A07:2025 – Authentication Failures

#### A. Brute-Force Login Protection (Flood Service)
- **Rule**: Protect any custom authentication or sensitive actions from abuse using Drupal's built-in `flood` service. Do NOT register flood attempts unless the actual operation fails (to prevent locking out valid users on success).
- **Secure**:
  ```php
  $flood = \Drupal::service('flood');
  $ip = \Drupal::request()->getClientIp();
  
  if (!$flood->isAllowed('my_module.login_attempt', 5, 3600, $ip)) {
    throw new \Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException(3600, 'Rate limit exceeded.');
  }
  
  // Perform authentication check
  $success = $this->authService->check($user, $password);
  
  if (!$success) {
    // ONLY register flood event on actual validation failure!
    $flood->register('my_module.login_attempt', 3600, $ip);
  }
  ```

#### B. Session Fixation Prevention
- **Rule**: Explicitly migrate session IDs upon any user privilege escalation (e.g. logging in, changing password, switching roles).
- **Secure**:
  ```php
  \Drupal::service('session')->migrate(TRUE); // Regenerates session ID, preserving attributes
  ```

#### C. Account Enumeration Prevention
- **Rule**: Ensure authentication, login, and password-reset interfaces return identical messages for both valid and invalid usernames. Never disclose whether an account exists.

#### D. Password Complexity Policies & MFA
- **Rule**: Enforce rigid password complexity rules and multi-factor authentication (MFA) on secure portals.
- **Guideline**: Integrate the community `password_policy` and `tfa` (Two-Factor Authentication) modules globally.

---

### A08:2025 – Software or Data Integrity Failures

#### A. Safe Object Deserialization
- **Rule**: Prohibit using native PHP `unserialize()` on untrusted input. Use `json_decode()` or restrict class instantiation using `['allowed_classes' => FALSE]`.
- **Insecure**:
  ```php
  $data = unserialize($raw_input_data);
  ```
- **Secure**:
  ```php
  $data = json_decode($raw_input_data, TRUE);
  // Fallback if unserialization is mandatory:
  $data = unserialize($raw_input_data, ['allowed_classes' => FALSE]);
  ```

#### B. Input Data Integrity & Array Injection Prevention
- **Rule**: Never assume request inputs (`$request->get()`) are string scalars. Cast inputs explicitly to strings or integers to prevent array-injection attacks (e.g. passing `email[]=foo` causing type crashes). Strip null-byte characters (`\x00`) to prevent path traversal truncation in C-level functions.
- **Insecure**:
  ```php
  $email = $request->request->get('email'); // Can be an array, causing validation crashes
  ```
- **Secure**:
  ```php
  $email = (string) $request->request->get('email', '');
  $email = str_replace("\x00", '', $email); // Strip null-byte
  ```

---

### A09:2025 – Security Logging and Alerting Failures

#### A. Log Injection Prevention & Format Guidelines
- **Rule**: Strip newline characters (`\r`, `\n`) from untrusted inputs before logging them to prevent log forging and log hijacking attacks.
- **Rule**: Log security-sensitive operational failures (failed access checks, exception catches, failed external calls) with sufficient context (active UID, client IP) to assist forensics.
- **Rule**: NEVER log credentials, session tokens, passwords, credit cards, or PII.
- **Secure**:
  ```php
  $clean_input = str_replace(["\r", "\n"], '', $user_input);
  
  \Drupal::logger('my_module')->warning('Unauthorized action blocked. User input: @input. IP: @ip. UID: @uid', [
    '@input' => $clean_input,
    '@ip' => \Drupal::request()->getClientIp(),
    '@uid' => \Drupal::currentUser()->id(),
  ]);
  ```

---

### A10:2025 – Mishandling of Exceptional Conditions

#### A. Safe Exception and Error Handling
- **Rule**: Never expose raw stack traces or internal details (`$e->getMessage()`) directly to end users. Log file name and line number instead of the full backtrace, as stack traces in database exceptions can disclose database connection parameters and credentials.
- **Insecure**:
  ```php
  catch (\Exception $e) {
    return ['#markup' => 'Failed: ' . $e->getMessage()]; // Exposes file paths, database schemas, etc.
  }
  ```
- **Secure**:
  ```php
  catch (\Exception $e) {
    \Drupal::service('logger.factory')->get('my_module')->error('Exception caught in @file at line @line: @message. UID: @uid. IP: @ip', [
      '@file' => $e->getFile(),
      '@line' => $e->getLine(),
      '@message' => $e->getMessage(),
      '@uid' => \Drupal::currentUser()->id(),
      '@ip' => \Drupal::request()->getClientIp(),
    ]);
    throw new \Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException(NULL, 'Service temporarily unavailable.');
  }
  ```

#### B. Fail Closed Default (CWE-636)
- **Rule**: When handling exceptions in critical paths (like access control checks), always default to `FALSE` (fail closed) instead of assuming access is granted on error.
- **Secure**:
  ```php
  try {
    $allowed = $this->authService->check($user);
  }
  catch (\Exception $e) {
    \Drupal::logger('my_module')->error('Security service crash: @msg', ['@msg' => $e->getMessage()]);
    $allowed = FALSE; // Fail closed by default
  }
  ```

#### C. Database Transaction Rollbacks
- **Rule**: In multi-step database transactions, ensure any exception caught triggers an explicit rollback, preventing partial/corrupted records from persisting in the database.
- **Secure**:
  ```php
  $transaction = $database->startTransaction();
  try {
    $database->insert('orders')->fields([...])->execute();
    $database->update('inventory')->fields([...])->execute();
  }
  catch (\Exception $e) {
    $transaction->rollback(); // Explicitly roll back multi-step integrity failure
    \Drupal::logger('my_module')->error('Transaction rolled back: @msg', ['@msg' => $e->getMessage()]);
    throw $e;
  }
  ```

#### D. Warning Against Broad Exception Swallowing
- **Rule**: Never write catch-all blocks that silently swallow exceptions without logging or taking remediation actions (CWE-390/391).
- **Insecure**:
  ```php
  try {
    $this->doSomethingSecuritySensitive();
  } catch (\Exception $e) {
    // Empty catch blocks swallow critical operational errors silently!
  }
  ```

---

## Output Filtering & XSS (Cross-Site Scripting) Prevention

### 1. Raw Data Separation
- **Rule:** Keep data raw as long as possible; escape only at the rendering stage.
- **Twig Rendering:** Twig templates escape variables automatically. Prefer rendering HTML using Twig.
- **Prohibition on |raw**: Explicitly prohibit the use of Twig's `|raw` filter on any user-controlled variables.
- **Procedural / Controller Strings:**
  - Use `\Drupal\Component\Utility\Html::escape()` for plain text output.
  - Use `\Drupal\Component\Utility\UrlHelper::stripDangerousProtocols()` when displaying user-provided URLs.
  - Use `\Drupal\Component\Utility\Xss::filter()` for rich text or `\Drupal\Component\Utility\Xss::filterAdmin()` for administrative content.

---

## Outbound HTTP Integrations & SSRF Response Validation

### 1. Robust DNS-Pinned SSRF Prevention
- **Rule**: Implement strict URL validation, connection timeouts, and protocol filters. Resolve both IPv4 and IPv6 records and verify them against the private IP ranges. Pin the domain to the validated IP to prevent TOCTOU race conditions (DNS Rebinding attacks) on both ports 80 and 443.
- **Secure Outbound Request Lifecycle**:

  > **⚠️ All 8 steps below are mandatory for any outbound HTTP request to user-supplied URLs. Steps 1–4 prevent SSRF. Steps 5–8 prevent post-fetch exploitation. Omitting any step is a security deficiency that must be flagged during review.**

  ```php
  use Drupal\Component\Utility\UrlHelper;
  use Drupal\Component\Utility\Html;

  // 1. Validate the URL structure
  if (!filter_var($user_provided_url, FILTER_VALIDATE_URL)) {
    throw new \InvalidArgumentException('Invalid URL format');
  }

  // 2. Extract Host & Validate All DNS Records (Combats IPv6 bypasses)
  $host = parse_url($user_provided_url, PHP_URL_HOST);
  $records = dns_get_record($host, DNS_A | DNS_AAAA);
  
  if (empty($records)) {
    throw new \RuntimeException('Unable to resolve domain host.');
  }

  $ip = '';
  foreach ($records as $record) {
    $resolved_ip = $record['ip'] ?? $record['ipv6'] ?? '';
    if (empty($resolved_ip)) {
      continue;
    }
    // Block local / private IP ranges (SSRF prevention)
    if (filter_var($resolved_ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
      throw new \Symfony\Component\HttpKernel\Exception\BadRequestHttpException('Outbound requests to private/local networks are blocked.');
    }
    if (empty($ip)) {
      $ip = $resolved_ip; // Capture the first safe resolved IP
    }
  }

  // 3. Make Outbound Request with DNS-Pinning (combats DNS rebinding) and timeouts on both ports 80 and 443
  $response = \Drupal::httpClient()->get($user_provided_url, [
    'timeout' => 5, // Prevent slow-loris DoS
    'allow_redirects' => [
      'max' => 3,
      'protocols' => ['https'],
    ],
    // Force CURL socket to bind the domain name only to our pre-validated IP (protects port 80 & 443)
    'curl' => [
      CURLOPT_RESOLVE => [
        "{$host}:443:{$ip}",
        "{$host}:80:{$ip}"
      ],
    ],
  ]);

  // 4. Validate HTTP Status
  if ($response->getStatusCode() !== 200) {
    throw new \RuntimeException('Upstream server returned error status.');
  }

  // 5. Verify Content-Type Header to prevent content sniffing / MIME manipulation
  $content_type = $response->getHeaderLine('Content-Type');
  if (!str_contains($content_type, 'application/json')) {
    throw new \UnexpectedValueException('MIME type mismatch: Expected application/json.');
  }

  // 6. Enforce Body Size Caps before decoding to prevent memory exhaustion
  $body = (string) $response->getBody();
  if (strlen($body) > 1024 * 512) { // Cap at 512KB
    throw new \OverflowException('API payload exceeds safe size limits.');
  }

  // 7. Decode and Schema-Validate Structural Integrity
  $data = json_decode($body, TRUE);
  if (json_last_error() !== JSON_ERROR_NONE) {
    throw new \UnexpectedValueException('Malformed JSON response.');
  }

  if (!isset($data['id']) || !is_int($data['id'])) {
    throw new \UnexpectedValueException('Structural integrity check failed: missing required integer field ID.');
  }

  // 8. Sanitize variables before rendering or storage
  $name = Html::escape($data['name'] ?? '');
  ```

---

## Static Path Traversal (Directory Traversal Prevention)

### 1. Robust File Path Resolution
- **Rule**: Never permit user-supplied strings to dictate filesystem paths. Always clean inputs using `basename()` and check the canonical absolute path using `realpath()` relative to a base directory.
- **Secure**:
  ```php
  use Symfony\Component\HttpFoundation\File\Exception\AccessDeniedException;

  $base_directory = realpath(\Drupal::root() . '/sites/default/files/exports/');
  $requested_path = realpath($base_directory . '/' . basename($user_filename));

  if ($requested_path === FALSE || strncmp($requested_path, $base_directory, strlen($base_directory)) !== 0) {
    throw new AccessDeniedException('Path traversal attempt blocked.');
  }
  ```

---

## Drupal-Specific Core Infrastructure Rules

### 1. Explicit Entity Query Access Control (Mandatory in Drupal 9.2+)
- **Rule**: Every EntityQuery MUST explicitly declare `.accessCheck(TRUE)` (to enforce Drupal node access/entity grants) or `.accessCheck(FALSE)` (to explicitly bypass access constraints). Failing to specify this check is deprecated in Drupal 9.2+ and throws fatals in Drupal 10+.
- **Insecure**:
  ```php
  $nodes = \Drupal::entityTypeManager()->getStorage('node')
    ->getQuery()
    ->condition('type', 'article')
    ->execute(); // Deprecated / throws exceptions
  ```
- **Secure**:
  ```php
  $nodes = \Drupal::entityTypeManager()->getStorage('node')
    ->getQuery()
    ->accessCheck(TRUE) // Enforces entity access policies
    ->condition('type', 'article')
    ->execute();
  ```
- **Legacy note (Drupal < 9.2)**: When auditing code that declares compatibility with Drupal versions below 9.2, the `.accessCheck()` method does not exist. Note the access control gap as an **informational finding** labelled *"Upgrade path required — add `.accessCheck(TRUE)` after upgrading to Drupal 9.2+"* rather than as a blocking security defect. Do not generate a `.accessCheck()` call for Drupal 8 targets.

### 2. Form API Server-Side Validation (`setErrorByName`)
- **Rule**: Enforce robust validation inside custom Form API classes. Always map errors using `$form_state->setErrorByName()`.
- **Secure**:
  ```php
  public function validateForm(array &$form, FormStateInterface $form_state) {
    $email = (string) $form_state->getValue('email_address');
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
      $form_state->setErrorByName('email_address', $this->t('Invalid email format.'));
    }
  }
  ```

### 3. Custom REST Endpoint CSRF Protection
- **Rule**: Custom AJAX or REST routes executing state-altering actions that bypass standard Drupal forms must manually validate CSRF tokens via Drupal's CSRF service.
- **Secure**:
  ```php
  use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

  public function myCustomAction(Request $request) {
    $token_valid = \Drupal::csrfToken()->validate($request->headers->get('X-CSRF-Token'), 'my-action-seed');
    if (!$token_valid) {
      throw new AccessDeniedHttpException('Invalid CSRF token.');
    }
  }
  ```

---

## Static Analysis Workflows (DDEV)
When verifying a Drupal module inside a DDEV-managed environment, use the following execution workflows:

### Running PHPCS (PHP Code Sniffer)
Execute PHPCS from the workspace to scan custom modules (e.g. `web/modules/custom` or inside the current module):
```bash
ddev exec vendor/bin/phpcs --standard=Drupal,DrupalPractice .
```

### Running PHPStan
Execute PHPStan at Level 8 to perform static type analysis:
```bash
ddev exec vendor/bin/phpstan analyse . -l 8
```

---

## Dynamic Security Rules (Community Sourced)
The following guidelines are compiled dynamically from the latest peer-reviewed comments in Drupal.org's `projectapplications` issue queue. They are designed to stay ahead of novel attack vectors and emerging common mistakes.

### 1. Prevent XML External Entity (XXE) Vulnerabilities when Parsing XML

**Description**:
Parsing XML from external API responses or file uploads without restricting external entity loading can expose the application to XML External Entity (XXE) injection attacks, potentially leading to local file disclosure (LFD) or Server-Side Request Forgery (SSRF). Always pass the LIBXML_NONET flag to block network access and prevent the loading of external entities.

**Insecure Example**:
```php
$xml = simplexml_load_string($response_body);
```

**Secure Example**:
```php
// Pass LIBXML_NONET to explicitly disable loading of external entities over the network
$xml = simplexml_load_string($response_body, 'SimpleXMLElement', LIBXML_NONET);
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3572085) · Added: 2026-05-30 · Source: multiple · Confidence: ✅ High


---

### 2. Enforce Explicit Access Checks on URL-Derived Entity Loads

**Description**:
Loading a Drupal entity (like an order, node, or user) from URL arguments, custom views displays, or raw parameters without checking if the current user has access to view or update that entity can bypass access control schemes. Always check $entity->access('view') before proceeding or rendering the entity.

**Insecure Example**:
```php
$order_id = $route_match->getParameter('order_id');
$order = \Drupal\commerce_order\Entity\Order::load($order_id);
// Insecure: proceed with rendering or processing the order without checking permissions!
return $this->renderOrderDetails($order);
```

**Secure Example**:
```php
$order_id = $route_match->getParameter('order_id');
$order = \Drupal\commerce_order\Entity\Order::load($order_id);

if ($order && $order->access('view')) {
  return $this->renderOrderDetails($order);
}
throw new \Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException();
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3587045) · Added: 2026-05-30 · Source: multiple · Confidence: ✅ High


---

### 3. Avoid Inline Javascript Interpolation Without Escaping (XSS Prevention)

**Description**:
Interpolating configuration settings or user input directly into inline JavaScript or <script> templates without sanitization allows attackers to inject malicious scripts (Cross-Site Scripting). Always pass values using drupalSettings or use proper sanitization helpers like Html::escape() if raw output is absolutely unavoidable.

**Insecure Example**:
```php
$container_id = $this->configFactory->get('my_module.settings')->get('container_id');
// Insecure: Direct inline script interpolation
$form['script'] = [
  '#type' => 'html_tag',
  '#tag' => 'script',
  '#value' => "window.gtmId = '{$container_id}';",
];
```

**Secure Example**:
```php
// Secure option A: Use drupalSettings to safely pass variables to frontend JavaScript
$form['#attached']['library'][] = 'my_module/gtm_loader';
$form['#attached']['drupalSettings']['my_module']['containerId'] = $container_id;

// Secure option B (Fallback): Escape if inline script is strictly required
use Drupal\Component\Utility\Html;
$escaped_id = Html::escape($container_id);
$form['script'] = [
  '#type' => 'html_tag',
  '#tag' => 'script',
  '#value' => "window.gtmId = '" . json_encode($escaped_id, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) . "';",
];
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3587045) · Added: 2026-05-30 · Source: multiple · Confidence: ✅ High


---

### 4. Use Drupal MIME Guesser Instead of PHP's local mime_content_type() for Remote Files

**Description**:
Calling standard PHP function mime_content_type() on remote paths (like s3 or other cloud buckets) will fail or trigger unexpected errors because mime_content_type() expects a local filesystem path. Instead, use Drupal's extension-based MIME type guesser service.

**Insecure Example**:
```php
// Insecure: mime_content_type on a remote URL or cloud storage path
$mime = mime_content_type($remote_path);
```

**Secure Example**:
```php
// Secure: Inject the file.mime_type.guesser.extension service
$mime_guesser = \Drupal::service('file.mime_type.guesser.extension');
$mime = $mime_guesser->guessMimeType($remote_path);
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3572085) · Added: 2026-05-30 · Source: multiple · Confidence: ✅ High


---

### 5. Set Correct Ownership for Newly Created Entities

**Description**:
Creating custom entities or media assets programmatically and assigning their owner to the anonymous user (uid = 0) can bypass access schemes and create security loopholes. Newly created entities should be owned by the currently active user or assigned to an explicit administrative system owner.

**Insecure Example**:
```php
$media = Media::create([
  'bundle' => 'remote_file',
  'uid' => 0, // Insecure: Hardcoded anonymous user ownership
  'name' => $filename,
]);
$media->save();
```

**Secure Example**:
```php
$current_user_id = \Drupal::currentUser()->id();
if (!$current_user_id) {
  throw new \Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException('Anonymous creation of remote media is restricted.');
}
$media = Media::create([
  'bundle' => 'remote_file',
  'uid' => $current_user_id,
  'name' => $filename,
]);
$media->save();
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3572085) · Added: 2026-05-30 · Source: multiple · Confidence: ✅ High


---

### 6. Scope Generic Entity Hooks to Avoid Resource Exhaustion & Performance Degradation

**Description**:
Implementing generic entity hooks (such as hook_entity_insert or hook_entity_update) causes the code to execute on every single entity save across the entire site (e.g. nodes, block instances, taxonomies, comments, config entities). This can lead to severe performance bottlenecks, router rebuilding loops, or resource-exhaustion denial of service (DoS). Always use specific hooks like hook_node_insert or explicitly return early if the entity type does not match.

**Insecure Example**:
```php
function my_module_entity_insert(EntityInterface $entity) {
  // Insecure: Runs on every single entity save, triggers heavy operations like router rebuilds
  if ($entity->bundle() === 'article') {
     \Drupal::service('router.builder')->rebuild();
  }
}
```

**Secure Example**:
```php
// Secure option A: Use type-specific hook (node-only inserts)
function my_module_node_insert(NodeInterface $node) {
  if ($node->bundle() === 'article') {
     \Drupal::service('router.builder')->rebuild();
  }
}

// Secure option B (if hook_entity_insert is required for generic types): Fast return
function my_module_entity_insert(EntityInterface $entity) {
  if ($entity->getEntityTypeId() !== 'node' || $entity->bundle() !== 'article') {
    return;
  }
  \Drupal::service('router.builder')->rebuild();
}
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3566474) · Added: 2026-05-30 · Source: multiple · Confidence: ✅ High


---

### 7. Prevent Sensitive Information Disclosure via Arbitrary Environment Variable Exposure

**Description**:
Allowing administrators or users to input arbitrary key names to read from the system environment ($_ENV or getenv()) is a severe security risk. Attackers with administrative or form-saving access can use this to read and disclose highly sensitive keys (such as DATABASE_PASSWORD, API_KEYS, JWT_SECRET, or STRIPE_PRIVATE_KEY) stored in server variables. Always whitelist allowed environment variable names and restrict arbitrary getenv calls.

**Insecure Example**:
```php
// Insecure: User gets to specify which env key to read from the form config
$env_key = $config->get('configured_env_key');
$env_value = $_ENV[$env_key] ?? '';
return ['#markup' => "Variable value: " . Html::escape($env_value)];
```

**Secure Example**:
```php
$env_key = $config->get('configured_env_key');
// Secure: Whitelist exactly which env variables are safe to output
$allowed_env_whitelist = ['APP_ENV', 'DRUPAL_ENV', 'CI_COMMIT_REF_NAME'];

if (in_array($env_key, $allowed_env_whitelist, TRUE)) {
  $env_value = $_ENV[$env_key] ?? '';
  return ['#markup' => "Variable value: " . Html::escape($env_value)];
}
return ['#markup' => "Access to variable '{$env_key}' is restricted."];
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3569572) · Added: 2026-05-30 · Source: multiple · Confidence: ✅ High


---

### 8. Prevent PHP Object Injection via Unsafe unserialize()

**Description**:
Using native PHP unserialize() on untrusted user inputs or unsanitized cached structures can trigger PHP Object Injection attacks. If a POP (Property Oriented Programming) gadget chain exists in the codebase (e.g., inside vendor libraries), it can allow remote code execution (RCE). Always prefer safe interchange formats like JSON, or if unserialize() is strictly required, disable class instantiation by setting the allowed_classes option to FALSE.

**Insecure Example**:
```php
// Insecure: Direct unserialization allows class instantiation and POP chains
$data = unserialize($raw_input_data);
```

**Secure Example**:
```php
// Secure Option A: Use JSON format instead of native serialization
$data = json_decode($raw_input_data, TRUE);

// Secure Option B (Fallback): If unserialize is required, block class instantiation
$data = unserialize($raw_input_data, ['allowed_classes' => FALSE]);
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3431451) · Added: 2026-05-30 · Source: multiple · Confidence: ✅ High


---

### 9. Secure Sensitive Uploads with Private Storage and Filename Entropy

**Description**:
Personally identifiable information (PII), biometric media, medical uploads, or financial attachments must be kept secure. Always default their storage to the private:// URI scheme. The system must refuse to silently fall back to public:// if private:// is not configured, and must increase filename entropy using secure random hashes or UUIDs to prevent attackers from enumerating or brute-forcing file paths if public storage is explicitly enabled.

**Insecure Example**:
```php
// Insecure: Hardcoded public scheme and predictable filenames
$file = File::create([
  'uri' => 'public://captures/image_' . time() . '.png',
  'uid' => \Drupal::currentUser()->id(),
]);
$file->save();
```

**Secure Example**:
```php
// Secure: Default to private, enforce loud error on failure, use UUID for high entropy
$scheme = \Drupal::config('my_module.settings')->get('storage_scheme') ?: 'private';

if ($scheme === 'private' && !str_starts_with(\Drupal::service('stream_wrapper_manager')->getViaScheme('private'), 'private')) {
  throw new \RuntimeException('Private files directory is not configured in settings.php. Operation aborted.');
}

$uuid = \Drupal::service('uuid')->generate();
$filename = "biometric_capture_{$uuid}.png";
$current_user_id = \Drupal::currentUser()->id();
if (!$current_user_id) {
  throw new \Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException('Anonymous file upload is restricted.');
}

$file = File::create([
  'uri' => "{$scheme}://captures/{$filename}",
  'uid' => $current_user_id,
]);
$file->save();
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3563373) · Added: 2026-05-30 · Source: multiple · Confidence: ✅ High


---

### 10. Protect Data-Changing GET Routes with CSRF Tokens

**Description**:
Routes that modify data (delete, update, clear) but are accessible via GET requests are vulnerable to Cross-Site Request Forgery (CSRF) attacks. An attacker can trick an authenticated admin into visiting a malicious URL that silently triggers the action. Always protect such routes with `_csrf_token: 'TRUE'` in the route requirements, or require a proper confirmation form. Note: `_csrf_request_header_token` only applies to AJAX/POST — it does NOT protect plain GET routes.

**Insecure Example**:
```php
# Deletes a record via GET with no CSRF protection
my_module.delete_item:
  path: '/admin/my-module/delete/{id}'
  defaults:
    _controller: '\Drupal\my_module\Controller\ItemController::delete'
  requirements:
    _permission: 'administer my module'
```

**Secure Example**:
```php
# Option A: CSRF token on the route (adds ?token=... automatically via Url::fromRoute)
my_module.delete_item:
  path: '/admin/my-module/delete/{id}'
  defaults:
    _controller: '\Drupal\my_module\Controller\ItemController::delete'
  requirements:
    _permission: 'administer my module'
    _csrf_token: 'TRUE'

# Option B: Use a confirmation form that submits via POST
// In the controller, return a ConfirmFormBase instead of performing the delete directly.
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3099076) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 11. Use the Injected $account Object in Access Checkers, Not \Drupal::currentUser()

**Description**:
Inside access checker classes (those implementing AccessCheckInterface or extending AccessControlHandlerBase), always use the `$account` parameter passed to the method rather than calling `\Drupal::currentUser()`. The passed $account is the subject of the check, and it may differ from the currently logged-in user (e.g., when checking whether another user can perform an action). Using the global current user introduces an access bypass vulnerability.

**Insecure Example**:
```php
// Insecure: uses the currently logged-in user, not the subject of the check
public function checkAccess(EntityInterface $entity, $operation, AccountInterface $account) {
  $current = \Drupal::currentUser(); // WRONG — ignores the $account parameter
  if ($current->hasPermission('edit my entity')) {
    return AccessResult::allowed();
  }
  return AccessResult::forbidden();
}
```

**Secure Example**:
```php
// Secure: use the injected $account that is the actual subject being checked
public function checkAccess(EntityInterface $entity, $operation, AccountInterface $account) {
  if ($account->hasPermission('edit my entity')) {
    return AccessResult::allowed();
  }
  return AccessResult::forbidden();
}
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3122522) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 12. Mark Permissions That Allow Dangerous Operations with 'restrict access: true'

**Description**:
Drupal permissions that allow users to execute arbitrary PHP, inject raw HTML/JS, or perform other site-compromising actions must be declared with `restrict access: true` in the permissions YAML file. This causes Drupal's admin UI to display a prominent security warning so site owners understand the risk before granting the permission. Omitting this flag means the permission looks safe and can be inadvertently granted to untrusted roles.

**Insecure Example**:
```php
# Insecure: dangerous permission with no warning shown in UI
use php for custom visibility:
  title: 'Use PHP code for block visibility'
  description: 'Allows users to write PHP code for visibility conditions.'
```

**Secure Example**:
```php
# Secure: restrict access flag triggers a security warning in Drupal admin UI
use php for custom visibility:
  title: 'Use PHP code for block visibility'
  description: 'Allows users to write PHP code for visibility conditions.'
  restrict access: true
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3063495) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 13. Never Concatenate Variables into DBTNG Query Condition Strings

**Description**:
Drupal's database abstraction layer (DBTNG) db_select() / Database::getConnection() allows passing raw strings to methods like ->where() and ->orderBy(). Directly concatenating PHP variables into these strings bypasses parameterization and creates SQL injection vulnerabilities. Always use ->condition() to pass user-supplied values, which safely binds them as parameters.

**Insecure Example**:
```php
// Insecure: variable directly concatenated into where() string — SQL injection
$query = \Drupal::database()->select('my_table', 'm');
$query->fields('m');
$query->where('m.uid = ' . $uid);            // UNSAFE
$query->where('m.type = \'' . $type . '\''); // UNSAFE
$results = $query->execute()->fetchAll();
```

**Secure Example**:
```php
// Secure: use ->condition() which safely binds values as placeholders
$query = \Drupal::database()->select('my_table', 'm');
$query->fields('m');
$query->condition('m.uid', $uid);            // safe
$query->condition('m.type', $type);          // safe
$results = $query->execute()->fetchAll();
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3039521) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 14. Sanitize Data at Output, Not at Input — Store Raw Values

**Description**:
The golden rule for data handling in Drupal is: store exactly what the user typed, and apply escaping/sanitization when rendering the data to HTML. Escaping at input time (e.g., calling Html::escape() or check_plain() before saving to the database) causes double-escaping on output and prevents recovery of the original value. Context-specific sanitization on render ensures the right function is applied (Html::escape() for text, Xss::filter() for allowed HTML, etc.).

**Insecure Example**:
```php
// Insecure: escaping at save time causes double-escaping and data corruption
$title = Html::escape($form_state->getValue('title')); // WRONG place
\Drupal::database()->insert('my_table')
  ->fields(['title' => $title])
  ->execute();

// Later in a Twig template: {{ item.title }} renders '&amp;lt;b&amp;gt;' instead of '<b>'
```

**Secure Example**:
```php
// Secure: store raw, escape on render
$title = $form_state->getValue('title'); // Store raw
\Drupal::database()->insert('my_table')
  ->fields(['title' => $title])
  ->execute();

// In Twig template: {{ item.title }} — Twig auto-escaping handles it
// Or in PHP render array:
$build['title'] = [
  '#plain_text' => $title, // Drupal escapes this automatically
];
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/2806115) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 15. Never Trust User-Supplied Identity in POST Data — Derive User ID from Session

**Description**:
Accepting a user ID (or other identity field) from POST request data and using it to perform operations on behalf of a user allows attackers to forge requests targeting any user. Always derive the acting user's identity from the current authenticated session (`\Drupal::currentUser()->id()`) rather than from submitted form or API data.

**Insecure Example**:
```php
// Insecure: attacker-controlled uid in POST body used to write events for other users
public function recordEvent(Request $request): JsonResponse {
  $data = json_decode($request->getContent(), TRUE);
  $uid = $data['user_id']; // UNSAFE — attacker controls this
  $event_type = $data['event_type'];
  $this->eventStorage->save($uid, $event_type);
  return new JsonResponse(['status' => 'ok']);
}
```

**Secure Example**:
```php
// Secure: always derive identity from the authenticated session
public function recordEvent(Request $request): JsonResponse {
  $uid = \Drupal::currentUser()->id();
  if (!$uid) {
    throw new AccessDeniedHttpException('Anonymous event recording is not allowed.');
  }
  $data = json_decode($request->getContent(), TRUE);
  // Whitelist allowed event types to prevent arbitrary data injection
  $allowed_event_types = ['view', 'click', 'download'];
  $event_type = $data['event_type'] ?? '';
  if (!in_array($event_type, $allowed_event_types, TRUE)) {
    throw new BadRequestHttpException('Invalid event type.');
  }
  $this->eventStorage->save($uid, $event_type);
  return new JsonResponse(['status' => 'ok']);
}
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3068397) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 16. Form API #options Values Are Not Auto-Sanitized — Escape Manually to Prevent XSS

**Description**:
Drupal's Form API does NOT automatically sanitize values in the `#options` array for select, checkboxes, or radios elements. If `#options` contains externally sourced or user-provided values (e.g., from a variable, config, or database), an attacker can inject malicious HTML/JS into the rendered form. Always ensure option values and labels are safe before placing them in `#options`.

**Insecure Example**:
```php
// Insecure: raw unsanitized data from variable/config placed into #options
$available_fields = variable_get('my_module_available_fields', []);
$form['fields'] = [
  '#type' => 'checkboxes',
  '#options' => $available_fields, // NOT sanitized by Form API — XSS risk
];
```

**Secure Example**:
```php
// Secure: sanitize all option labels before populating #options
use Drupal\Component\Utility\Html;
$available_fields = \Drupal::config('my_module.settings')->get('available_fields') ?? [];
$safe_options = array_map(function($label) {
  return Html::escape($label);
}, $available_fields);
$form['fields'] = [
  '#type' => 'checkboxes',
  '#options' => $safe_options,
];
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/1345938) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 17. Use Drupal's Guzzle HTTP Client Instead of file_get_contents() or Direct cURL for External Requests

**Description**:
Using PHP's native `file_get_contents()` or direct `curl_*` functions for external HTTP requests bypasses Drupal's configured HTTP client stack. This means dev-environment mail/request interception systems have no effect, error handling is poor, and there is no centralized control over timeouts, SSL verification, or proxying. Use the `http_client` service (Guzzle) for all outbound HTTP requests.

**Insecure Example**:
```php
// Insecure: direct file_get_contents() or cURL bypasses Drupal's HTTP stack
$response_body = file_get_contents('https://api.example.com/data');

// Also insecure: raw cURL
$ch = curl_init('https://api.example.com/data');
curl_setopt($ch, CURLOPT_RETURNTRANSFER, TRUE);
$response_body = curl_exec($ch);
curl_close($ch);
```

**Secure Example**:
```php
// Secure: inject and use Drupal's Guzzle HTTP client service
use GuzzleHttp\Exception\RequestException;

/** @var \GuzzleHttp\ClientInterface $http_client */
$http_client = \Drupal::service('http_client');
try {
  $response = $http_client->get('https://api.example.com/data', [
    'timeout' => 10,
    'verify' => TRUE, // enforce SSL certificate verification
  ]);
  $body = (string) $response->getBody();
}
catch (RequestException $e) {
  \Drupal::logger('my_module')->error('HTTP request failed: @error', ['@error' => $e->getMessage()]);
  $body = '';
}
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3059788) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 18. Use hash_equals() for Timing-Safe Comparison of Secrets, Tokens, and Passwords

**Description**:
Using standard equality operators (`==`, `===`, `strcmp()`) to compare secret values (API tokens, HMAC signatures, passwords, verification codes) is vulnerable to timing attacks. An attacker can measure tiny response-time differences to infer characters of the secret one by one. Always use `hash_equals()` for comparing any secret value where timing information could leak.

**Insecure Example**:
```php
// Insecure: standard comparison leaks timing information
$expected_token = $config->get('api_token');
$submitted_token = $request->headers->get('X-API-Token');
if ($submitted_token === $expected_token) { // TIMING ATTACK VULNERABLE
  return $this->processRequest($request);
}
throw new AccessDeniedHttpException();
```

**Secure Example**:
```php
// Secure: hash_equals() compares in constant time regardless of where strings differ
$expected_token = $config->get('api_token');
$submitted_token = (string) $request->headers->get('X-API-Token', '');
if (hash_equals($expected_token, $submitted_token)) {
  return $this->processRequest($request);
}
throw new AccessDeniedHttpException();
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3121408) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 19. Check Permissions, Not Roles, for Access Control Logic

**Description**:
Checking a user's roles directly (e.g., `in_array('administrator', $account->getRoles())`) to gate functionality is brittle and incorrect. It hard-codes role names that may differ across sites and bypasses the permissions system — site owners can't grant access to other roles without modifying code. Always define custom permissions in `*.permissions.yml` and check them with `$account->hasPermission()`. This is both more flexible and the Drupal-correct approach.

**Insecure Example**:
```php
// Insecure: hardcoded role check bypasses the permissions system
if (in_array('administrator', $account->getRoles())) {
  // allow access
  return AccessResult::allowed();
}
return AccessResult::forbidden();
```

**Secure Example**:
```php
// Secure: define a permission and check it
// In my_module.permissions.yml:
// administer my module content:
//   title: 'Administer My Module content'
//   description: 'Manage all items in My Module.'

// In code:
if ($account->hasPermission('administer my module content')) {
  return AccessResult::allowed()->cachePerPermissions();
}
return AccessResult::forbidden()->cachePerPermissions();
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3106226) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 20. Use db_select() with 'node_access' Tag for User-Facing Node Queries

**Description**:
When querying nodes on behalf of a user (autocomplete, listing, search), you must use `db_select()` with the `'node_access'` query tag — not `db_query()` with raw SQL. Drupal's node access system (hook_node_access_records / hook_node_grants) only intercepts queries tagged with `node_access`. Omitting the tag means access control modules (e.g., Domain Access, Content Access) are bypassed and users may see nodes they shouldn't.

**Insecure Example**:
```php
// Insecure: db_query() completely ignores node access grants
function my_module_autocomplete($string) {
  $result = db_query(
    'SELECT nid, title FROM {node} WHERE title LIKE :title AND status = 1',
    [':title' => db_like($string) . '%']
  );
  // Returns nodes even if the current user has no access to them!
  foreach ($result as $row) { ... }
}
```

**Secure Example**:
```php
// Secure: db_select() with node_access tag respects access grants
function my_module_autocomplete($string) {
  $query = db_select('node', 'n')
    ->fields('n', ['nid', 'title'])
    ->condition('n.title', db_like($string) . '%', 'LIKE')
    ->condition('n.status', 1)
    ->addTag('node_access') // Applies all active node access grants
    ->range(0, 10);
  $result = $query->execute();
  foreach ($result as $row) { ... }
}
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/1342750) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 21. Avoid Twig's |raw Filter — Document Explicitly When It Cannot Be Avoided

**Description**:
The `|raw` filter in Twig disables auto-escaping for a variable, allowing raw HTML to be output. If the value contains any user-controlled or third-party data, this is a direct XSS vector. Never use `|raw` on values coming from config, form input, database fields, or external APIs. If you must print pre-rendered safe markup, use `{{ content }}`, Drupal's `Markup::create()` / `#markup` (with trusted input only), or pass a `\Drupal\Core\Render\Markup` object. When `|raw` is genuinely required, add an explicit code comment documenting why the value is safe.

**Insecure Example**:
```php
{# Insecure: banner_description comes from theme config and may contain user input #}
<div class="banner">
  {{ banner_description|raw }}
</div>

{# Also insecure: label from database rendered raw without sanitization #}
<span>{{ item.label|raw }}</span>
```

**Secure Example**:
```php
{# Secure: rely on Twig auto-escaping for plain text values #}
<div class="banner">
  {{ banner_description }}
</div>

{# If the value is pre-sanitized Markup, pass it from PHP as a Markup object #}
// In PHP:
use Drupal\Core\Render\Markup;
$build['label'] = ['#markup' => Markup::create($already_sanitized_html)];

{# In Twig, content rendered via render arrays is auto-escaped correctly #}
{{ content.label }}

{# If |raw is genuinely unavoidable, document WHY it is safe #}
{# @security: label is sanitized with Html::escape() before being passed here #}
{{ label|raw }}
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3388456) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 22. Use #plain_text Instead of #markup for Rendering Config or Block Text Values

**Description**:
In Drupal render arrays, `#markup` outputs its value as-is (only filtering known-unsafe tags like `<script>`), while `#plain_text` HTML-encodes the value completely. When displaying a value that comes from configuration, block settings, or any input that should not contain HTML, always use `#plain_text`. Using `#markup` for these values allows an editor with the "Administer blocks" or similar permissions to inject arbitrary HTML/JS into the page.

**Insecure Example**:
```php
// Insecure: block config value rendered via #markup — editor can inject scripts
$config = $this->getConfiguration();
$build['login_text'] = [
  '#markup' => $config['login_text'], // XSS: <script>alert(1)</script> renders as JS
];
```

**Secure Example**:
```php
// Secure: #plain_text HTML-encodes the value — no HTML interpretation
$config = $this->getConfiguration();
$build['login_text'] = [
  '#plain_text' => $config['login_text'], // Safe: all HTML is entity-encoded
];

// Alternatively, for allowed rich text, explicitly filter first:
use Drupal\Component\Utility\Xss;
$build['login_text'] = [
  '#markup' => Xss::filterAdmin($config['login_text']), // only if HTML is intentional
];
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3481862) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


---

### 23. Implement Access Control at the Routing Layer, Not Buried in Service Methods

**Description**:
Placing access checks deep inside service or controller method bodies (e.g., `if (!$this->currentUser->hasPermission(...)) { throw ... }`) makes them invisible to reviewers auditing the route, easy to accidentally omit during refactoring, and untestable via Drupal's access checker system. Define access checks explicitly at the routing layer using `requirements:` (custom `_access_check` services or `_permission`) or via `access()` on route-level controller annotations. Reserve in-method checks only for **ownership or field-value conditions that require a loaded entity to evaluate** (e.g. "user owns this node", "node is published"). Permission checks that depend only on the user's role or global permission set must always be at the route level.

**Insecure Example**:
```php
# Route with no access requirements — all access logic hidden inside the service
my_module.update:
  path: '/api/my-module/update'
  defaults:
    _controller: '\Drupal\my_module\Controller\UpdateController::update'
  requirements:
    _access: 'TRUE'  # Anyone can reach the controller

// Access check buried in the service — invisible to route auditing
class UpdateService {
  public function doUpdate($id) {
    if (!\Drupal::currentUser()->hasPermission('update my module')) {
      throw new AccessDeniedHttpException();
    }
    // ...
  }
}
```

**Secure Example**:
```php
# Secure: access is declared explicitly on the route — visible, auditable, testable
my_module.update:
  path: '/api/my-module/update'
  defaults:
    _controller: '\Drupal\my_module\Controller\UpdateController::update'
  requirements:
    _permission: 'update my module'  # Enforced before the controller is invoked

// Fine-grained object-level check (e.g. ownership) can still live in the handler
// but route-level permission is always the first gate
```

**References**: [Drupal.org Issue](https://www.drupal.org/project/projectapplications/issues/3463412) · Added: 2026-05-30 · Source: klausi · Confidence: ✅ High


