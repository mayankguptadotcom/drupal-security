<?php
/**
 * Drupal Stubs for Psalm Taint Analysis
 *
 * These stubs provide type information for Drupal APIs so Psalm can track
 * taint through function calls across files. This enables interprocedural
 * analysis that Semgrep cannot perform.
 *
 * Sources, sinks, and sanitizers are mapped to Psalm's taint analysis model:
 * - @psalm-taint-source: Entry points for untrusted data
 * - @psalm-taint-sink: Dangerous output locations
 * - @psalm-taint-escape: Functions that neutralize taint
 */

namespace Drupal {
    class Core {
        /**
         * @psalm-taint-source input
         */
        public static function request(): \Symfony\Component\HttpFoundation\Request {}

        /**
         * @psalm-taint-source input
         */
        public static function currentUser(): \Drupal\Core\Session\AccountInterface {}

        /**
         * @psalm-taint-source input
         */
        public static function config($name): \Drupal\Core\Config\ImmutableConfig {}

        /**
         * @psalm-taint-source input
         */
        public static function database(): \Drupal\Core\Database\Connection {}

        /**
         * @psalm-taint-source input
         */
        public static function state(): \Drupal\Core\State\StateInterface {}

        /**
         * @psalm-taint-escape html
         */
        public static function logger($channel): \Psr\Log\LoggerInterface {}

        /**
         * @psalm-taint-escape html
         */
        public static function service($id): mixed {}

        /**
         * @psalm-taint-source input
         */
        public static function urlGenerator(): \Drupal\Core\Utility\UrlGenerator {}
    }
}

namespace Drupal\Core\Database {
    class Connection {
        /**
         * @psalm-taint-sink sql $query
         */
        public function query(string $query, array $args = [], array $options = []): \StatementInterface {}

        public function select(string $table, ?string $alias = null, array $options = []): SelectQuery {}
        public function insert(string $table, array $options = []): Insert {}
        public function update(string $table, array $options = []): Update {}
        public function delete(string $table, array $options = []): Delete {}
        public function merge(string $table, array $options = []): Merge {}

        /**
         * @psalm-taint-escape sql
         */
        public function escapeLike(string $string): string {}

        /**
         * @psalm-taint-escape sql
         */
        public function escapeTable(string $table): string {}

        /**
         * @psalm-taint-escape sql
         */
        public function escapeField(string $field): string {}
    }

    class SelectQuery {
        /**
         * Safe parameterized condition
         */
        public function condition($field, $value = null, $operator = null): self {}

        /**
         * @psalm-taint-sink sql $snippet
         */
        public function where(string $snippet, $args = []): self {}

        /**
         * @psalm-taint-sink sql $snippet
         */
        public function having(string $snippet, $args = []): self {}

        /**
         * @psalm-taint-sink sql $field
         */
        public function orderBy(string $field, string $direction = 'ASC'): self {}

        /**
         * @psalm-taint-sink sql $expression
         */
        public function addExpression(string $expression, ?string $alias = null, array $arguments = []): string {}
    }
}

namespace Drupal\Core\Form {
    class FormState {
        /**
         * @psalm-taint-source input
         */
        public function getValue($key, $default = null): mixed {}

        /**
         * @psalm-taint-source input
         */
        public function getValues(): array {}

        /**
         * @psalm-taint-source input
         */
        public function getUserInput(): array {}

        /**
         * @psalm-taint-source input
         */
        public function getSubmitValues(): array {}
    }
}

namespace Drupal\Core\Routing {
    class RouteMatch {
        /**
         * @psalm-taint-source input
         */
        public function getParameter($parameter_name): mixed {}

        /**
         * @psalm-taint-source input
         */
        public function getRawParameter($name): string {}
    }
}

namespace Drupal\Component\Utility {
    class Html {
        /**
         * @psalm-taint-escape html
         */
        public static function escape($text): string {}

        /**
         * @psalm-taint-escape html
         */
        public static function decodeEntities($text): string {}

        /**
         * @psalm-taint-escape html
         */
        public static function normalize($text): string {}

        /**
         * @psalm-taint-escape css
         */
        public static function cleanCssIdentifier($identifier, array $filter = []): string {}
    }

    class Xss {
        /**
         * @psalm-taint-escape html
         */
        public static function filter($string, array $allowed_tags = []): string {}

        /**
         * @psalm-taint-escape html
         */
        public static function filterAdmin($string): string {}

        /**
         * @psalm-taint-escape html
         */
        public static function getAdminTagList(): string {}
    }

    class Markup {
        /**
         * Note: This trusts the input - does NOT escape
         * @psalm-taint-sink html $string
         */
        public static function create($string): Markup {}
    }

    class UrlHelper {
        /**
         * @psalm-taint-escape url
         */
        public static function isExternal($url): bool {}

        /**
         * @psalm-taint-escape url
         */
        public static function stripDangerousProtocols($url): string {}

        /**
         * @psalm-taint-escape url
         */
        public static function filterBadProtocols($url): string {}
    }
}

namespace Drupal\Core\StringTranslation {
    class TranslatableMarkup {
        /**
         * @psalm-taint-escape html
         */
        public function __construct(string $string, array $args = [], array $options = [], $string_translation = null) {}
    }

    /**
     * @psalm-taint-escape html
     */
    function t(string $string, array $args = [], array $options = []): TranslatableMarkup {}
}

namespace Drupal\Core\Messenger {
    class Messenger {
        /**
         * @psalm-taint-sink html $message
         */
        public function addMessage($message, string $type = 'status', bool $repeat = true): Messenger {}

        /**
         * @psalm-taint-sink html $message
         */
        public function addStatus($message): Messenger {}

        /**
         * @psalm-taint-sink html $message
         */
        public function addWarning($message): Messenger {}

        /**
         * @psalm-taint-sink html $message
         */
        public function addError($message): Messenger {}
    }
}

namespace Drupal\Core\Entity {
    class Entity {
        /**
         * @psalm-taint-source input
         */
        public function get($name): mixed {}

        public function access($operation, ?\Drupal\Core\Session\AccountInterface $account = null, $return_as_object = false): bool {}

        /**
         * @psalm-taint-source input
         */
        public function label(): string {}
    }
}

namespace Drupal\Core\Url {
    /**
     * @psalm-taint-sink url $uri
     */
    function fromUri($uri, array $options = []): \Drupal\Core\Url {}
}

namespace Symfony\Component\HttpFoundation {
    class Request {
        public ParameterBag $query;
        public ParameterBag $request;
        public ParameterBag $cookies;
        public HeaderBag $headers;

        /**
         * @psalm-taint-source input
         */
        public function getContent($asResource = false): string {}
    }

    class ParameterBag {
        /**
         * @psalm-taint-source input
         */
        public function get(string $key, mixed $default = null): mixed {}

        /**
         * @psalm-taint-source input
         */
        public function all(): array {}
    }

    class HeaderBag {
        /**
         * @psalm-taint-source input
         */
        public function get(string $key, mixed $default = null): mixed {}
    }

    class RedirectResponse extends Response {
        /**
         * @psalm-taint-sink url $url
         */
        public function __construct(string $url, int $status = 302, array $headers = []) {}

        /**
         * @psalm-taint-sink url $url
         */
        public function setTargetUrl(string $url): void {}
    }

    class Response {}
}

namespace Symfony\Component\Process {
    class Process {
        /**
         * @psalm-taint-sink shell $command
         */
        public function __construct(array $command, ?string $cwd = null, ?array $env = null, mixed $input = null, ?float $timeout = 60) {}
    }
}

namespace {
    /**
     * Legacy Drupal 7 functions
     */

    /**
     * @psalm-taint-source input
     */
    function arg($index = null, ?string $path = null): mixed {}

    /**
     * @psalm-taint-source input
     */
    function drupal_get_form($form_id): array {}

    /**
     * @psalm-taint-sink html
     */
    function drupal_set_message($message = null, string $type = 'status', bool $repeat = true): array {}

    /**
     * @psalm-taint-escape html
     */
    function check_plain($text): string {}

    /**
     * @psalm-taint-escape html
     */
    function filter_xss($string, array $allowed_tags = []): string {}

    /**
     * @psalm-taint-escape html
     */
    function filter_xss_admin($string): string {}

    /**
     * @psalm-taint-sink sql
     */
    function db_query($query, array $args = [], array $options = []): mixed {}

    /**
     * @psalm-taint-escape sql
     */
    function db_like($string): string {}
}
