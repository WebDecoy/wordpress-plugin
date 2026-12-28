<?php
/**
 * Early blocking gate: refuses blocked IP addresses before WordPress loads.
 *
 * Loaded by the must-use plugin stub that WebDecoy_Early_Blocking installs,
 * which runs before regular plugins, themes and most of WordPress. Nothing in
 * this file may call a WordPress function: none are loaded yet, and there is
 * no database connection worth using.
 *
 * The gate is an optimisation of a decision the plugin already makes, never a
 * new one. It reads a rules file the plugin writes, signed with the site's own
 * secret keys, and refuses a request only when the full plugin would refuse it
 * too. Whenever it cannot be sure (no file, a stale or tampered file, a
 * logged-in cookie, an admin path, a payment callback, a crawler that needs
 * DNS verification) it does nothing and WordPress loads as usual, where the
 * normal checks run.
 *
 * @package WebDecoy
 */

// phpcs:disable WordPress.WP.AlternativeFunctions, WordPress.Security.ValidatedSanitizedInput, WordPress.Security.EscapeOutput.OutputNotEscaped, WordPress.Security.NonceVerification.Recommended, WordPress.PHP.NoSilencedErrors.Discouraged, WordPressVIPMinimum.Variables.RestrictedVariables, WordPressVIPMinimum.Functions.RestrictedFunctions, WordPressVIPMinimum.Performance.FetchingRemoteData.FileGetContentsUnknown, WordPress.DateTime.RestrictedFunctions.date_date -- Runs before WordPress loads: no WP API exists yet; every value read here is only compared, never output or stored.

if (!defined('ABSPATH')) {
    exit;
}

final class WebDecoy_Early_Gate
{
    /** Bump when the rules format changes; older files are then ignored. */
    public const FORMAT = 1;

    /** A rules file older than this is ignored, so a missed refresh fails open. */
    public const MAX_AGE = 7200;

    /** First line of every rules file, so a direct web request for it outputs nothing. */
    public const FILE_HEADER = "<?php exit; ?>\n";

    public const DIR_NAME = 'webdecoy-early';
    public const RULES_FILE = 'rules.php';

    /**
     * Reference IDs of the blocks in the rules file, signed the same way. A
     * separate file, read only when a request is refused, so requests that
     * are not blocked never pay for it.
     */
    public const REFS_FILE = 'refs.php';

    /** Outcome of the last run() in this request, for diagnostics and refresh. */
    public static string $last = '';

    /** Directory the rules file and hit counters live in. */
    public static function dir(): string
    {
        return rtrim(WP_CONTENT_DIR, '/\\') . '/' . self::DIR_NAME;
    }

    public static function rules_path(): string
    {
        return self::dir() . '/' . self::RULES_FILE;
    }

    public static function refs_path(): string
    {
        return self::dir() . '/' . self::REFS_FILE;
    }

    /**
     * Signing key from the site's secret keys in wp-config.php, or '' when the
     * site has none (or still has the placeholder), in which case the gate
     * stays off. ABSPATH is mixed in so a file copied from another site fails.
     */
    public static function signing_key(): string
    {
        if (!defined('AUTH_KEY') || !defined('SECURE_AUTH_KEY')) {
            return '';
        }
        $a = (string) constant('AUTH_KEY');
        $b = (string) constant('SECURE_AUTH_KEY');
        $placeholder = 'put your unique phrase here';
        if (strlen($a) < 16 || strlen($b) < 16 || $a === $placeholder || $b === $placeholder) {
            return '';
        }
        return hash('sha256', 'webdecoy-early|' . $a . '|' . $b . '|' . (defined('ABSPATH') ? ABSPATH : ''));
    }

    /** Serialise and sign rules for the file. */
    public static function encode(array $rules, string $key): string
    {
        $json = (string) json_encode($rules, JSON_UNESCAPED_SLASHES);
        return self::FILE_HEADER . hash_hmac('sha256', $json, $key) . "\n" . $json;
    }

    /**
     * Rules from a file's contents, or null when they are unsigned, signed
     * with another key, malformed, from another format, or too old.
     */
    public static function decode(string $raw, string $key, int $now): ?array
    {
        if ($key === '' || strpos($raw, self::FILE_HEADER) !== 0) {
            return null;
        }
        $body = substr($raw, strlen(self::FILE_HEADER));
        $newline = strpos($body, "\n");
        if ($newline !== 64) {
            return null;
        }
        $signature = substr($body, 0, 64);
        $json = substr($body, 65);
        if (!hash_equals(hash_hmac('sha256', $json, $key), $signature)) {
            return null;
        }
        $rules = json_decode($json, true);
        if (!is_array($rules) || ($rules['format'] ?? null) !== self::FORMAT) {
            return null;
        }
        $generated = (int) ($rules['generated'] ?? 0);
        if ($generated <= 0 || $generated > $now + 300 || $now - $generated > self::MAX_AGE) {
            return null;
        }
        foreach (['exact', 'cidrs', 'allow', 'proxies', 'webhook_routes'] as $list) {
            if (!is_array($rules[$list] ?? null)) {
                return null;
            }
        }
        return $rules;
    }

    /**
     * Reference IDs from the refs file, or [] when it is unsigned, signed with
     * another key, malformed, or was not written with these rules (its
     * generated time differs), so an ID never comes from another list.
     *
     * @return array<string,string> block address or range => Reference ID
     */
    public static function decode_refs(string $raw, string $key, int $generated): array
    {
        if ($key === '' || strpos($raw, self::FILE_HEADER) !== 0) {
            return [];
        }
        $body = substr($raw, strlen(self::FILE_HEADER));
        if (strpos($body, "\n") !== 64) {
            return [];
        }
        $json = substr($body, 65);
        if (!hash_equals(hash_hmac('sha256', $json, $key), substr($body, 0, 64))) {
            return [];
        }
        $data = json_decode($json, true);
        if (!is_array($data) || ($data['format'] ?? null) !== self::FORMAT || (int) ($data['generated'] ?? 0) !== $generated || !is_array($data['refs'] ?? null)) {
            return [];
        }
        return $data['refs'];
    }

    /**
     * The Reference ID to show a refused address: that of its own block, else
     * of the first unexpired range that contains it, else ''. Only a value of
     * the exact Reference ID form (16 hex digits) is ever returned.
     *
     * @param array<string,mixed> $rules Decoded rules
     * @param array<string,mixed> $refs  Decoded Reference IDs
     */
    public static function reference_for(string $ip, array $rules, array $refs, int $now): string
    {
        $key = strtolower($ip);
        $found = '';
        if (array_key_exists($key, $rules['exact'])) {
            $expires = (int) $rules['exact'][$key];
            if ($expires === 0 || $expires > $now) {
                $found = $refs[$key] ?? '';
            }
        }
        if ($found === '') {
            foreach ($rules['cidrs'] as $entry) {
                if (!is_array($entry) || count($entry) !== 2) {
                    continue;
                }
                $expires = (int) $entry[1];
                if (($expires === 0 || $expires > $now) && self::in_ranges($ip, [(string) $entry[0]])) {
                    $found = $refs[strtolower((string) $entry[0])] ?? '';
                    break;
                }
            }
        }
        return is_string($found) && preg_match('/^[0-9A-F]{16}$/', $found) === 1 ? $found : '';
    }

    /**
     * Entry point for the must-use plugin. Never throws: any failure lets
     * WordPress load normally.
     */
    public static function run(): void
    {
        try {
            if ((defined('WEBDECOY_DISABLE') && WEBDECOY_DISABLE) || PHP_SAPI === 'cli') {
                self::$last = 'disabled';
                return;
            }
            $path = self::rules_path();
            $raw = is_readable($path) ? @file_get_contents($path) : false;
            $rules = is_string($raw) ? self::decode($raw, self::signing_key(), time()) : null;
            if ($rules === null) {
                self::$last = is_string($raw) ? 'invalid' : 'missing';
                return;
            }
            self::$last = self::decide($_SERVER, $_COOKIE, $_GET, $rules, time());
            if (self::$last === 'refuse') {
                self::refuse(self::refused_reference($rules));
            }
        } catch (\Throwable $e) {
            self::$last = 'error';
        }
    }

    /**
     * Whether to refuse this request. Returns 'refuse', or the reason the
     * request goes on to WordPress. Pure, so it is tested directly.
     *
     * @param array<string,mixed> $server $_SERVER
     * @param array<string,mixed> $cookies $_COOKIE
     * @param array<string,mixed> $query $_GET
     * @param array<string,mixed> $rules Decoded rules
     */
    public static function decide(array $server, array $cookies, array $query, array $rules, int $now): string
    {
        // A wp-config.php constant can change the mode without touching the
        // options the rules were generated from. Only block mode refuses.
        if (defined('WEBDECOY_DEFAULT_MODE') && constant('WEBDECOY_DEFAULT_MODE') !== 'block') {
            return 'mode';
        }
        if ((defined('MULTISITE') && MULTISITE) || (defined('WP_INSTALLING') && WP_INSTALLING)) {
            return 'unsupported';
        }

        // Anyone holding a login cookie goes to WordPress, which can check it.
        // A forged cookie only buys a bot the normal checks, never a pass.
        foreach (array_keys($cookies) as $name) {
            if (strpos((string) $name, 'wordpress_logged_in_') === 0) {
                return 'logged_in';
            }
        }

        $path = self::site_path($server, (string) ($rules['home_path'] ?? '/'));
        // The plugin never blocks wp-admin (including admin-ajax.php), so an
        // owner whose address is blocked can still reach the dashboard.
        if ($path === '/wp-admin' || strpos($path, '/wp-admin/') === 0) {
            return 'admin';
        }

        $ip = self::client_ip($server, $rules['proxies']);
        if (!self::is_blocked($ip, $rules, $now)) {
            return 'not_blocked';
        }

        if (self::in_ranges($ip, $rules['allow'])) {
            return 'allowlisted';
        }

        $ua = isset($server['HTTP_USER_AGENT']) && is_string($server['HTTP_USER_AGENT']) ? $server['HTTP_USER_AGENT'] : '';
        // The setup test always reaches the plugin so it records its receipt.
        if (stripos(ltrim($ua), 'WebDecoy-Test/') === 0) {
            return 'test';
        }

        if (class_exists('WebDecoy_Payment_Webhooks') || self::load_plugin_file('includes/class-webdecoy-payment-webhooks.php')) {
            $method = isset($server['REQUEST_METHOD']) && is_string($server['REQUEST_METHOD']) ? $server['REQUEST_METHOD'] : 'GET';
            if (WebDecoy_Payment_Webhooks::is_webhook($method, $path, $query, (string) ($rules['rest_prefix'] ?? 'wp-json'), $rules['webhook_routes'])) {
                return 'webhook';
            }
        } else {
            return 'error';
        }

        // A crawler the site's settings allow and that publishes DNS to check
        // is verified in WordPress, where a block on a verified address does
        // not apply to it.
        if ($ua !== '' && self::is_allowed_bot($ua, is_array($rules['bots'] ?? null) ? $rules['bots'] : [])) {
            return 'good_bot';
        }

        return 'refuse';
    }

    /** Request path relative to the site, for a WordPress in a subdirectory. */
    public static function site_path(array $server, string $home_path): string
    {
        $uri = isset($server['REQUEST_URI']) && is_string($server['REQUEST_URI']) ? $server['REQUEST_URI'] : '/';
        // Not parse_url(): it reads //wp-admin/ as a host name.
        $path = (string) strtok($uri, '?#');
        if (preg_match('#^[a-z][a-z0-9+.-]*://[^/]*(/.*)?$#i', $path, $m)) {
            $path = $m[1] ?? '/';
        }
        $path = '/' . ltrim(rawurldecode($path), '/');
        // Collapse duplicate slashes so //wp-admin/ is still wp-admin.
        $path = (string) preg_replace('#/+#', '/', $path);
        $home_path = '/' . trim($home_path, '/');
        if ($home_path !== '/' && ($path === $home_path || strpos($path, $home_path . '/') === 0)) {
            $path = '/' . ltrim(substr($path, strlen($home_path)), '/');
        }
        return $path;
    }

    /** The client address, resolved by the same code the plugin uses. */
    public static function client_ip(array $server, array $proxies): string
    {
        if (!class_exists('WebDecoy\\SignalCollector', false)) {
            self::load_plugin_file('sdk/src/SignalCollector.php');
        }
        $saved = $_SERVER;
        $_SERVER = $server;
        try {
            return (new \WebDecoy\SignalCollector(array_map('strval', $proxies)))->getIP();
        } finally {
            $_SERVER = $saved;
        }
    }

    /** True when an unexpired block in the rules covers the address. */
    public static function is_blocked(string $ip, array $rules, int $now): bool
    {
        if ($ip === '' || $ip === '0.0.0.0' || !filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }
        $key = strtolower($ip);
        if (array_key_exists($key, $rules['exact'])) {
            $expires = (int) $rules['exact'][$key];
            if ($expires === 0 || $expires > $now) {
                return true;
            }
        }
        foreach ($rules['cidrs'] as $entry) {
            if (!is_array($entry) || count($entry) !== 2) {
                continue;
            }
            $expires = (int) $entry[1];
            if (($expires === 0 || $expires > $now) && self::in_ranges($ip, [(string) $entry[0]])) {
                return true;
            }
        }
        return false;
    }

    /** @param array<int,mixed> $ranges */
    private static function in_ranges(string $ip, array $ranges): bool
    {
        if (!class_exists('WebDecoy\\SignalCollector', false)) {
            self::load_plugin_file('sdk/src/SignalCollector.php');
        }
        return \WebDecoy\SignalCollector::ipInRanges($ip, array_map('strval', $ranges));
    }

    /**
     * Whether WordPress might let this user agent past an IP block: a crawler
     * with a DNS verification rule, in a category the site allows (the same
     * decision as BotDetector::shouldAllowBot(), from the settings baked into
     * the rules). WordPress then checks DNS. Missing settings mean allow.
     *
     * @param array<string,mixed> $bots allow_search_engines, allow_social_bots, block_ai_crawlers, custom_allowlist
     */
    public static function is_allowed_bot(string $ua, array $bots): bool
    {
        if (!class_exists('WebDecoy\\GoodBotList', false)) {
            if (!class_exists('WebDecoy\\AgentRegistry', false)) {
                self::load_plugin_file('sdk/src/AgentRegistry.php');
            }
            self::load_plugin_file('sdk/src/GoodBotList.php');
        }
        $list = new \WebDecoy\GoodBotList();
        $bot = $list->identify($ua);
        // Without a DNS rule WordPress cannot verify the claim and refuses
        // the block's address anyway (WebDecoy_Detector::passes_ip_block).
        if ($bot === null || !$list->requiresVerification($bot['id'])) {
            return false;
        }
        if (in_array($bot['name'], (array) ($bots['custom_allowlist'] ?? []), true)) {
            return true;
        }
        switch ($bot['category']) {
            case \WebDecoy\GoodBotList::CATEGORY_SEARCH_ENGINE:
                return (bool) ($bots['allow_search_engines'] ?? true);
            case \WebDecoy\GoodBotList::CATEGORY_SOCIAL:
                return (bool) ($bots['allow_social_bots'] ?? true);
            case \WebDecoy\GoodBotList::CATEGORY_AI_CRAWLER:
                return !($bots['block_ai_crawlers'] ?? false);
            case \WebDecoy\GoodBotList::CATEGORY_MONITORING:
            case \WebDecoy\GoodBotList::CATEGORY_SEO:
                return true;
            default:
                return false;
        }
    }

    private static function load_plugin_file(string $relative): bool
    {
        $file = dirname(__DIR__) . '/' . $relative;
        if (!is_file($file)) {
            return false;
        }
        require_once $file;
        return true;
    }

    /**
     * The saved Reference ID for this refused request, or '' when there is
     * none or the refs file cannot be trusted. Runs only after the decision
     * to refuse, so it costs nothing on any other request.
     */
    private static function refused_reference(array $rules): string
    {
        try {
            $path = self::refs_path();
            $raw = is_readable($path) ? @file_get_contents($path) : false;
            if (!is_string($raw)) {
                return '';
            }
            $refs = self::decode_refs($raw, self::signing_key(), (int) $rules['generated']);
            return $refs === [] ? '' : self::reference_for(self::client_ip($_SERVER, $rules['proxies']), $rules, $refs, time());
        } catch (\Throwable $e) {
            return '';
        }
    }

    /** The refusal page. Pure, so it is tested directly. */
    public static function refusal_html(string $reference_id): string
    {
        $reference = '';
        if (preg_match('/^[0-9A-F]{16}$/', $reference_id) === 1) {
            $reference = '<p>Reference ID: <code>' . htmlspecialchars($reference_id, ENT_QUOTES, 'UTF-8') . '</code></p>';
        }
        return '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>Access denied</title></head>'
            . '<body><h1>Access denied</h1><p>Your IP address has been blocked.</p>' . $reference . '</body></html>';
    }

    /** Send the refusal and stop. */
    private static function refuse(string $reference_id = ''): void
    {
        self::count_hit(time());
        if (!headers_sent()) {
            http_response_code(403);
            header('Content-Type: text/html; charset=utf-8');
            header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
            header('Pragma: no-cache');
            header('Expires: Thu, 01 Jan 1970 00:00:00 GMT');
            header('X-Robots-Tag: noindex');
        }
        echo self::refusal_html($reference_id);
        exit;
    }

    /**
     * One byte per refusal in an hourly file. The plugin folds completed hours
     * into its request counts, so early refusals show up with the others.
     */
    private static function count_hit(int $now): void
    {
        @file_put_contents(self::dir() . '/hits-' . gmdate('YmdH', $now) . '.log', 'x', FILE_APPEND | LOCK_EX);
    }
}
