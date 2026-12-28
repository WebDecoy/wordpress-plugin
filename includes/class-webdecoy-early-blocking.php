<?php
/**
 * Early blocking: the WordPress side.
 *
 * Installs the must-use plugin stub that runs WebDecoy_Early_Gate before
 * WordPress loads, keeps the signed rules file it reads in step with the block
 * table and settings, folds its refusal counters into the request counts, and
 * removes everything when the feature is turned off or the plugin is
 * deactivated or uninstalled.
 *
 * @package WebDecoy
 */

// phpcs:disable WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors.Discouraged, WordPressVIPMinimum.Functions.RestrictedFunctions, WordPressVIPMinimum.Performance.FetchingRemoteData.FileGetContentsUnknown -- The gate reads these files before WordPress (and WP_Filesystem) exist, so they are written with the same plain file functions; writes happen only in the plugin's own wp-content directory and the mu-plugins stub.

if (!defined('ABSPATH')) {
    exit;
}

require_once __DIR__ . '/class-webdecoy-block-reference.php';

final class WebDecoy_Early_Blocking
{
    public const OPTION_KEY = 'early_blocking';
    public const STUB_FILE = 'webdecoy-early-blocking.php';
    public const STUB_MARKER = 'webdecoy-early-blocking-stub';
    public const SYNCED_OPTION = 'webdecoy_early_synced';

    /** Above this many active blocks the gate stays off: the file would be too big to read per request. */
    public const MAX_BLOCKS = 50000;

    /** Refresh the rules this often when WordPress handles a request. */
    public const REFRESH_AFTER = 1800;

    private static bool $refresh_queued = false;

    public static function stub_path(): string
    {
        $dir = defined('WPMU_PLUGIN_DIR') ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';
        return rtrim($dir, '/\\') . '/' . self::STUB_FILE;
    }

    /** Why early blocking cannot run on this site, or '' when it can. */
    public static function unavailable_reason(): string
    {
        if (is_multisite()) {
            return 'multisite';
        }
        if (WebDecoy_Early_Gate::signing_key() === '') {
            return 'no_keys';
        }
        return '';
    }

    /** Contents of the must-use plugin stub. */
    public static function stub_contents(string $plugin_slug): string
    {
        $gate = "'" . str_replace(['\\', "'"], ['\\\\', "\\'"], '/' . $plugin_slug . '/includes/class-webdecoy-early-gate.php') . "'";
        return "<?php\n"
            . "/**\n"
            . " * Plugin Name: WebDecoy Early Blocking\n"
            . " * Description: Refuses IP addresses WebDecoy has blocked before WordPress loads. Managed by the WebDecoy plugin: turn it off under WebDecoy > Settings > Blocking, or deactivate WebDecoy, and this file is removed.\n"
            . " * Author: WebDecoy\n"
            . " */\n"
            . '// ' . self::STUB_MARKER . "\n"
            . "if (!defined('ABSPATH') || (defined('WEBDECOY_DISABLE') && WEBDECOY_DISABLE)) {\n"
            . "    return;\n"
            . "}\n"
            . '$webdecoy_early_gate = WP_PLUGIN_DIR . ' . $gate . ";\n"
            . "if (is_file(\$webdecoy_early_gate)) {\n"
            . "    require_once \$webdecoy_early_gate;\n"
            . "    WebDecoy_Early_Gate::run();\n"
            . "}\n"
            . "unset(\$webdecoy_early_gate);\n";
    }

    /**
     * Rules for the gate from the active blocks and settings, or null when the
     * gate should refuse nothing (feature off, monitor mode, plugin disabled,
     * proxy not configured, too many blocks).
     *
     * @param array<int,array{ip_address:string,expires_at:?string}> $blocks Active block rows
     * @param array<string,mixed> $options Plugin options
     * @param array<string,mixed> $context home_path, rest_prefix, proxies, webhook_routes, suppressed
     */
    public static function build_rules(array $blocks, array $options, array $context, int $now): ?array
    {
        if (empty($options[self::OPTION_KEY]) || empty($options['enabled']) || !empty($context['suppressed'])) {
            return null;
        }
        if (count($blocks) > self::MAX_BLOCKS) {
            return null;
        }
        $exact = [];
        $cidrs = [];
        foreach ($blocks as $row) {
            $ip = strtolower(trim((string) ($row['ip_address'] ?? '')));
            if ($ip === '') {
                continue;
            }
            $expires = 0;
            if (!empty($row['expires_at'])) {
                $expires = (int) strtotime($row['expires_at'] . ' UTC');
                if ($expires <= $now) {
                    continue;
                }
            }
            if (strpos($ip, '/') !== false) {
                $cidrs[] = [$ip, $expires];
            } elseif (filter_var($ip, FILTER_VALIDATE_IP)) {
                // Keep the longest block if a row somehow repeats.
                $exact[$ip] = (isset($exact[$ip]) && ($exact[$ip] === 0 || $expires === 0)) ? 0 : max($exact[$ip] ?? $expires, $expires);
            }
        }
        $allow = $options['ip_allowlist'] ?? [];
        return [
            'format' => WebDecoy_Early_Gate::FORMAT,
            'generated' => $now,
            'exact' => (object) $exact,
            'cidrs' => $cidrs,
            'allow' => array_values(array_map('strval', is_array($allow) ? $allow : [])),
            'proxies' => array_values(array_map('strval', (array) ($context['proxies'] ?? []))),
            'home_path' => (string) ($context['home_path'] ?? '/'),
            'rest_prefix' => (string) ($context['rest_prefix'] ?? 'wp-json'),
            'webhook_routes' => array_values(array_map('strval', (array) ($context['webhook_routes'] ?? []))),
            'bots' => [
                'allow_search_engines' => (bool) ($options['allow_search_engines'] ?? true),
                'allow_social_bots' => (bool) ($options['allow_social_bots'] ?? true),
                'block_ai_crawlers' => (bool) ($options['block_ai_crawlers'] ?? false),
                'custom_allowlist' => array_values(array_map('strval', (array) ($options['custom_allowlist'] ?? []))),
            ],
        ];
    }

    /** Queue one refresh at the end of this request, however many changes it makes. */
    public static function refresh_soon(): void
    {
        if (self::$refresh_queued) {
            return;
        }
        self::$refresh_queued = true;
        add_action('shutdown', [self::class, 'sync'], 20);
    }

    /**
     * Bring the stub, the rules file and the counters in line with the current
     * settings. Safe to call at any time; removes what should not be there.
     */
    public static function sync(): void
    {
        update_option(self::SYNCED_OPTION, time(), true);
        self::fold_hits();
        $plugin = function_exists('webdecoy') ? webdecoy() : null;
        if ($plugin) {
            // A save earlier in this request changed the stored options.
            $plugin->reload_options();
        }
        $options = $plugin ? $plugin->get_options() : (array) get_option('webdecoy_options', []);
        $wanted = !empty($options[self::OPTION_KEY]) && self::unavailable_reason() === '';

        if (!$wanted) {
            self::remove_files();
            return;
        }

        if (!self::write_stub()) {
            self::remove_files();
            return;
        }

        $blocks = self::active_blocks();
        $rules = self::build_rules($blocks, $options, self::context($plugin), time());
        if ($rules === null) {
            self::delete_file(WebDecoy_Early_Gate::rules_path());
            self::delete_file(WebDecoy_Early_Gate::refs_path());
            return;
        }
        if (!self::write_rules($rules)) {
            // A rules file we could not update may be missing a removed block.
            self::delete_file(WebDecoy_Early_Gate::rules_path());
            self::delete_file(WebDecoy_Early_Gate::refs_path());
            return;
        }
        // Written after the rules: until it is, its generated time does not
        // match and the gate shows no Reference ID rather than a wrong one.
        $refs = self::encode_refs($blocks, (int) $rules['generated']);
        if (!self::atomic_write(WebDecoy_Early_Gate::refs_path(), $refs)) {
            self::delete_file(WebDecoy_Early_Gate::refs_path());
        }
    }

    /**
     * The signed Reference ID file for rules generated at $generated.
     *
     * @param array<int,array<string,mixed>> $blocks Active block rows
     */
    public static function encode_refs(array $blocks, int $generated): string
    {
        return WebDecoy_Early_Gate::encode(
            [
                'format' => WebDecoy_Early_Gate::FORMAT,
                'generated' => $generated,
                'refs' => (object) WebDecoy_Block_Reference::refs_from_blocks($blocks),
            ],
            WebDecoy_Early_Gate::signing_key()
        );
    }

    /** Called on requests WordPress handles: refresh a missing, invalid or ageing file. */
    public static function maybe_refresh(): void
    {
        $since = time() - (int) get_option(self::SYNCED_OPTION, 0);
        $broken = in_array(WebDecoy_Early_Gate::$last, ['invalid', 'error'], true);
        if ($since > self::REFRESH_AFTER || ($broken && $since > 60)) {
            self::refresh_soon();
        }
    }

    /** Remove the stub, the rules file and the directory. */
    public static function remove_files(): void
    {
        $stub = self::stub_path();
        if (is_file($stub) && strpos((string) @file_get_contents($stub), self::STUB_MARKER) !== false) {
            self::delete_file($stub);
        }
        $dir = WebDecoy_Early_Gate::dir();
        if (is_dir($dir)) {
            self::fold_hits(true);
            foreach ((array) glob($dir . '/*') as $file) {
                self::delete_file((string) $file);
            }
            foreach (['.htaccess'] as $hidden) {
                self::delete_file($dir . '/' . $hidden);
            }
            @rmdir($dir);
        }
    }

    /**
     * Current state for the settings page and `wp webdecoy status`.
     *
     * @return array{state:string,blocks:int,generated:int}
     */
    public static function status(array $options): array
    {
        $out = ['state' => 'off', 'blocks' => 0, 'generated' => 0];
        if (empty($options[self::OPTION_KEY])) {
            return $out;
        }
        $reason = self::unavailable_reason();
        if ($reason !== '') {
            $out['state'] = $reason;
            return $out;
        }
        if (!is_file(self::stub_path())) {
            $out['state'] = 'not_installed';
            return $out;
        }
        $path = WebDecoy_Early_Gate::rules_path();
        $raw = is_readable($path) ? @file_get_contents($path) : false;
        $rules = is_string($raw) ? WebDecoy_Early_Gate::decode($raw, WebDecoy_Early_Gate::signing_key(), time()) : null;
        if ($rules === null) {
            $out['state'] = 'standby';
            return $out;
        }
        $out['state'] = 'active';
        $out['blocks'] = count((array) $rules['exact']) + count($rules['cidrs']);
        $out['generated'] = (int) $rules['generated'];
        return $out;
    }

    /** One line for the settings page and `wp webdecoy status`. */
    public static function describe(array $status): string
    {
        switch ($status['state']) {
            case 'active':
                return sprintf(
                    /* translators: 1: number of blocked addresses and ranges, 2: minutes since the list was updated */
                    _n('Active: refusing %1$s blocked address or range before WordPress loads (list updated %2$s min ago).', 'Active: refusing %1$s blocked addresses and ranges before WordPress loads (list updated %2$s min ago).', (int) $status['blocks'], 'webdecoy'),
                    number_format_i18n((int) $status['blocks']),
                    number_format_i18n((int) floor(max(0, time() - (int) $status['generated']) / 60))
                );
            case 'standby':
                return __('Installed, refusing nothing: the plugin is in monitor mode or turned off, or the block list could not be written. WordPress checks every request as usual.', 'webdecoy');
            case 'not_installed':
                return __('Could not install: wp-content/mu-plugins is not writable, or another file named webdecoy-early-blocking.php is already there. WordPress checks every request as usual.', 'webdecoy');
            case 'multisite':
                return __('Not available on multisite networks yet.', 'webdecoy');
            case 'no_keys':
                return __('Not available: wp-config.php has no unique security keys (AUTH_KEY, SECURE_AUTH_KEY), which sign the block list.', 'webdecoy');
            default:
                return __('Off.', 'webdecoy');
        }
    }

    /**
     * Add completed hours of early refusals to the request counts.
     *
     * @param bool $all Include the current hour (used when removing the files).
     */
    public static function fold_hits(bool $all = false): void
    {
        $dir = WebDecoy_Early_Gate::dir();
        if (!is_dir($dir)) {
            return;
        }
        $current = 'hits-' . gmdate('YmdH') . '.log';
        foreach ((array) glob($dir . '/hits-*.log') as $file) {
            $file = (string) $file;
            $name = basename($file);
            if (!$all && $name === $current) {
                continue;
            }
            if (!preg_match('/^hits-(\d{4})(\d{2})(\d{2})(\d{2})\.log$/', $name, $m)) {
                continue;
            }
            $hits = (int) @filesize($file);
            self::delete_file($file);
            if ($hits > 0 && class_exists('WebDecoy_Request_Counts')) {
                WebDecoy_Request_Counts::add("{$m[1]}-{$m[2]}-{$m[3]} {$m[4]}:00:00", 'blocked', $hits);
            }
        }
    }

    /** @return array<int,array{ip_address:string,expires_at:?string,reference_id?:?string}> */
    private static function active_blocks(): array
    {
        global $wpdb;
        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');
        // Before the upgrade adds the column, select without it.
        $columns = WebDecoy_Block_Reference::available() ? 'ip_address, expires_at, reference_id' : 'ip_address, expires_at';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Snapshot of the plugin-owned block table for the early-blocking rules file; runs only when blocks or settings change.
        $rows = $wpdb->get_results($wpdb->prepare(
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Identifier derives only from the trusted WordPress table prefix and a fixed column list; values remain prepared.
            "SELECT {$columns} FROM {$table} WHERE expires_at IS NULL OR expires_at > %s LIMIT %d",
            gmdate('Y-m-d H:i:s'),
            self::MAX_BLOCKS + 1
        ), ARRAY_A);
        return is_array($rows) ? $rows : [];
    }

    /** @param WebDecoy_Plugin|null $plugin */
    private static function context($plugin): array
    {
        $home_path = (string) wp_parse_url(home_url('/'), PHP_URL_PATH);
        return [
            'suppressed' => $plugin ? $plugin->enforcement_suppressed() : true,
            'proxies' => $plugin ? $plugin->get_trusted_proxies() : [],
            'home_path' => $home_path === '' ? '/' : $home_path,
            'rest_prefix' => function_exists('rest_get_url_prefix') ? rest_get_url_prefix() : 'wp-json',
            'webhook_routes' => WebDecoy_Payment_Webhooks::extra_routes(),
        ];
    }

    private static function write_stub(): bool
    {
        $stub = self::stub_path();
        $contents = self::stub_contents(basename(rtrim(WEBDECOY_PLUGIN_DIR, '/\\')));
        if (is_file($stub)) {
            $existing = (string) @file_get_contents($stub);
            if ($existing === $contents) {
                return true;
            }
            // Never overwrite a file someone else put at this path.
            if (strpos($existing, self::STUB_MARKER) === false) {
                return false;
            }
        }
        $dir = dirname($stub);
        if (!is_dir($dir) && !wp_mkdir_p($dir)) {
            return false;
        }
        return self::atomic_write($stub, $contents);
    }

    private static function write_rules(array $rules): bool
    {
        $dir = WebDecoy_Early_Gate::dir();
        if (!is_dir($dir) && !wp_mkdir_p($dir)) {
            return false;
        }
        if (!is_file($dir . '/index.php')) {
            @file_put_contents($dir . '/index.php', "<?php\n// Silence is golden.\n");
        }
        if (!is_file($dir . '/.htaccess')) {
            @file_put_contents($dir . '/.htaccess', "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
        }
        return self::atomic_write(
            WebDecoy_Early_Gate::rules_path(),
            WebDecoy_Early_Gate::encode($rules, WebDecoy_Early_Gate::signing_key())
        );
    }

    private static function atomic_write(string $path, string $contents): bool
    {
        $tmp = $path . '.' . wp_generate_password(8, false) . '.tmp';
        if (@file_put_contents($tmp, $contents, LOCK_EX) !== strlen($contents)) {
            self::delete_file($tmp);
            return false;
        }
        if (!@rename($tmp, $path)) {
            self::delete_file($tmp);
            return false;
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($path, true);
        }
        return true;
    }

    private static function delete_file(string $path): void
    {
        if ($path !== '' && is_file($path)) {
            wp_delete_file($path);
        }
    }
}
