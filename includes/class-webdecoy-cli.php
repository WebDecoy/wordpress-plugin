<?php
/**
 * WP-CLI commands: everything an agency's deploy script needs, no wp-admin.
 *
 *   wp webdecoy status
 *   wp webdecoy config list
 *   wp webdecoy config get <key>
 *   wp webdecoy config set <key> <value>
 *   wp webdecoy allowlist list|add|remove [<ip-or-cidr>]
 *   wp webdecoy logs flush [--yes]
 *
 * Deliberately a plain class (no `extends WP_CLI_Command`) so this file can
 * be parsed and its pure helpers tested without WP-CLI present.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

class WebDecoy_CLI_Command
{
    /**
     * The settings a deploy script may touch, with their validation.
     *
     * A closed list on purpose: api_key, site_key and the organization fields
     * are managed by the connect flow (and the stored api_key is encrypted, so
     * writing it raw here would corrupt it). `mode` is a virtual key mapping
     * to monitor_mode, because "monitor or block" is the question an agency
     * actually asks.
     *
     * @var array<string, array{type: string, values?: array<int, string>, min?: int, max?: int}>
     */
    private const CONFIG_KEYS = [
        'mode'                 => ['type' => 'mode'],
        'enabled'              => ['type' => 'bool'],
        'sensitivity'          => ['type' => 'enum', 'values' => ['low', 'medium', 'high']],
        'min_score_to_block'   => ['type' => 'int', 'min' => 0, 'max' => 100],
        'block_action'         => ['type' => 'enum', 'values' => ['block', 'challenge', 'log']],
        'block_duration'       => ['type' => 'int', 'min' => 0, 'max' => 8760],
        'allow_search_engines' => ['type' => 'bool'],
        'allow_social_bots'    => ['type' => 'bool'],
        'block_ai_crawlers'    => ['type' => 'bool'],
        'protect_comments'     => ['type' => 'bool'],
        'protect_login'        => ['type' => 'bool'],
        'login_lockout'        => ['type' => 'bool'],
        'login_max_attempts'   => ['type' => 'int', 'min' => 3, 'max' => 20],
        'two_factor'           => ['type' => 'bool'],
        'two_factor_require_admins' => ['type' => 'bool'],
        'escalate_blocks'      => ['type' => 'bool'],
        'subnet_blocks'        => ['type' => 'bool'],
        'protect_registration' => ['type' => 'bool'],
        'rate_limit_enabled'   => ['type' => 'bool'],
        'rate_limit_requests'  => ['type' => 'int', 'min' => 1, 'max' => 100000],
        'rate_limit_window'    => ['type' => 'int', 'min' => 1, 'max' => 86400],
        'behind_cloudflare'    => ['type' => 'bool'],
        'robots_disallow_categories' => ['type' => 'categories'],
        'llms_txt_enabled'     => ['type' => 'bool'],
        'llms_txt_summary'     => ['type' => 'text'],
        'login_slug'           => ['type' => 'slug'],
        'live_traffic'         => ['type' => 'bool'],
        'llms_txt_post_types'  => ['type' => 'post_types'],
        'llms_txt_max_items'   => ['type' => 'int', 'min' => 1, 'max' => 200],
        'xmlrpc_mode'          => ['type' => 'enum', 'values' => ['open', 'limit', 'off']],
        'xmlrpc_allow_jetpack' => ['type' => 'bool'],
        'rest_access'          => ['type' => 'enum', 'values' => ['open', 'logged_in']],
        'firewall_enabled'     => ['type' => 'bool'],
        'header_nosniff'       => ['type' => 'bool'],
        'header_referrer'      => ['type' => 'bool'],
        'header_frame'         => ['type' => 'bool'],
        'header_hsts'          => ['type' => 'bool'],
        'header_csp'           => ['type' => 'bool'],
        'early_blocking'       => ['type' => 'bool'],
    ];

    /**
     * Show what WebDecoy is doing on this site.
     *
     * ## EXAMPLES
     *
     *     wp webdecoy status
     *
     * @when after_wp_load
     */
    public function status($args, $assoc_args): void
    {
        global $wpdb;
        $options = get_option('webdecoy_options', []);

        if (defined('WEBDECOY_DISABLE') && WEBDECOY_DISABLE) {
            $mode = 'DISABLED (WEBDECOY_DISABLE constant)';
        } elseif (!empty($options['monitor_mode'])) {
            $mode = 'monitor (detects and records, blocks nothing)';
        } else {
            $mode = 'blocking';
        }
        if (WebDecoy_Runtime_Config::forced_monitor_mode() !== null) {
            $mode .= ' [forced by WEBDECOY_DEFAULT_MODE]';
        }

        $detections = esc_sql($wpdb->prefix . 'webdecoy_detections');
        $blocked = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');
        $now = gmdate('Y-m-d H:i:s');

        $total = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$detections}"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Explicit WP-CLI status reads current plugin table state.
        $last24 = (int) $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$detections} WHERE created_at > %s", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            gmdate('Y-m-d H:i:s', strtotime('-24 hours'))
        ));
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Explicit WP-CLI operator status/maintenance of plugin tables; report current state rather than a stale cache.
        $active_blocks = (int) $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$blocked} WHERE expires_at IS NULL OR expires_at > %s", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            $now
        ));

        $cloud = 'not connected (100% local)';
        if (!empty($options['api_key'])) {
            $org = $options['organization_name'] ?: 'connected';
            $plan = $options['plan'] ?: 'unknown plan';
            $cloud = sprintf('%s (%s)', $org, $plan);
        }

        $rows = [
            ['field' => 'version', 'value' => WEBDECOY_VERSION],
            ['field' => 'mode', 'value' => $mode],
            ['field' => 'cloud', 'value' => $cloud],
            ['field' => 'detections_total', 'value' => (string) $total],
            ['field' => 'detections_24h', 'value' => (string) $last24],
            ['field' => 'active_blocks', 'value' => (string) $active_blocks],
            ['field' => 'allowlist_entries', 'value' => (string) count((array) ($options['ip_allowlist'] ?? []))],
            ['field' => 'log_retention_days', 'value' => (string) WebDecoy_Runtime_Config::log_retention_days()],
            ['field' => 'early_blocking', 'value' => WebDecoy_Early_Blocking::describe(WebDecoy_Early_Blocking::status(is_array($options) ? $options : []))],
        ];
        \WP_CLI\Utils\format_items('table', $rows, ['field', 'value']);
    }

    /**
     * Read or write WebDecoy settings.
     *
     * ## OPTIONS
     *
     * <action>
     * : list, get, or set.
     *
     * [<key>]
     * : The setting name. `wp webdecoy config list` shows the available keys.
     *
     * [<value>]
     * : The new value (for set).
     *
     * ## EXAMPLES
     *
     *     wp webdecoy config set mode monitor
     *     wp webdecoy config set block_ai_crawlers true
     *     wp webdecoy config set robots_disallow_categories training_crawler,seo_crawler
     *     wp webdecoy config set robots_disallow_categories none
     *     wp webdecoy config set llms_txt_enabled true
     *     wp webdecoy config set xmlrpc_mode limit
     *     wp webdecoy config set rest_access logged_in
     *     wp webdecoy config set llms_txt_post_types page,post,product
     *     wp webdecoy config get sensitivity
     *
     * @when after_wp_load
     */
    public function config($args, $assoc_args): void
    {
        $action = $args[0] ?? 'list';
        $key = $args[1] ?? null;
        $options = get_option('webdecoy_options', []);
        if (!is_array($options)) {
            $options = [];
        }

        if ($action === 'list') {
            $rows = [];
            foreach (self::CONFIG_KEYS as $name => $spec) {
                $rows[] = [
                    'key' => $name,
                    'value' => self::display_value($name, $options),
                    'type' => $spec['type'] === 'enum' ? implode('|', $spec['values'] ?? []) : $spec['type'],
                ];
            }
            \WP_CLI\Utils\format_items('table', $rows, ['key', 'value', 'type']);
            return;
        }

        if ($key === null || !isset(self::CONFIG_KEYS[$key])) {
            \WP_CLI::error(sprintf(
                'Unknown setting %s. Run `wp webdecoy config list` for the available keys.',
                $key === null ? '(none)' : "'{$key}'"
            ));
        }

        if ($action === 'get') {
            \WP_CLI::log(self::display_value($key, $options));
            return;
        }

        if ($action !== 'set') {
            \WP_CLI::error("Unknown action '{$action}'. Use list, get, or set.");
        }

        if (!isset($args[2])) {
            \WP_CLI::error("Missing value: wp webdecoy config set {$key} <value>");
        }

        $parsed = self::parse_config_value($key, $args[2]);
        if ($parsed === null) {
            \WP_CLI::error(self::value_help($key, $args[2]));
        }

        [$real_key, $value] = $parsed;
        $options[$real_key] = $value;
        update_option('webdecoy_options', $options);

        if ($real_key === 'monitor_mode' && WebDecoy_Runtime_Config::forced_monitor_mode() !== null) {
            \WP_CLI::warning('WEBDECOY_DEFAULT_MODE is defined in wp-config.php and overrides this setting at runtime.');
        }
        \WP_CLI::success("{$key} = " . self::display_value($key, $options));
    }

    /**
     * Lift login lockouts for an address and its network.
     *
     * ## OPTIONS
     *
     * <ip>
     * : The IPv4 or IPv6 address that is locked out.
     *
     * ## EXAMPLES
     *
     *     wp webdecoy unlock 203.0.113.7
     *
     * @when after_wp_load
     */
    public function unlock($args, $assoc_args): void
    {
        $ip = (string) ($args[0] ?? '');
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            \WP_CLI::error('Not a valid IP address.');
        }
        (new WebDecoy_Lockouts())->unlock($ip);
        \WP_CLI::success("Login lockouts lifted for {$ip} and " . WebDecoy_Lockouts::subnet_of($ip) . '.');
    }

    /**
     * Show or turn off a user's two-factor login.
     *
     * ## OPTIONS
     *
     * <action>
     * : status or disable.
     *
     * <user>
     * : Username, email or ID.
     *
     * ## EXAMPLES
     *
     *     wp webdecoy two-factor status admin
     *     wp webdecoy two-factor disable admin
     *
     * @subcommand two-factor
     * @when after_wp_load
     */
    public function two_factor($args, $assoc_args): void
    {
        $action = (string) ($args[0] ?? '');
        $who = (string) ($args[1] ?? '');
        $user = is_numeric($who) ? get_user_by('id', (int) $who) : (get_user_by('login', $who) ?: get_user_by('email', $who));
        if (!($user instanceof \WP_User)) {
            \WP_CLI::error('No such user.');
        }
        require_once __DIR__ . '/class-webdecoy-two-factor.php';
        $on = WebDecoy_Two_Factor::is_enabled((int) $user->ID);
        if ($action === 'status') {
            \WP_CLI::log($on
                ? sprintf('On for %s, %d backup codes left.', $user->user_login, WebDecoy_Two_Factor::backup_codes_left((int) $user->ID))
                : sprintf('Off for %s.', $user->user_login));
            return;
        }
        if ($action !== 'disable') {
            \WP_CLI::error('Use status or disable.');
        }
        WebDecoy_Two_Factor::disable((int) $user->ID);
        \WP_CLI::success($on ? "Two-factor login turned off for {$user->user_login}." : "Two-factor login was already off for {$user->user_login}.");
    }

    /**
     * Manage the IP allowlist (addresses that bypass all detection).
     *
     * ## OPTIONS
     *
     * <action>
     * : list, add, or remove.
     *
     * [<ip>]
     * : An IPv4/IPv6 address or CIDR range (for add/remove).
     *
     * ## EXAMPLES
     *
     *     wp webdecoy allowlist add 203.0.113.7
     *     wp webdecoy allowlist add 2001:db8::/48
     *     wp webdecoy allowlist remove 203.0.113.7
     *
     * @when after_wp_load
     */
    public function allowlist($args, $assoc_args): void
    {
        $action = $args[0] ?? 'list';
        $options = get_option('webdecoy_options', []);
        if (!is_array($options)) {
            $options = [];
        }
        $list = array_values(array_filter(array_map('strval', (array) ($options['ip_allowlist'] ?? []))));

        if ($action === 'list') {
            if ($list === []) {
                \WP_CLI::log('(empty)');
                return;
            }
            foreach ($list as $entry) {
                \WP_CLI::log($entry);
            }
            return;
        }

        if ($action !== 'add' && $action !== 'remove') {
            \WP_CLI::error("Unknown action '{$action}'. Use list, add, or remove.");
        }

        $entry = WebDecoy_Runtime_Config::validate_ip_or_cidr($args[1] ?? '');
        if ($entry === null) {
            \WP_CLI::error('Not a valid IP address or CIDR range.');
        }

        if ($action === 'add') {
            if (in_array($entry, $list, true)) {
                \WP_CLI::log("{$entry} is already on the allowlist.");
                return;
            }
            $list[] = $entry;
        } else {
            if (!in_array($entry, $list, true)) {
                \WP_CLI::error("{$entry} is not on the allowlist.");
            }
            $list = array_values(array_diff($list, [$entry]));
        }

        $options['ip_allowlist'] = $list;
        update_option('webdecoy_options', $options);
        \WP_CLI::success(sprintf('%s %s. Allowlist now has %d entr%s.',
            $action === 'add' ? 'Added' : 'Removed', $entry, count($list), count($list) === 1 ? 'y' : 'ies'));
    }

    /**
     * Manage the local detection log.
     *
     * ## OPTIONS
     *
     * <action>
     * : flush deletes every recorded detection.
     *
     * [--yes]
     * : Skip the confirmation prompt.
     *
     * ## EXAMPLES
     *
     *     wp webdecoy logs flush --yes
     *
     * @when after_wp_load
     */
    public function logs($args, $assoc_args): void
    {
        global $wpdb;
        $action = $args[0] ?? '';

        if ($action !== 'flush') {
            \WP_CLI::error("Unknown action '{$action}'. Use: wp webdecoy logs flush");
        }

        \WP_CLI::confirm('Delete ALL recorded detections on this site?', $assoc_args);

        $detections = esc_sql($wpdb->prefix . 'webdecoy_detections');
        $deleted = $wpdb->query("DELETE FROM {$detections}"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix
        \WP_CLI::success(sprintf('Deleted %d detection%s.', (int) $deleted, (int) $deleted === 1 ? '' : 's'));
    }

    /**
     * Parse and validate a config value.
     *
     * Pure, so it is testable without WP-CLI. Returns [stored_key, value] or
     * null when the value is invalid for the key.
     *
     * @return array{0: string, 1: mixed}|null
     */
    public static function parse_config_value(string $key, string $raw): ?array
    {
        $spec = self::CONFIG_KEYS[$key] ?? null;
        if ($spec === null) {
            return null;
        }

        switch ($spec['type']) {
            case 'mode':
                $monitor = WebDecoy_Runtime_Config::forced_monitor_mode($raw);
                return $monitor === null ? null : ['monitor_mode', $monitor];
            case 'bool':
                $lowered = strtolower(trim($raw));
                if (in_array($lowered, ['true', '1', 'on', 'yes'], true)) {
                    return [$key, true];
                }
                if (in_array($lowered, ['false', '0', 'off', 'no'], true)) {
                    return [$key, false];
                }
                return null;
            case 'int':
                if (!is_numeric($raw)) {
                    return null;
                }
                $value = (int) $raw;
                if ($value < ($spec['min'] ?? PHP_INT_MIN) || $value > ($spec['max'] ?? PHP_INT_MAX)) {
                    return null;
                }
                return [$key, $value];
            case 'enum':
                $lowered = strtolower(trim($raw));
                return in_array($lowered, $spec['values'], true) ? [$key, $lowered] : null;
            case 'categories':
                // Comma-separated category ids; `none` or an empty value clears.
                $lowered = strtolower(trim($raw));
                if ($lowered === '' || $lowered === 'none') {
                    return [$key, []];
                }
                $requested = array_values(array_filter(array_map('trim', explode(',', $lowered)), 'strlen'));
                $selected = WebDecoy_Robots_Txt::sanitize_categories($requested);
                // Refuse the whole value when any id is unknown, rather than
                // silently dropping a typo.
                return count($selected) === count(array_unique($requested)) ? [$key, $selected] : null;
            case 'post_types':
                // Comma-separated public post types; `none` or empty clears.
                $lowered = strtolower(trim($raw));
                if ($lowered === '' || $lowered === 'none') {
                    return [$key, []];
                }
                $requested = array_values(array_filter(array_map('trim', explode(',', $lowered)), 'strlen'));
                $selected = WebDecoy_Llms_Txt::sanitize_post_types($requested);
                return count($selected) === count(array_unique($requested)) ? [$key, $selected] : null;
            case 'slug':
                // Empty turns the custom login URL off.
                if (trim($raw) === '') {
                    return [$key, ''];
                }
                $slug = WebDecoy_Login_Url::clean_slug($raw);
                return $slug === '' ? null : [$key, $slug];
            case 'text':
                return [$key, WebDecoy_Llms_Txt::truncate(sanitize_text_field($raw), WebDecoy_Llms_Txt::SUMMARY_CHARS)];
            default:
                return null;
        }
    }

    /**
     * Human-readable current value for a config key. Pure.
     *
     * @param array<string, mixed> $options
     */
    public static function display_value(string $key, array $options): string
    {
        if ($key === 'mode') {
            return empty($options['monitor_mode']) ? 'block' : 'monitor';
        }
        if (strpos($key, 'llms_txt_') === 0) {
            // Unset llms.txt settings show the default actually in effect.
            $options = WebDecoy_Llms_Txt::effective_options($options) + $options;
        }
        $value = $options[$key] ?? null;
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        if (is_array($value) || in_array(self::CONFIG_KEYS[$key]['type'] ?? '', ['categories', 'post_types'], true)) {
            return (array) $value === [] ? 'none' : implode(',', array_map('strval', (array) $value));
        }
        return (string) ($value ?? '');
    }

    /**
     * The error message for an invalid value. Pure.
     */
    public static function value_help(string $key, string $raw): string
    {
        $spec = self::CONFIG_KEYS[$key];
        switch ($spec['type']) {
            case 'mode':
                return "'{$raw}' is not a mode. Use: monitor or block.";
            case 'bool':
                return "'{$raw}' is not a boolean. Use: true or false.";
            case 'int':
                return sprintf("'%s' is out of range for %s (%d-%d).", $raw, $key, $spec['min'] ?? 0, $spec['max'] ?? 0);
            case 'enum':
                return sprintf("'%s' is not valid for %s. Use: %s.", $raw, $key, implode(', ', $spec['values']));
            case 'categories':
                return sprintf(
                    "'%s' is not valid for %s. Use none, or a comma-separated list of: %s.",
                    $raw,
                    $key,
                    implode(', ', array_keys(WebDecoy_Robots_Txt::choices()))
                );
            case 'post_types':
                return sprintf(
                    "'%s' is not valid for %s. Use none, or a comma-separated list of: %s.",
                    $raw,
                    $key,
                    implode(', ', array_keys(WebDecoy_Llms_Txt::post_type_choices()))
                );
            default:
                return "'{$raw}' is not valid for {$key}.";
        }
    }
}
