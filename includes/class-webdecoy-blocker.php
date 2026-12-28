<?php
/**
 * WebDecoy Blocker
 *
 * Handles IP blocking functionality including adding, removing,
 * and checking blocked IPs.
 *
 * @package WebDecoy
 */

// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared
// phpcs:disable WordPress.DB.PreparedSQLPlaceholders.LikeWildcardsInQuery

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

require_once __DIR__ . '/class-webdecoy-lockouts.php';
require_once __DIR__ . '/class-webdecoy-block-reference.php';

/**
 * WebDecoy Blocker Class
 */
class WebDecoy_Blocker
{
    /** Widest CIDR an automatic block may write. */
    private const MAX_AUTO_PREFIX_V4 = 24;
    private const MAX_AUTO_PREFIX_V6 = 48;

    /** How many recent refusals to keep for the admin. */
    private const REFUSAL_LOG_MAX = 20;

    /**
     * Block an IP address or CIDR range
     *
     * @param string $ip IP address or CIDR range to block (supports IPv4 and IPv6)
     * @param string $reason Reason for blocking
     * @param int|null $duration_hours Duration in hours, null for permanent
     * @param bool $force Skip the safety guards. Only ever true for a block a human
     *                    typed into the admin UI — never for an automatic decision.
     * @return bool Success
     */
    public function block(string $ip, string $reason = '', ?int $duration_hours = null, bool $force = false): bool
    {
        global $wpdb;

        // Support both single IPs and CIDR ranges
        if (strpos($ip, '/') !== false) {
            // Validate CIDR
            list($subnet, $bits) = explode('/', $ip);
            if (!filter_var($subnet, FILTER_VALIDATE_IP)) {
                return false;
            }
            $bits = (int) $bits;
            $version = filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? 4 : 6;
            $maxBits = $version === 4 ? 32 : 128;
            if ($bits < 0 || $bits > $maxBits) {
                return false;
            }
            // An automatic decision must never write a range wide enough to take out a
            // whole network. A human typing 10.0.0.0/8 into the admin can still do it.
            if (!$force) {
                $floor = $version === 4 ? self::MAX_AUTO_PREFIX_V4 : self::MAX_AUTO_PREFIX_V6;
                if ($bits < $floor) {
                    return $this->refuse($ip, $reason, "CIDR wider than /{$floor} from an automatic decision");
                }
            }
        } else {
            // Validate single IP (IPv4 or IPv6)
            if (!filter_var($ip, FILTER_VALIDATE_IP)) {
                return false;
            }
        }

        if (!$force) {
            $refusal = $this->guard($ip);
            if ($refusal !== null) {
                return $this->refuse($ip, $reason, $refusal);
            }
        }

        // Repeat offenders: an automatic block soon after an earlier one is
        // longer. A block a human typed keeps exactly the duration they chose.
        $options = get_option('webdecoy_options', []);
        $options = is_array($options) ? $options : [];
        if (!$force && !empty($options['escalate_blocks'])) {
            $lockouts = new WebDecoy_Lockouts();
            $escalated = $lockouts->escalate_block($ip, $duration_hours);
            if ($escalated !== $duration_hours) {
                $reason .= sprintf(' (repeat offender: %d h)', (int) $escalated);
                $duration_hours = $escalated;
            }
        }

        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');

        $expires_at = null;
        if ($duration_hours !== null && $duration_hours > 0) {
            $expires_at = gmdate('Y-m-d H:i:s', strtotime("+{$duration_hours} hours"));
        }

        // Reference IDs are written only once the upgrade has added the column.
        $with_reference = WebDecoy_Block_Reference::available();

        // Check if already blocked
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Read-before-upsert needs current plugin block row; successful mutation invalidates the IP decision cache.
        $existing = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$table} WHERE ip_address = %s",
            $ip
        ), ARRAY_A);

        if ($existing) {
            // Update existing block
            $fields = [
                'reason' => $reason,
                'blocked_at' => gmdate('Y-m-d H:i:s'),
                'expires_at' => $expires_at,
            ];
            // Keep the Reference ID a visitor may already have been shown.
            if ($with_reference && !WebDecoy_Block_Reference::is_valid($existing[WebDecoy_Block_Reference::COLUMN] ?? '')) {
                $fields[WebDecoy_Block_Reference::COLUMN] = WebDecoy_Block_Reference::generate();
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Persist a security event or state mutation in a plugin-owned table; a cached result cannot replace this write.
            $result = $wpdb->update($table, $fields, ['ip_address' => $ip]);
        } else {
            // Insert new block
            $fields = [
                'ip_address' => $ip,
                'reason' => $reason,
                'blocked_at' => gmdate('Y-m-d H:i:s'),
                'expires_at' => $expires_at,
                'created_by' => is_user_logged_in() ? wp_get_current_user()->user_login : 'system',
            ];
            if ($with_reference) {
                $fields[WebDecoy_Block_Reference::COLUMN] = WebDecoy_Block_Reference::generate();
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Persist a security event or state mutation in a plugin-owned table; a cached result cannot replace this write.
            $result = $wpdb->insert($table, $fields);
        }

        // Clear cache
        wp_cache_delete('webdecoy_blocked_' . $ip, 'webdecoy');
        self::blocks_changed();

        // Several addresses in one network blocked within a day: block the
        // network (opt-in). The network block goes through the same guards,
        // and never wider than /24 or /48 from an automatic decision.
        if ($result !== false && !$force && !empty($options['subnet_blocks']) && strpos($ip, '/') === false) {
            $subnet = (new WebDecoy_Lockouts())->note_block_for_subnet($ip);
            if ($subnet !== '' && !$this->is_blocked_exact($subnet)) {
                $this->block(
                    $subnet,
                    sprintf('Network block: %d addresses in %s blocked within a day', WebDecoy_Lockouts::SUBNET_MIN_ADDRESSES, $subnet),
                    $duration_hours
                );
            }
        }

        return $result !== false;
    }

    /** Whether this exact address or range already has a row. */
    private function is_blocked_exact(string $ip_or_range): bool
    {
        global $wpdb;
        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Read-before-insert of a network block; runs only when a network crosses the threshold.
        return (bool) $wpdb->get_var($wpdb->prepare("SELECT id FROM {$table} WHERE ip_address = %s", $ip_or_range));
    }

    /**
     * Decide whether an automatic block may write this address.
     *
     * The failure this exists to prevent: behind a reverse proxy the plugin resolves
     * every visitor to the proxy's address, so one hostile request can put the site's
     * own front door in the block table and 403 real visitors. See issues #48 and #49.
     *
     * @param string $ip Single IP or CIDR subnet already validated by the caller.
     * @return string|null Refusal reason, or null when the address is safe to block.
     */
    private function guard(string $ip): ?string
    {
        $addr = strpos($ip, '/') !== false ? explode('/', $ip)[0] : $ip;

        // Loopback, private, link-local, and other reserved space. These are never a
        // visitor — they are this server, a container gateway, or a LAN peer.
        if (!filter_var(
            $addr,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        )) {
            return 'reserved, private, or loopback address';
        }

        // The address this request arrived from, when the site is known to sit behind
        // an unconfigured proxy. In that state getIP() correctly returns REMOTE_ADDR —
        // which is the proxy — so blocking it takes out everyone behind it.
        //
        // The "behind a proxy" signal is the stored flag, NOT this request's headers:
        // keying off the headers would let an attacker who reaches the origin directly
        // send X-Forwarded-For and make guard() refuse to block them.
        // phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.UserControlledHeaders, WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___SERVER__REMOTE_ADDR__ -- FILTER_VALIDATE_IP rejects invalid direct-peer addresses before canonicalization/comparison/display; never trust forwarded headers here. Address is validated with FILTER_VALIDATE_IP; used only for proxy safety checks or an explicitly no-cache block response.
        $remote = filter_var(wp_unslash($_SERVER['REMOTE_ADDR'] ?? ''), FILTER_VALIDATE_IP) ?: '';
        if ($remote !== '' && $addr === $remote && get_option('webdecoy_proxy_detected', false)) {
            return 'address is this site\'s proxy front door (proxy detected, no trusted proxy configured)';
        }

        // Any address inside a configured trusted proxy range is infrastructure by
        // definition — we already told the plugin so.
        if (function_exists('webdecoy_plugin_trusted_proxies')) {
            foreach ((array) webdecoy_plugin_trusted_proxies() as $range) {
                if ($this->ip_in_range($addr, $range)) {
                    return 'address is inside a configured trusted-proxy range';
                }
            }
        }

        return null;
    }

    /**
     * Headers that mean "a proxy resolved the client for us". Deliberately broad:
     * this list only ever drives an ADMIN-side detection (see
     * WebDecoy_Plugin::maybe_flag_proxy()), so a false positive costs a notice while
     * a false negative costs the safety backstop entirely.
     */
    private const FORWARDING_HEADERS = [
        'HTTP_CF_CONNECTING_IP'  => 'CF-Connecting-IP',
        'HTTP_TRUE_CLIENT_IP'    => 'True-Client-IP',
        'HTTP_X_FORWARDED_FOR'   => 'X-Forwarded-For',
        'HTTP_X_REAL_IP'         => 'X-Real-IP',
        'HTTP_FORWARDED'         => 'Forwarded',
        'HTTP_X_SUCURI_CLIENTIP' => 'X-Sucuri-ClientIP',
        'HTTP_FASTLY_CLIENT_IP'  => 'Fastly-Client-IP',
        'HTTP_INCAP_CLIENT_IP'   => 'Incap-Client-IP',
        'HTTP_X_CLUSTER_CLIENT_IP' => 'X-Cluster-Client-IP',
    ];

    /**
     * The human-readable name of the first forwarding header on this request, or ''.
     *
     * DO NOT call this to decide enforcement behaviour on a front-end request — the
     * headers are client-controlled, so that would be a bypass. It exists for the
     * admin-side proxy detection only.
     */
    public static function forwarding_header_seen(): string
    {
        foreach (self::FORWARDING_HEADERS as $key => $label) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated -- presence check only; the value is never used
            if (!empty($_SERVER[$key])) {
                return $label;
            }
        }
        return '';
    }

    /**
     * Like forwarding_header_seen(), but only for a header the server has NOT
     * already resolved. Most managed hosts (WordPress.com, nginx real_ip,
     * Apache mod_remoteip) rewrite REMOTE_ADDR to the visitor and still pass the
     * forwarding headers along. In that case REMOTE_ADDR appears among the
     * forwarded addresses, every visitor already has their own address, and there
     * is nothing to fix. Only when REMOTE_ADDR is absent from every forwarded
     * value is it the proxy rather than the visitor.
     *
     * Same restriction as forwarding_header_seen(): admin-side detection only.
     */
    public static function unresolved_forwarding_header(): string
    {
        $seen = self::forwarding_header_seen();
        if ($seen === '') {
            return '';
        }

        // phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.UserControlledHeaders, WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___SERVER__REMOTE_ADDR__ -- FILTER_VALIDATE_IP rejects invalid direct-peer addresses before canonicalization/comparison/display; never trust forwarded headers here. Address is validated with FILTER_VALIDATE_IP; used only for proxy safety checks or an explicitly no-cache block response.
        $remote = self::canonical_ip(filter_var(wp_unslash($_SERVER['REMOTE_ADDR'] ?? ''), FILTER_VALIDATE_IP) ?: '');
        if ($remote === '') {
            return $seen;
        }

        foreach (array_keys(self::FORWARDING_HEADERS) as $key) {
            if (empty($_SERVER[$key])) {
                continue;
            }
            $value = sanitize_text_field(wp_unslash($_SERVER[$key]));
            foreach (self::forwarded_addresses($value) as $addr) {
                if ($addr === $remote) {
                    return '';
                }
            }
        }

        return $seen;
    }

    /**
     * Every IP address in a forwarding header value, canonicalised. Handles the
     * comma-separated X-Forwarded-For form and RFC 7239 `Forwarded: for=...`.
     *
     * @return string[]
     */
    private static function forwarded_addresses(string $value): array
    {
        $out = [];
        foreach (preg_split('/[,;]/', $value) ?: [] as $part) {
            $part = trim($part);
            if (stripos($part, 'for=') === 0) {
                $part = substr($part, 4);
            } elseif (strpos($part, '=') !== false) {
                continue; // Ignore the Forwarded header by, proto, and host attributes.
            }
            $ip = self::canonical_ip($part);
            if ($ip !== '') {
                $out[] = $ip;
            }
        }
        return $out;
    }

    /**
     * Normalise an address token (quotes, [v6]:port, v4:port) to inet_ntop form,
     * or '' when it is not an IP.
     */
    private static function canonical_ip(string $token): string
    {
        $token = trim($token, " \t\"");
        if (preg_match('/^\[([^\]]+)\](?::\d+)?$/', $token, $m)) {
            $token = $m[1];
        } elseif (preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', $token, $m)) {
            $token = $m[1];
        }
        if (!filter_var($token, FILTER_VALIDATE_IP)) {
            return '';
        }
        $packed = inet_pton($token);
        return $packed === false ? '' : (string) inet_ntop($packed);
    }

    /**
     * Record a refused block so it is visible rather than silent, and fire a hook.
     *
     * @return bool Always false — the caller's block did not happen.
     */
    private function refuse(string $ip, string $reason, string $refusal): bool
    {
        $log = get_option('webdecoy_block_refusals', []);
        if (!is_array($log)) {
            $log = [];
        }
        array_unshift($log, [
            'ip' => $ip,
            'reason' => $reason,
            'refusal' => $refusal,
            'at' => gmdate('Y-m-d H:i:s'),
        ]);
        update_option('webdecoy_block_refusals', array_slice($log, 0, self::REFUSAL_LOG_MAX), false);

        /**
         * Fires when an automatic block was refused by the safety guards.
         *
         * @param string $ip      The address that would have been blocked.
         * @param string $reason  The detection reason the caller supplied.
         * @param string $refusal Why the guard refused.
         */
        do_action('webdecoy_block_refused', $ip, $reason, $refusal);

        return false;
    }

    /**
     * Recent refusals, newest first, for the admin UI.
     *
     * @return array<int,array<string,string>>
     */
    public function get_refusals(): array
    {
        $log = get_option('webdecoy_block_refusals', []);
        return is_array($log) ? $log : [];
    }

    /**
     * Unblock an IP address
     *
     * @param string $ip IP address to unblock
     * @return bool Success
     */
    public function unblock(string $ip): bool
    {
        global $wpdb;

        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Persist a security event or state mutation in a plugin-owned table; a cached result cannot replace this write.
        $result = $wpdb->delete($table, ['ip_address' => $ip]);

        // Clear cache
        wp_cache_delete('webdecoy_blocked_' . $ip, 'webdecoy');
        self::blocks_changed();

        return $result !== false;
    }

    /**
     * Check if an IP is blocked (checks exact match and CIDR ranges)
     *
     * @param string $ip IP address to check (IPv4 or IPv6)
     * @return bool True if blocked
     */
    public function is_blocked(string $ip): bool
    {
        // Validate IP first
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        // Check cache first
        $cached = wp_cache_get('webdecoy_blocked_' . $ip, 'webdecoy');
        if ($cached !== false) {
            return $cached === 'blocked';
        }

        global $wpdb;

        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');

        // First check for exact IP match (fastest)
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Plugin-owned block lookup on object-cache miss; result is cached and block mutations invalidate the IP cache.
        $exact_blocked = $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$table} WHERE ip_address = %s AND (expires_at IS NULL OR expires_at > %s)",
            $ip,
            gmdate('Y-m-d H:i:s')
        ));

        if ((int) $exact_blocked > 0) {
            wp_cache_set('webdecoy_blocked_' . $ip, 'blocked', 'webdecoy', 60);
            return true;
        }

        // Check CIDR ranges
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.PreparedSQLPlaceholders.LikeWildcardsInQuery -- Searching for CIDR notation IPs containing /
        $cidr_blocks = $wpdb->get_col($wpdb->prepare(
            "SELECT ip_address FROM {$table} WHERE ip_address LIKE '%%/%%' AND (expires_at IS NULL OR expires_at > %s)",
            gmdate('Y-m-d H:i:s')
        ));

        foreach ($cidr_blocks as $cidr) {
            if ($this->ip_in_range($ip, $cidr)) {
                wp_cache_set('webdecoy_blocked_' . $ip, 'blocked', 'webdecoy', 60);
                return true;
            }
        }

        // Not blocked
        wp_cache_set('webdecoy_blocked_' . $ip, 'allowed', 'webdecoy', 60);
        return false;
    }

    /**
     * Get all blocked IPs
     *
     * @param array $args Query arguments
     * @return array List of blocked IPs
     */
    public function get_blocked_ips(array $args = []): array
    {
        global $wpdb;

        $defaults = [
            'page' => 1,
            'per_page' => 50,
            'include_expired' => false,
            'orderby' => 'blocked_at',
            'order' => 'DESC',
        ];

        $args = wp_parse_args($args, $defaults);
        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');

        $where = '1=1';
        if (!$args['include_expired']) {
            $where .= $wpdb->prepare(" AND (expires_at IS NULL OR expires_at > %s)", gmdate('Y-m-d H:i:s'));
        }

        $orderby = in_array($args['orderby'], ['ip_address', 'blocked_at', 'expires_at']) ? $args['orderby'] : 'blocked_at';
        $order = strtoupper($args['order']) === 'ASC' ? 'ASC' : 'DESC';

        $offset = ($args['page'] - 1) * $args['per_page'];

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- The live block list uses an escaped table, a prepared time condition and allowlisted sort options.
        $results = $wpdb->get_results($wpdb->prepare(
            "SELECT * FROM {$table} WHERE {$where} ORDER BY {$orderby} {$order} LIMIT %d OFFSET %d",
            $args['per_page'],
            $offset
        ), ARRAY_A);

        return $results ?: [];
    }

    /**
     * Get total count of blocked IPs
     *
     * @param bool $include_expired Include expired blocks
     * @return int Count
     */
    public function get_blocked_count(bool $include_expired = false): int
    {
        global $wpdb;

        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');

        $where = '1=1';
        if (!$include_expired) {
            $where .= $wpdb->prepare(" AND (expires_at IS NULL OR expires_at > %s)", gmdate('Y-m-d H:i:s'));
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- The live count uses an escaped table and a prepared time condition.
        return (int) $wpdb->get_var("SELECT COUNT(*) FROM {$table} WHERE {$where}");
    }

    /**
     * Get block info for an IP
     *
     * @param string $ip IP address
     * @return array|null Block info or null if not blocked
     */
    public function get_block_info(string $ip): ?array
    {
        global $wpdb;

        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Live block reason/expiration lookup for the no-cache security response; do not serve stale block details.
        $result = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$table} WHERE ip_address = %s AND (expires_at IS NULL OR expires_at > %s)",
            $ip,
            gmdate('Y-m-d H:i:s')
        ), ARRAY_A);

        return $result ?: null;
    }

    /**
     * The active block covering an address: its own row first, then a range
     * that contains it. Used for the block page, so it runs only on requests
     * that are already being refused.
     *
     * @return array|null Block row, or null when no active block covers it
     */
    public function find_block(string $ip): ?array
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return null;
        }
        $exact = $this->get_block_info($ip);
        if ($exact !== null) {
            return $exact;
        }

        global $wpdb;
        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Live range lookup for the no-cache block response of an already refused request.
        $ranges = $wpdb->get_results($wpdb->prepare(
            "SELECT * FROM {$table} WHERE ip_address LIKE '%%/%%' AND (expires_at IS NULL OR expires_at > %s)",
            gmdate('Y-m-d H:i:s')
        ), ARRAY_A);
        foreach ((array) $ranges as $row) {
            if (is_array($row) && $this->ip_in_range($ip, (string) ($row['ip_address'] ?? ''))) {
                return $row;
            }
        }
        return null;
    }

    /**
     * The Reference ID of the active block covering an address, or '' when
     * there is none (no block, or a block saved before Reference IDs existed).
     */
    public function reference_for(string $ip): string
    {
        $row = $this->find_block($ip);
        $ref = $row[WebDecoy_Block_Reference::COLUMN] ?? '';
        return WebDecoy_Block_Reference::is_valid($ref) ? $ref : '';
    }

    /**
     * The block row with this Reference ID, expired or not, or null.
     *
     * @param string $reference_id Already normalized by WebDecoy_Block_Reference::normalize_search()
     */
    public function find_by_reference(string $reference_id): ?array
    {
        if (!WebDecoy_Block_Reference::is_valid($reference_id) || !WebDecoy_Block_Reference::available()) {
            return null;
        }
        global $wpdb;
        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Admin lookup of one block by its Reference ID; must read the live row.
        $row = $wpdb->get_row($wpdb->prepare(
            "SELECT * FROM {$table} WHERE reference_id = %s LIMIT 1",
            $reference_id
        ), ARRAY_A);
        return is_array($row) ? $row : null;
    }

    /** The block table changed: rebuild the early blocking rules at the end of the request. */
    public static function blocks_changed(): void
    {
        if (class_exists('WebDecoy_Early_Blocking')) {
            WebDecoy_Early_Blocking::refresh_soon();
        }
    }

    /**
     * Extend block duration
     *
     * @param string $ip IP address
     * @param int $hours Additional hours
     * @return bool Success
     */
    public function extend_block(string $ip, int $hours): bool
    {
        global $wpdb;

        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');

        $info = $this->get_block_info($ip);
        if (!$info) {
            return false;
        }

        $new_expires = null;
        if ($info['expires_at']) {
            $new_expires = gmdate('Y-m-d H:i:s', strtotime($info['expires_at'] . " +{$hours} hours"));
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Persist a security event or state mutation in a plugin-owned table; a cached result cannot replace this write.
        $result = $wpdb->update(
            $table,
            ['expires_at' => $new_expires],
            ['ip_address' => $ip]
        );

        wp_cache_delete('webdecoy_blocked_' . $ip, 'webdecoy');
        self::blocks_changed();

        return $result !== false;
    }

    /**
     * Clear all blocks
     *
     * @return int Number of rows deleted
     */
    public function clear_all(): int
    {
        global $wpdb;

        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Explicit operator mutation clears plugin blocks; no cached result can execute deletion.
        $count = $wpdb->query("DELETE FROM {$table}");

        self::blocks_changed();

        // Clear all cache (wp_cache_flush_group() requires WP 6.1+)
        if (function_exists('wp_cache_flush_group')) {
            wp_cache_flush_group('webdecoy');
        }

        return $count;
    }

    /**
     * Clean up expired blocks
     *
     * @return int Number of rows deleted
     */
    public function cleanup_expired(): int
    {
        global $wpdb;

        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Scheduled deletion of expired plugin blocks; no cached result can execute retention.
        return $wpdb->query($wpdb->prepare(
            "DELETE FROM {$table} WHERE expires_at IS NOT NULL AND expires_at < %s",
            gmdate('Y-m-d H:i:s')
        ));
    }

    /**
     * Check if IP is in allowlist
     *
     * @param string $ip IP address
     * @return bool True if allowed
     */
    public function is_allowlisted(string $ip): bool
    {
        $options = get_option('webdecoy_options', []);
        $allowlist = $options['ip_allowlist'] ?? [];

        if (in_array($ip, $allowlist, true)) {
            return true;
        }

        // Check CIDR ranges
        foreach ($allowlist as $allowed) {
            if (strpos($allowed, '/') !== false && $this->ip_in_range($ip, $allowed)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if IP is in CIDR range (supports both IPv4 and IPv6)
     *
     * @param string $ip IP address
     * @param string $range CIDR range
     * @return bool True if in range
     */
    private function ip_in_range(string $ip, string $range): bool
    {
        if (strpos($range, '/') === false) {
            return $ip === $range;
        }

        list($subnet, $bits) = explode('/', $range);
        $bits = (int) $bits;

        // Determine IP version
        $ipVersion = $this->get_ip_version($ip);
        $subnetVersion = $this->get_ip_version($subnet);

        // IP versions must match
        if ($ipVersion !== $subnetVersion) {
            return false;
        }

        if ($ipVersion === 4) {
            return $this->ipv4_in_range($ip, $subnet, $bits);
        } elseif ($ipVersion === 6) {
            return $this->ipv6_in_range($ip, $subnet, $bits);
        }

        return false;
    }

    /**
     * Check if IPv4 is in CIDR range
     *
     * @param string $ip IPv4 address
     * @param string $subnet Subnet address
     * @param int $bits CIDR bits
     * @return bool True if in range
     */
    private function ipv4_in_range(string $ip, string $subnet, int $bits): bool
    {
        if ($bits < 0 || $bits > 32) {
            return false;
        }

        $ip_long = ip2long($ip);
        $subnet_long = ip2long($subnet);

        if ($ip_long === false || $subnet_long === false) {
            return false;
        }

        if ($bits === 0) {
            return true; // 0.0.0.0/0 matches everything
        }

        $mask = -1 << (32 - $bits);
        $subnet_long &= $mask;

        return ($ip_long & $mask) === $subnet_long;
    }

    /**
     * Check if IPv6 is in CIDR range
     *
     * @param string $ip IPv6 address
     * @param string $subnet Subnet address
     * @param int $bits CIDR bits
     * @return bool True if in range
     */
    private function ipv6_in_range(string $ip, string $subnet, int $bits): bool
    {
        if ($bits < 0 || $bits > 128) {
            return false;
        }

        // Convert to binary representations
        $ip_bin = $this->ipv6_to_binary($ip);
        $subnet_bin = $this->ipv6_to_binary($subnet);

        if ($ip_bin === null || $subnet_bin === null) {
            return false;
        }

        if ($bits === 0) {
            return true; // ::/0 matches everything
        }

        // Compare the first $bits bits
        $ip_prefix = substr($ip_bin, 0, $bits);
        $subnet_prefix = substr($subnet_bin, 0, $bits);

        return $ip_prefix === $subnet_prefix;
    }

    /**
     * Convert IPv6 address to binary string representation
     *
     * @param string $ip IPv6 address
     * @return string|null Binary string (128 chars of 0s and 1s) or null on error
     */
    private function ipv6_to_binary(string $ip): ?string
    {
        // Use inet_pton for reliable parsing
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return null;
        }

        // Convert to binary string
        $binary = '';
        for ($i = 0; $i < strlen($packed); $i++) {
            $binary .= str_pad(decbin(ord($packed[$i])), 8, '0', STR_PAD_LEFT);
        }

        return $binary;
    }

    /**
     * Get IP version (4 or 6)
     *
     * @param string $ip IP address
     * @return int|null 4 for IPv4, 6 for IPv6, null for invalid
     */
    private function get_ip_version(string $ip): ?int
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return 4;
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return 6;
        }
        return null;
    }

    /**
     * Validate CIDR notation
     *
     * @param string $cidr CIDR string (e.g., "192.168.1.0/24" or "2001:db8::/32")
     * @return bool True if valid
     */
    public function is_valid_cidr(string $cidr): bool
    {
        if (strpos($cidr, '/') === false) {
            // Plain IP without CIDR
            return filter_var($cidr, FILTER_VALIDATE_IP) !== false;
        }

        list($ip, $bits) = explode('/', $cidr);
        $bits = (int) $bits;

        $version = $this->get_ip_version($ip);

        if ($version === 4) {
            return $bits >= 0 && $bits <= 32;
        } elseif ($version === 6) {
            return $bits >= 0 && $bits <= 128;
        }

        return false;
    }

    /**
     * Expand IPv6 address to full notation
     *
     * @param string $ip IPv6 address (may be compressed)
     * @return string|null Full IPv6 address or null on error
     */
    public function expand_ipv6(string $ip): ?string
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return null;
        }

        // Convert back to full notation
        $hex = unpack('H*', $packed);
        if ($hex === false) {
            return null;
        }

        $expanded = substr(preg_replace('/([a-f0-9]{4})/i', '$1:', $hex[1]), 0, -1);
        return $expanded;
    }

    /**
     * Bulk block IPs
     *
     * @param array $ips Array of IPs to block
     * @param string $reason Reason for blocking
     * @param int|null $duration_hours Duration in hours
     * @return int Number of IPs blocked
     */
    public function bulk_block(array $ips, string $reason = '', ?int $duration_hours = null): int
    {
        $blocked = 0;

        foreach ($ips as $ip) {
            if ($this->block($ip, $reason, $duration_hours)) {
                $blocked++;
            }
        }

        return $blocked;
    }

    /**
     * Bulk unblock IPs
     *
     * @param array $ips Array of IPs to unblock
     * @return int Number of IPs unblocked
     */
    public function bulk_unblock(array $ips): int
    {
        $unblocked = 0;

        foreach ($ips as $ip) {
            if ($this->unblock($ip)) {
                $unblocked++;
            }
        }

        return $unblocked;
    }

    /**
     * Get statistics
     *
     * @return array Statistics
     */
    public function get_stats(): array
    {
        // Presentation only: enforcement and velocity checks never read this cache.
        $cache_key = 'blocked_stats';
        $cached = wp_cache_get($cache_key, 'webdecoy_analytics');
        if (is_array($cached)) {
            return $cached;
        }

        global $wpdb;

        $table = esc_sql($wpdb->prefix . 'webdecoy_blocked_ips');

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Plugin-owned table aggregate; get_stats caches its complete presentation result for 60 seconds, separately from enforcement.
        $total = $wpdb->get_var("SELECT COUNT(*) FROM {$table}");
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Plugin-owned table aggregate; get_stats caches its complete presentation result for 60 seconds, separately from enforcement.
        $active = $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$table} WHERE expires_at IS NULL OR expires_at > %s",
            gmdate('Y-m-d H:i:s')
        ));
        $expired = $total - $active;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Plugin-owned table aggregate; get_stats caches its complete presentation result for 60 seconds, separately from enforcement.
        $permanent = $wpdb->get_var("SELECT COUNT(*) FROM {$table} WHERE expires_at IS NULL");

        // Blocks in last 24 hours
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Plugin-owned table aggregate; get_stats caches its complete presentation result for 60 seconds, separately from enforcement.
        $recent = $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$table} WHERE blocked_at > %s",
            gmdate('Y-m-d H:i:s', strtotime('-24 hours'))
        ));

        $stats = [
            'total' => (int) $total,
            'active' => (int) $active,
            'expired' => (int) $expired,
            'permanent' => (int) $permanent,
            'last_24h' => (int) $recent,
        ];
        wp_cache_set($cache_key, $stats, 'webdecoy_analytics', 60);
        return $stats;
    }
}
