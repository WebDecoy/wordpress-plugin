<?php
/**
 * WebDecoy Activator
 *
 * Handles plugin activation and deactivation tasks including
 * creating database tables and setting default options.
 *
 * @package WebDecoy
 */

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

/**
 * WebDecoy Activator Class
 */
class WebDecoy_Activator
{
    /**
     * Database version for migrations
     */
    private const DB_VERSION = '2.21.3';

    /**
     * Plugin activation
     */
    public static function activate(): void
    {
        $storage_ready = self::create_tables();
        self::set_default_options();
        self::schedule_cleanup();

        // Retry a failed schema install on the next admin request.
        if ($storage_ready) {
            update_option('webdecoy_db_version', self::DB_VERSION);
        }

        // Flush rewrite rules
        // phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.flush_rewrite_rules_flush_rewrite_rules -- Lifecycle only; soft flush updates rewrite options without writing .htaccess.
        flush_rewrite_rules(false);
    }

    /**
     * Plugin deactivation
     */
    public static function deactivate(): void
    {
        // Clear scheduled events
        wp_clear_scheduled_hook('webdecoy_cleanup_expired');
        wp_clear_scheduled_hook('webdecoy_sync_blocked_ips');
        wp_clear_scheduled_hook('webdecoy_sync_entitlements');
        wp_clear_scheduled_hook('webdecoy_sync_actor_feed');

        // Take back exactly what "Count crawlers on cached pages" added to
        // cache plugins, so nothing of ours is left behind.
        if (class_exists('WebDecoy_Page_Cache')) {
            WebDecoy_Page_Cache::remove_all();
        }

        // Flush rewrite rules
        // phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.flush_rewrite_rules_flush_rewrite_rules -- Lifecycle only; soft flush updates rewrite options without writing .htaccess.
        flush_rewrite_rules(false);
    }

    /**
     * Create database tables
     */
    private static function create_tables(): bool
    {
        global $wpdb;

        $charset_collate = $wpdb->get_charset_collate();

        // Blocked IPs table
        $sql_blocked = "CREATE TABLE IF NOT EXISTS {$wpdb->prefix}webdecoy_blocked_ips (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            ip_address VARCHAR(45) NOT NULL,
            reason VARCHAR(255) DEFAULT '',
            blocked_at DATETIME NOT NULL,
            expires_at DATETIME DEFAULT NULL,
            created_by VARCHAR(100) DEFAULT 'system',
            reference_id VARCHAR(20) DEFAULT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY ip_address (ip_address),
            KEY expires_at (expires_at),
            KEY reference_id (reference_id)
        ) $charset_collate;";

        // Local detections table (cache)
        $sql_detections = "CREATE TABLE IF NOT EXISTS {$wpdb->prefix}webdecoy_detections (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            remote_id VARCHAR(36) DEFAULT NULL,
            ip_address VARCHAR(45) NOT NULL,
            user_agent TEXT,
            score INT UNSIGNED DEFAULT 0,
            threat_level VARCHAR(20) DEFAULT 'MINIMAL',
            source VARCHAR(50) DEFAULT 'bot_scanner',
            flags TEXT DEFAULT NULL,
            created_at DATETIME NOT NULL,
            PRIMARY KEY (id),
            KEY ip_address (ip_address),
            KEY created_at (created_at),
            KEY threat_level (threat_level)
        ) $charset_collate;";

        // Rate limiting table
        $sql_rate_limits = "CREATE TABLE IF NOT EXISTS {$wpdb->prefix}webdecoy_rate_limits (
            ip_address VARCHAR(45) NOT NULL,
            request_count INT UNSIGNED DEFAULT 1,
            window_start DATETIME NOT NULL,
            PRIMARY KEY (ip_address),
            KEY window_start (window_start)
        ) $charset_collate;";

        // Checkout attempts table (WooCommerce)
        $sql_checkout = "CREATE TABLE IF NOT EXISTS {$wpdb->prefix}webdecoy_checkout_attempts (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            ip_address VARCHAR(45) NOT NULL,
            order_id BIGINT UNSIGNED DEFAULT NULL,
            status VARCHAR(20) DEFAULT 'attempt',
            amount DECIMAL(10, 2) DEFAULT 0.00,
            card_last4 VARCHAR(4) DEFAULT NULL,
            created_at DATETIME NOT NULL,
            PRIMARY KEY (id),
            KEY ip_address (ip_address),
            KEY created_at (created_at),
            KEY status (status)
        ) $charset_collate;";

        // Violation queue table — spool for rule-engine violations awaiting
        // delivery to the ingest service (resilient reporting: survives ingest
        // downtime, retried by cron). Only used when a Cloud API key is set.
        $sql_violation_queue = "CREATE TABLE IF NOT EXISTS {$wpdb->prefix}webdecoy_violation_queue (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            payload LONGTEXT NOT NULL,
            attempts TINYINT UNSIGNED DEFAULT 0,
            created_at DATETIME NOT NULL,
            PRIMARY KEY (id),
            KEY created_at (created_at)
        ) $charset_collate;";

        // AI referral counts (2.10.0): visits AI products sent, by platform and
        // landing path, waiting to be sent to WebDecoy Cloud. Counts only;
        // nothing about a visitor. ref_key is sha1(platform + path), so the
        // key stays within index limits on older MySQL; batch_id is '' for
        // open counts and the claim id of a batch being sent.
        $sql_ai_referrals = "CREATE TABLE IF NOT EXISTS {$wpdb->prefix}webdecoy_ai_referrals (
            ref_key CHAR(40) NOT NULL,
            batch_id VARCHAR(36) NOT NULL DEFAULT '',
            platform VARCHAR(50) NOT NULL,
            landing_path VARCHAR(500) NOT NULL,
            referrals BIGINT UNSIGNED NOT NULL DEFAULT 0,
            PRIMARY KEY  (ref_key, batch_id),
            KEY batch_id (batch_id)
        ) $charset_collate;";

        // Crawler visit counters (2.11.0): visits from known crawlers, AI
        // agents and bot tools, per hour, agent and verification state. Counts
        // only; nothing about a request is stored. See WebDecoy_Crawler_Visits.
        $sql_crawler_visits = "CREATE TABLE IF NOT EXISTS {$wpdb->prefix}webdecoy_crawler_visits (
            bucket DATETIME NOT NULL,
            agent_id VARCHAR(64) NOT NULL,
            verification VARCHAR(12) NOT NULL,
            hits BIGINT UNSIGNED NOT NULL DEFAULT 0,
            PRIMARY KEY  (bucket, agent_id, verification)
        ) $charset_collate;";

        // At most four aggregate rows per UTC hour; no IP, URL or User-Agent.
        $sql_request_counts = "CREATE TABLE IF NOT EXISTS {$wpdb->prefix}webdecoy_request_counts (
            bucket DATETIME NOT NULL,
            outcome VARCHAR(16) NOT NULL,
            hits BIGINT UNSIGNED NOT NULL DEFAULT 0,
            PRIMARY KEY  (bucket, outcome)
        ) $charset_collate;";

        // Local AI referral counts (2.13.0): page visits AI products sent, per
        // UTC day, platform and landing path, kept 30 days for the widget and
        // Statistics page with no account. Counts only; nothing about a
        // visitor. path_key is sha1(landing_path) for index limits.
        $sql_ai_referral_days = "CREATE TABLE IF NOT EXISTS {$wpdb->prefix}webdecoy_ai_referral_days (
            day DATE NOT NULL,
            platform VARCHAR(50) NOT NULL,
            path_key CHAR(40) NOT NULL,
            landing_path VARCHAR(500) NOT NULL,
            referrals BIGINT UNSIGNED NOT NULL DEFAULT 0,
            PRIMARY KEY  (day, platform, path_key)
        ) $charset_collate;";

        // Live traffic (2.21.0): the newest requests WebDecoy acted on, capped
        // at 500 rows and 7 days. Path without query string.
        $sql_live_traffic = "CREATE TABLE IF NOT EXISTS {$wpdb->prefix}webdecoy_live_traffic (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            created_at DATETIME NOT NULL,
            ip_address VARCHAR(45) NOT NULL,
            method VARCHAR(10) NOT NULL DEFAULT '',
            path VARCHAR(255) NOT NULL DEFAULT '',
            user_agent VARCHAR(255) NOT NULL DEFAULT '',
            country CHAR(2) NOT NULL DEFAULT '',
            asn VARCHAR(16) NOT NULL DEFAULT '',
            asn_org VARCHAR(100) NOT NULL DEFAULT '',
            outcome VARCHAR(16) NOT NULL,
            reason VARCHAR(255) NOT NULL DEFAULT '',
            PRIMARY KEY  (id),
            KEY created_at (created_at)
        ) $charset_collate;";

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';

        dbDelta($sql_blocked);
        dbDelta($sql_detections);
        dbDelta($sql_rate_limits);
        dbDelta($sql_checkout);
        dbDelta($sql_violation_queue);
        dbDelta($sql_ai_referrals);
        dbDelta($sql_crawler_visits);
        dbDelta($sql_ai_referral_days);
        dbDelta($sql_request_counts);
        dbDelta($sql_live_traffic);
        // 2.21.3: Reference IDs on blocks. CREATE TABLE IF NOT EXISTS leaves an
        // existing table as it is, so the column is added to it explicitly.
        require_once __DIR__ . '/class-webdecoy-block-reference.php';
        $reference_ready = WebDecoy_Block_Reference::install_column($wpdb);
        $table = $wpdb->prefix . 'webdecoy_request_counts';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Lifecycle schema verification or scheduled retention cleanup on plugin-owned tables; requires actual database state.
        $exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))) === $table;
        if ($exists) {
            add_option('webdecoy_request_counts_started_at', time(), '', false);
        }
        // Until the column exists the version stays behind, so the next admin
        // request retries and blocks are written without Reference IDs.
        return $exists && $reference_ready;
    }

    /**
     * Set default options
     */
    private static function set_default_options(): void
    {
        $defaults = [
            // API Configuration
            'api_key' => '',

            // Detection Settings
            'enabled' => true,
            'sensitivity' => 'medium',
            'min_score_to_block' => 75,
            'min_threat_level' => 'HIGH',

            // Good Bot Handling
            'allow_search_engines' => true,
            'allow_social_bots' => true,
            'block_ai_crawlers' => false,
            'custom_allowlist' => [],
            'robots_disallow_categories' => [],
            'llms_txt_enabled' => false,

            // New installs refuse XML-RPC system.multicall (one request, hundreds
            // of password guesses). Deliberately differs from load_options(),
            // which keeps upgraded sites on 'open' so an update changes nothing.
            'xmlrpc_mode' => 'limit',
            'firewall_enabled' => true,
            'header_nosniff' => true,
            'header_referrer' => true,
            'header_frame' => true,

            // Blocking Settings
            // Monitor mode on by default: detect and log everything, block nothing,
            // until the owner has seen what enforcement would do. Must match the
            // defaults in WebDecoy_Plugin::load_options().
            'monitor_mode' => true,
            'block_action' => 'block',
            'block_duration' => 1,
            'show_block_page' => true,
            'block_page_message' => 'Access to this site has been restricted.',

            // Rate Limiting
            'rate_limit_enabled' => true,
            'rate_limit_requests' => 60,
            'rate_limit_window' => 60,

            // Form Protection
            'protect_comments' => true,
            'protect_login' => true,
            'login_lockout' => true,
            'escalate_blocks' => true,
            'protect_registration' => true,
            'inject_honeypot' => true,

            // WooCommerce
            'protect_checkout' => true,
            'checkout_velocity_limit' => 5,
            'checkout_velocity_window' => 3600,

            // Client-side Scanner
            'scanner_enabled' => true,
            'scanner_min_score' => 20,
            'scanner_on_all_pages' => true,
            'scanner_exclude_logged_in' => false,

            // Proof-of-Work
            'pow_enabled' => true,
            'pow_difficulty' => 4,
            'challenge_duration' => 15,
        ];

        // Only set if not already configured
        if (!get_option('webdecoy_options')) {
            add_option('webdecoy_options', $defaults);
        }
    }

    /**
     * Schedule cleanup tasks
     */
    private static function schedule_cleanup(): void
    {
        // Schedule expired block cleanup
        if (!wp_next_scheduled('webdecoy_cleanup_expired')) {
            wp_schedule_event(time(), 'hourly', 'webdecoy_cleanup_expired');
        }

        // Safety-net drain of the violation-report spool (every 15 minutes).
        // The primary delivery path is the per-request shutdown flush; this
        // catches anything left behind after an ingest outage.
        if (!wp_next_scheduled('webdecoy_flush_violations')) {
            wp_schedule_event(time(), 'fifteen_minutes', 'webdecoy_flush_violations');
        }

        // Note: webdecoy_sync_blocked_ips is intentionally NOT scheduled — it
        // never had a handler. Any leftover schedule from an older install is
        // cleared in activate()/deactivate().
    }

    /**
     * Check and run migrations if needed
     */
    public static function maybe_upgrade(): void
    {
        $current_version = get_option('webdecoy_db_version', '0');

        if (version_compare($current_version, self::DB_VERSION, '<') || !get_option('webdecoy_request_counts_started_at')) {
            if (self::create_tables()) {
                update_option('webdecoy_db_version', self::DB_VERSION);
            }
            // Clear the dead sync-blocked-ips schedule left by older installs.
            wp_clear_scheduled_hook('webdecoy_sync_blocked_ips');
        }
    }

    /**
     * Uninstall plugin (called from uninstall.php)
     */
    public static function uninstall(): void
    {
        global $wpdb;

        // Early blocking files live outside the plugin folder.
        if (!class_exists('WebDecoy_Early_Gate', false)) {
            require_once __DIR__ . '/class-webdecoy-early-gate.php';
        }
        require_once __DIR__ . '/class-webdecoy-early-blocking.php';
        WebDecoy_Early_Blocking::remove_files();
        delete_option(WebDecoy_Early_Blocking::SYNCED_OPTION);

        // Drop tables
        $tables = [
            $wpdb->prefix . 'webdecoy_blocked_ips',
            $wpdb->prefix . 'webdecoy_detections',
            $wpdb->prefix . 'webdecoy_rate_limits',
            $wpdb->prefix . 'webdecoy_checkout_attempts',
            $wpdb->prefix . 'webdecoy_violation_queue',
            $wpdb->prefix . 'webdecoy_ai_referrals',
            $wpdb->prefix . 'webdecoy_crawler_visits',
            $wpdb->prefix . 'webdecoy_request_counts',
            $wpdb->prefix . 'webdecoy_live_traffic',
            $wpdb->prefix . 'webdecoy_ai_referral_days',
        ];

        foreach ($tables as $table) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is safe, built from $wpdb->prefix
            $wpdb->query("DROP TABLE IF EXISTS {$table}");
        }

        // Delete options
        delete_option('webdecoy_options');
        delete_option('webdecoy_db_version');
        delete_option('webdecoy_request_counts_started_at');
        delete_option('webdecoy_entitlements');
        delete_option('webdecoy_actor_feed_cursor');
        delete_option('webdecoy_critical_moment_last');
        delete_option('webdecoy_cached_crawler_counts');
        delete_option('webdecoy_cache_bypass_state');
        delete_transient('webdecoy_llms_txt');

        // Clear scheduled events
        wp_clear_scheduled_hook('webdecoy_cleanup_expired');
        wp_clear_scheduled_hook('webdecoy_sync_blocked_ips');
        wp_clear_scheduled_hook('webdecoy_flush_violations');
        wp_clear_scheduled_hook('webdecoy_flush_ai_referrals');
        wp_clear_scheduled_hook('webdecoy_checkin');
        wp_clear_scheduled_hook('webdecoy_sync_entitlements');
        wp_clear_scheduled_hook('webdecoy_sync_actor_feed');
    }
}

// Register cleanup cron
add_action('webdecoy_cleanup_expired', function () {
    global $wpdb;

    // Clean up expired blocks
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Lifecycle schema verification or scheduled retention cleanup on plugin-owned tables; requires actual database state.
    $wpdb->query($wpdb->prepare(
        "DELETE FROM {$wpdb->prefix}webdecoy_blocked_ips WHERE expires_at IS NOT NULL AND expires_at < %s",
        current_time('mysql', true)
    ));

    // Clean up old rate limit entries
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Lifecycle schema verification or scheduled retention cleanup on plugin-owned tables; requires actual database state.
    $wpdb->query($wpdb->prepare(
        "DELETE FROM {$wpdb->prefix}webdecoy_rate_limits WHERE window_start < %s",
        gmdate('Y-m-d H:i:s', strtotime('-1 hour'))
    ));

    // Clean up old detections. 30 days by default; WEBDECOY_MAX_LOG_RETENTION
    // in wp-config.php overrides it (agencies keep client databases light).
    $retention_days = class_exists('WebDecoy_Runtime_Config')
        ? WebDecoy_Runtime_Config::log_retention_days()
        : 30;
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Lifecycle schema verification or scheduled retention cleanup on plugin-owned tables; requires actual database state.
    $wpdb->query($wpdb->prepare(
        "DELETE FROM {$wpdb->prefix}webdecoy_detections WHERE created_at < %s",
        gmdate('Y-m-d H:i:s', strtotime("-{$retention_days} days"))
    ));

    // Crawler visit counters keep 30 days of hourly rows.
    if (class_exists('WebDecoy_Crawler_Visits')) {
        WebDecoy_Crawler_Visits::prune();
    }

    // Local AI referral counts keep 30 days.
    if (class_exists('WebDecoy_AI_Referrals')) {
        WebDecoy_AI_Referrals::prune();
    }

    if (class_exists('WebDecoy_Request_Counts')) {
        WebDecoy_Request_Counts::prune();
        if (class_exists('WebDecoy_Live_Traffic')) {
            WebDecoy_Live_Traffic::prune();
        }
    }

    // Clean up old checkout attempts (keep 7 days)
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Lifecycle schema verification or scheduled retention cleanup on plugin-owned tables; requires actual database state.
    $wpdb->query($wpdb->prepare(
        "DELETE FROM {$wpdb->prefix}webdecoy_checkout_attempts WHERE created_at < %s",
        gmdate('Y-m-d H:i:s', strtotime('-7 days'))
    ));
});

// Register custom cron interval
add_filter('cron_schedules', function ($schedules) {
    $schedules['fifteen_minutes'] = [
        'interval' => 15 * 60,
        'display' => 'Every 15 minutes',
    ];
    return $schedules;
});

// Check for upgrades on admin init
add_action('admin_init', ['WebDecoy_Activator', 'maybe_upgrade']);
