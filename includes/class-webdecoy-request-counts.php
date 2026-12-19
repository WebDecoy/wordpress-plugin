<?php
/**
 * Request outcomes recorded by this plugin, independently of detection rows.
 * Only UTC hour, outcome and count are stored; no visitor identifiers.
 *
 * @package WebDecoy
 */
if (!defined('ABSPATH')) {
    exit;
}

class WebDecoy_Request_Counts
{
    public const SINCE_DB_VERSION = '2.11.1';
    public const RETENTION_DAYS = 30;
    private const PRIORITIES = ['withheld' => 1, 'challenged' => 2, 'throttled' => 3, 'blocked' => 4];
    private static string $pending = '';
    private static string $reason = '';
    /** @var callable(string, string): void|null Called once per counted request with (outcome, reason). */
    private static $on_flush = null;
    private static bool $registered = false;
    private static bool $flushed = false;
    private static ?int $blog_id = null;

    /** Also hand each counted request's outcome and reason to $callback (the live traffic feed). */
    public static function on_flush(callable $callback): void
    {
        self::$on_flush = $callback;
    }

    /**
     * Mark an actual enforcement path; repeated marks still produce one row
     * increment. $reason says why, for the live traffic feed.
     */
    public static function mark(string $outcome, string $reason = ''): void
    {
        if (PHP_SAPI === 'cli' || self::$flushed || (defined('WEBDECOY_DISABLE') && WEBDECOY_DISABLE)) {
            return;
        }
        // phpcs:ignore WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___SERVER__HTTP_USER_AGENT__ -- Sanitized UA is PHP-request detection/audit context, not proof of identity; cache hits that bypass PHP are explicitly outside coverage.
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
        if (self::is_setup_test($ua)) {
            return;
        }
        $chosen = self::choose(self::$pending, $outcome);
        if ($chosen !== self::$pending) {
            self::$blog_id = get_current_blog_id();
        }
        self::$reason = self::choose_reason(self::$pending, self::$reason, $outcome, $reason);
        self::$pending = $chosen;
        if (self::$pending !== '' && !self::$registered) {
            self::$registered = true;
            register_shutdown_function([self::class, 'flush']);
        }
    }

    /** Stronger enforcement supersedes a withheld/challenge decision in one request. */
    public static function choose(string $previous, string $next): string
    {
        if (!isset(self::PRIORITIES[$next])) {
            return $previous;
        }
        return (self::PRIORITIES[$next] > (self::PRIORITIES[$previous] ?? 0)) ? $next : $previous;
    }

    /**
     * The reason that goes with the outcome choose() keeps: the reason of a
     * stronger outcome replaces the old one; for the same outcome the first
     * reason given stays.
     */
    public static function choose_reason(string $previous, string $previous_reason, string $next, string $next_reason): string
    {
        $chosen = self::choose($previous, $next);
        if ($chosen !== $previous) {
            return $next_reason;
        }
        if ($chosen === $next && $previous_reason === '') {
            return $next_reason;
        }
        return $previous_reason;
    }

    public static function is_setup_test(string $user_agent): bool
    {
        return stripos(ltrim($user_agent), 'WebDecoy-Test/') === 0;
    }

    /** A marked response must actually finish with the matching HTTP status. */
    public static function matches_response(string $outcome, int $status): bool
    {
        if ($outcome === 'blocked' || $outcome === 'challenged') {
            return $status === 403;
        }
        if ($outcome === 'throttled') {
            return $status === 429;
        }
        // A withheld decision is not a denial, whatever later code returns.
        return $outcome === 'withheld';
    }

    public static function table(): string
    {
        global $wpdb;
        return $wpdb->prefix . 'webdecoy_request_counts';
    }

    /** Final response accounting cannot interfere with the protection response. */
    public static function flush(): void
    {
        if (self::$flushed) {
            return;
        }
        self::$flushed = true;
        if (!self::matches_response(self::$pending, (int) http_response_code())) {
            return;
        }
        $switched = false;
        $previous_errors = null;
        try {
            global $wpdb;
            $previous_errors = $wpdb->suppress_errors(true);
            // A later switch_to_blog must not attribute this request to another site.
            if (self::$blog_id !== null && get_current_blog_id() !== self::$blog_id) {
                switch_to_blog(self::$blog_id);
                $switched = true;
            }
            if (!self::ready()) {
                return;
            }
            $table = esc_sql(self::table());
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Plugin-owned outcome counters; writes/retention must persist and setup/status summaries deliberately read current receipt totals.
            $wpdb->query($wpdb->prepare(
                // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Identifier derives only from the trusted WordPress table prefix; values remain prepared.
                "INSERT INTO {$table} (bucket, outcome, hits) VALUES (%s, %s, 1) ON DUPLICATE KEY UPDATE hits = hits + 1",
                gmdate('Y-m-d H:00:00'),
                self::$pending
            ));
            if (self::$on_flush !== null) {
                (self::$on_flush)(self::$pending, self::$reason);
            }
        } catch (\Throwable $error) {
            // Observability must never turn a completed denial into an error page.
            unset($error);
        } finally {
            if ($switched) {
                try {
                    restore_current_blog();
                } catch (\Throwable $error) {
                    unset($error);
                }
            }
            if ($previous_errors !== null) {
                try {
                    $wpdb->suppress_errors($previous_errors);
                } catch (\Throwable $error) {
                    unset($error);
                }
            }
        }
    }

    /**
     * Add hits counted outside a normal request, such as refusals the early
     * blocking gate made before WordPress loaded.
     */
    public static function add(string $bucket, string $outcome, int $hits): void
    {
        if ($hits <= 0 || !isset(self::PRIORITIES[$outcome]) || !preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:00:00$/', $bucket) || !self::ready()) {
            return;
        }
        global $wpdb;
        $table = esc_sql(self::table());
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Plugin-owned outcome counters; writes must persist.
        $wpdb->query($wpdb->prepare(
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Identifier derives only from the trusted WordPress table prefix; values remain prepared.
            "INSERT INTO {$table} (bucket, outcome, hits) VALUES (%s, %s, %d) ON DUPLICATE KEY UPDATE hits = hits + VALUES(hits)",
            $bucket,
            $outcome,
            $hits
        ));
    }

    /** UTC calendar days, including today. No rolling/calendar window mismatch. */
    public static function window(int $days, ?int $now = null): array
    {
        $now = $now ?? time();
        $days = max(1, min(self::RETENTION_DAYS, $days));
        return [
            'from' => gmdate('Y-m-d 00:00:00', $now - ($days - 1) * 86400),
            'until' => gmdate('Y-m-d 00:00:00', $now + 86400),
        ];
    }

    public static function summarize(array $rows): array
    {
        $totals = ['blocked' => 0, 'throttled' => 0, 'challenged' => 0, 'withheld' => 0];
        foreach ($rows as $row) {
            $outcome = (string) ($row['outcome'] ?? '');
            if (isset($totals[$outcome]) && is_numeric($row['hits'] ?? null)) {
                $totals[$outcome] += max(0, (int) $row['hits']);
            }
        }
        return $totals;
    }

    /** Saved findings and request outcomes use exactly the same date boundaries. */
    public static function summary(int $days): array
    {
        $window = self::window($days);
        $result = array_merge(self::summarize([]), $window, [
            'available' => false,
            'detections' => 0,
            'started_at' => (int) get_option('webdecoy_request_counts_started_at', 0),
        ]);
        if (!self::ready()) {
            return $result;
        }
        global $wpdb;
        $table = esc_sql(self::table());
        $detections = esc_sql($wpdb->prefix . 'webdecoy_detections');
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Plugin-owned outcome counters; writes/retention must persist and setup/status summaries deliberately read current receipt totals.
        $rows = $wpdb->get_results($wpdb->prepare(
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Identifier derives only from the trusted WordPress table prefix; values remain prepared.
            "SELECT outcome, SUM(hits) AS hits FROM {$table} WHERE bucket >= %s AND bucket < %s GROUP BY outcome",
            $window['from'], $window['until']
        ), ARRAY_A);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Plugin-owned outcome counters; writes/retention must persist and setup/status summaries deliberately read current receipt totals.
        $count = $wpdb->get_var($wpdb->prepare(
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Identifier derives only from the trusted WordPress table prefix; values remain prepared.
            "SELECT COUNT(*) FROM {$detections} WHERE created_at >= %s AND created_at < %s",
            $window['from'], $window['until']
        ));
        if (!is_array($rows) || $count === null) {
            return $result;
        }
        return array_merge($result, self::summarize($rows), ['available' => true, 'detections' => (int) $count]);
    }

    public static function prune(): void
    {
        if (!self::ready()) {
            return;
        }
        global $wpdb;
        $table = esc_sql(self::table());
        $window = self::window(self::RETENTION_DAYS);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table identifier comes only from the trusted WordPress prefix; cutoff is prepared.
        $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE bucket < %s", $window['from']));
    }

    private static function ready(): bool
    {
        return version_compare((string) get_option('webdecoy_db_version', '0'), self::SINCE_DB_VERSION, '>=')
            && (int) get_option('webdecoy_request_counts_started_at', 0) > 0;
    }
}
