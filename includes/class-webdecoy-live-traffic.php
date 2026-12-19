<?php
/**
 * Live traffic: the most recent requests WebDecoy acted on (blocked,
 * challenged, throttled) or would have acted on in monitor mode (withheld).
 *
 * Rows are written only from WebDecoy_Request_Counts::flush(), the one place
 * that records a request's final outcome, so the feed and the outcome
 * counters always agree, and a request WebDecoy did nothing to is never
 * recorded. No query strings are stored. Kept to the newest MAX_ROWS rows and
 * RETENTION_DAYS days.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

class WebDecoy_Live_Traffic
{
    public const SINCE_DB_VERSION = '2.21.0';
    public const MAX_ROWS = 500;
    public const RETENTION_DAYS = 7;
    public const OUTCOMES = ['blocked', 'challenged', 'throttled', 'withheld'];

    public static function table(): string
    {
        global $wpdb;
        return $wpdb->prefix . 'webdecoy_live_traffic';
    }

    /**
     * One row, from the request. Pure.
     *
     * @param array<string,mixed>      $server     $_SERVER (already unslashed or raw; values are sanitised here)
     * @param array<string,mixed>|null $enrichment ip.* enrichment (location.country, network.asn, network.asn_org)
     * @return array<string,string>
     */
    public static function row(string $ip, array $server, string $outcome, string $reason, ?array $enrichment, int $now): array
    {
        $uri = is_string($server['REQUEST_URI'] ?? null) ? $server['REQUEST_URI'] : '/';
        // Not strtok(): it skips leading delimiters, so "?a=b" would become "a=b".
        $path = explode('?', explode('#', $uri, 2)[0], 2)[0];
        $method = is_string($server['REQUEST_METHOD'] ?? null) ? strtoupper($server['REQUEST_METHOD']) : 'GET';
        $ua = is_string($server['HTTP_USER_AGENT'] ?? null) ? $server['HTTP_USER_AGENT'] : '';
        $asn = $enrichment['network']['asn'] ?? '';
        return [
            'created_at' => gmdate('Y-m-d H:i:s', $now),
            'ip_address' => substr($ip, 0, 45),
            'method' => preg_match('/^[A-Z]{1,10}/', $method, $m) ? $m[0] : '',
            'path' => self::clip(self::printable($path === '' ? '/' : $path), 255),
            'user_agent' => self::clip(self::printable($ua), 255),
            'country' => substr((string) preg_replace('/[^A-Z]/', '', strtoupper((string) ($enrichment['location']['country'] ?? ''))), 0, 2),
            'asn' => is_numeric($asn) || (is_string($asn) && preg_match('/^AS?\d+$/i', $asn)) ? 'AS' . preg_replace('/\D/', '', (string) $asn) : '',
            'asn_org' => self::clip(self::printable((string) ($enrichment['network']['asn_org'] ?? '')), 100),
            'outcome' => in_array($outcome, self::OUTCOMES, true) ? $outcome : '',
            'reason' => self::clip(self::printable($reason), 255),
        ];
    }

    /** Control characters removed; stored as text, shown with textContent. */
    private static function printable(string $text): string
    {
        return trim((string) preg_replace('/[\x00-\x1F\x7F]/', '', $text));
    }

    private static function clip(string $text, int $max): string
    {
        if (strlen($text) <= $max) {
            return $text;
        }
        return function_exists('mb_strcut') ? mb_strcut($text, 0, $max, 'UTF-8') : substr($text, 0, $max);
    }

    /** @param array<string,string> $row */
    public static function insert(array $row): void
    {
        if ($row['outcome'] === '' || !self::ready()) {
            return;
        }
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Plugin-owned feed table; the write must persist.
        $wpdb->insert(self::table(), $row);
        $id = (int) $wpdb->insert_id;
        // Trim now and then, not on every row.
        if ($id > 0 && $id % 50 === 0) {
            self::prune($id);
        }
    }

    /** Keep the newest MAX_ROWS rows from the last RETENTION_DAYS days. */
    public static function prune(int $newest_id = 0): void
    {
        if (!self::ready()) {
            return;
        }
        global $wpdb;
        $table = esc_sql(self::table());
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table identifier comes only from the trusted WordPress prefix; values are prepared.
        $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE id <= %d OR created_at < %s", max(0, $newest_id - self::MAX_ROWS), gmdate('Y-m-d H:i:s', time() - self::RETENTION_DAYS * 86400)));
    }

    /**
     * Rows newer than $after_id, newest first.
     *
     * @return array<int,array<string,mixed>>
     */
    public static function since(int $after_id, string $outcome = '', int $limit = 100): array
    {
        if (!self::ready()) {
            return [];
        }
        global $wpdb;
        $table = esc_sql(self::table());
        $limit = max(1, min(self::MAX_ROWS, $limit));
        if (in_array($outcome, self::OUTCOMES, true)) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Live view must read current rows; identifier from the trusted prefix, values prepared.
            $rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$table} WHERE id > %d AND outcome = %s ORDER BY id DESC LIMIT %d", $after_id, $outcome, $limit), ARRAY_A);
        } else {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- As above.
            $rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$table} WHERE id > %d ORDER BY id DESC LIMIT %d", $after_id, $limit), ARRAY_A);
        }
        return is_array($rows) ? $rows : [];
    }

    private static function ready(): bool
    {
        return version_compare((string) get_option('webdecoy_db_version', '0'), self::SINCE_DB_VERSION, '>=');
    }
}
