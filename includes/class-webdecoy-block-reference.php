<?php
/**
 * Block Reference IDs and the block page contact link.
 *
 * A Reference ID is a random value saved on the block row when an address is
 * blocked, and shown on the block page. A visitor who sends it to the site
 * owner gives them something to search for under WebDecoy > Blocked IPs.
 * It is never derived from the visitor's address or the date.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

final class WebDecoy_Block_Reference
{
    /** Schema version that added the reference_id column. */
    public const SINCE_DB_VERSION = '2.21.3';

    public const COLUMN = 'reference_id';

    /** 16 hex digits: 64 random bits. */
    private const PATTERN = '/^[0-9A-F]{16}$/';

    /** Longest search input looked at; anything longer is refused unread. */
    public const MAX_SEARCH_LENGTH = 64;

    /** A new random Reference ID. */
    public static function generate(): string
    {
        return strtoupper(bin2hex(random_bytes(8)));
    }

    /** Whether a value has the exact form of a Reference ID. */
    public static function is_valid($value): bool
    {
        return is_string($value) && preg_match(self::PATTERN, $value) === 1;
    }

    /**
     * A Reference ID from what an owner typed into the search box, or '' when
     * it cannot be one. Spaces and dashes are dropped and case is ignored, so a
     * copied ID still matches.
     *
     * @param mixed $raw
     */
    public static function normalize_search($raw): string
    {
        if (!is_string($raw) || $raw === '' || strlen($raw) > self::MAX_SEARCH_LENGTH) {
            return '';
        }
        $ref = strtoupper((string) preg_replace('/[\s-]+/', '', $raw));
        return self::is_valid($ref) ? $ref : '';
    }

    /** True once the upgrade has added the column, so reads and writes may use it. */
    public static function available(): bool
    {
        return version_compare((string) get_option('webdecoy_db_version', '0'), self::SINCE_DB_VERSION, '>=');
    }

    /**
     * Add the reference_id column and its index to the block table when it is
     * missing. Safe to run any number of times. Returns whether the column
     * exists afterwards.
     *
     * @param wpdb $db
     */
    public static function install_column($db): bool
    {
        $table = $db->prefix . 'webdecoy_blocked_ips';
        if (self::has_column($db, $table)) {
            return true;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Additive upgrade of a plugin-owned table; the name comes from $wpdb->prefix and the column is checked first.
        $db->query("ALTER TABLE {$table} ADD COLUMN reference_id VARCHAR(20) DEFAULT NULL, ADD KEY reference_id (reference_id)");
        // Another request may have added it at the same moment; look again.
        return self::has_column($db, $table);
    }

    /** @param wpdb $db */
    private static function has_column($db, string $table): bool
    {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Lifecycle schema check on a plugin-owned table; must see the live schema.
        $found = $db->get_var($db->prepare("SHOW COLUMNS FROM {$table} LIKE %s", self::COLUMN));
        return $found === self::COLUMN;
    }

    /**
     * The contact address to save, or '' when it is not a valid email. It
     * must be valid as typed: sanitize_email() alone would quietly turn a typo
     * into some other address and publish that.
     *
     * @param mixed $input
     */
    public static function sanitize_contact_email($input): string
    {
        $email = is_string($input) ? trim($input) : '';
        if ($email === '' || strlen($email) > 254) {
            return '';
        }
        return (is_email($email) && sanitize_email($email) === $email) ? $email : '';
    }

    /**
     * The address for the block page contact link, or '' for no link. Only
     * the address the owner entered for this, when the switch is on and the
     * address is valid. Never the site's admin email.
     *
     * @param mixed $options Plugin options
     */
    public static function contact_email($options): string
    {
        if (!is_array($options) || empty($options['show_contact_on_block'])) {
            return '';
        }
        $email = isset($options['contact_email']) && is_string($options['contact_email']) ? trim($options['contact_email']) : '';
        return ($email !== '' && is_email($email)) ? $email : '';
    }

    /**
     * The contact link: mailto with the Reference ID, when there is one, in
     * the subject. The local part and subject are percent-encoded (RFC 6068),
     * so characters such as ? & % # in either cannot change the link.
     */
    public static function mailto(string $email, string $reference_id, string $site_name): string
    {
        $at = strrpos($email, '@');
        if ($at === false) {
            return '';
        }
        $address = rawurlencode(substr($email, 0, $at)) . '@' . substr($email, $at + 1);
        $subject = self::is_valid($reference_id)
            /* translators: 1: site name, 2: Reference ID shown on the block page */
            ? sprintf(__('Blocked on %1$s, Reference ID %2$s', 'webdecoy'), $site_name, $reference_id)
            /* translators: %s: site name */
            : sprintf(__('Blocked on %s', 'webdecoy'), $site_name);
        return 'mailto:' . $address . '?subject=' . rawurlencode($subject);
    }

    /**
     * Rows for the early gate's Reference ID file: block address or range =>
     * Reference ID, for rows that have one.
     *
     * @param array<int,array<string,mixed>> $blocks Active block rows
     * @return array<string,string>
     */
    public static function refs_from_blocks(array $blocks): array
    {
        $refs = [];
        foreach ($blocks as $row) {
            $ip = strtolower(trim((string) ($row['ip_address'] ?? '')));
            $ref = $row[self::COLUMN] ?? '';
            if ($ip !== '' && self::is_valid($ref)) {
                $refs[$ip] = $ref;
            }
        }
        return $refs;
    }
}
