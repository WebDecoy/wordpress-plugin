<?php
/**
 * Firewall settings: which pattern groups of WebDecoy\Rules\FirewallRule apply.
 *
 * The option stores the groups the owner switched off, so a group added in a
 * later release is on without anyone saving the settings again.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

final class WebDecoy_Firewall_Settings
{
    /** Translated name of a group, for the settings page. */
    public static function label(string $group): string
    {
        $labels = [
            'secret_files' => __('Secret and credential files (.env, .git, .aws, SSH keys)', 'webdecoy'),
            'backups_and_logs' => __('Configuration backups, database dumps and logs (wp-config.php copies, .sql files, debug.log)', 'webdecoy'),
            'info_disclosure' => __('Server information pages (phpinfo, server-status)', 'webdecoy'),
            'exploit_paths' => __('Web shells and exploit endpoints (PHP in uploads, phpunit, framework debug pages)', 'webdecoy'),
            'path_traversal' => __('Path traversal, file inclusion and requests for cloud metadata (../, /etc/passwd, php://, 169.254.169.254)', 'webdecoy'),
            'sql_injection' => __('SQL injection in the query string', 'webdecoy'),
            'script_injection' => __('Script and command injection in the query string', 'webdecoy'),
        ];
        return $labels[$group] ?? $group;
    }

    /** @return string[] Every group key. */
    public static function all(): array
    {
        return array_keys(\WebDecoy\Rules\FirewallRule::GROUPS);
    }

    /**
     * Known group keys from a stored list, unknown entries dropped.
     *
     * @param mixed $groups
     * @return string[]
     */
    public static function clean($groups): array
    {
        if (!is_array($groups)) {
            return [];
        }
        return array_values(array_intersect(self::all(), array_map('strval', $groups)));
    }

    /**
     * @param mixed $disabled Stored exceptions.
     * @return string[] Groups to apply.
     */
    public static function active_groups($disabled): array
    {
        return array_values(array_diff(self::all(), self::clean($disabled)));
    }

    /**
     * @param mixed $enabled Groups the settings form left checked.
     * @return string[] Groups to store as switched off.
     */
    public static function disabled_from_enabled($enabled): array
    {
        return array_values(array_diff(self::all(), self::clean($enabled)));
    }
}
