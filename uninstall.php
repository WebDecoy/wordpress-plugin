<?php
/**
 * WebDecoy Plugin Uninstall
 *
 * Fired when the plugin is uninstalled.
 * Cleans up all plugin data including database tables, options, and transients.
 *
 * @package WebDecoy
 */

// If uninstall not called from WordPress, exit
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

global $wpdb;

// Load the activator class if not already loaded
$webdecoy_activator_file = __DIR__ . '/includes/class-webdecoy-activator.php';
if (file_exists($webdecoy_activator_file)) {
    require_once $webdecoy_activator_file;

    // Use the uninstall method if available
    if (class_exists('WebDecoy_Activator') && method_exists('WebDecoy_Activator', 'uninstall')) {
        WebDecoy_Activator::uninstall();
    }
} else {
    // Fallback: manually clean up if activator not available

    // Drop custom tables
    $webdecoy_tables = [
        $wpdb->prefix . 'webdecoy_blocked_ips',
        $wpdb->prefix . 'webdecoy_detections',
        $wpdb->prefix . 'webdecoy_rate_limits',
        $wpdb->prefix . 'webdecoy_checkout_attempts',
        $wpdb->prefix . 'webdecoy_ai_referrals',
        $wpdb->prefix . 'webdecoy_request_counts',
        $wpdb->prefix . 'webdecoy_live_traffic',
        $wpdb->prefix . 'webdecoy_crawler_visits',
        $wpdb->prefix . 'webdecoy_ai_referral_days',
    ];

    foreach ($webdecoy_tables as $webdecoy_table) {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Table name is safe, built from $wpdb->prefix
        $wpdb->query("DROP TABLE IF EXISTS {$webdecoy_table}");
    }

    // Delete plugin options
    delete_option('webdecoy_options');
    delete_option('webdecoy_db_version');
    delete_option('webdecoy_request_counts_started_at');
    delete_option('webdecoy_api_status');
    delete_option('webdecoy_api_last_check');
    delete_option('webdecoy_api_last_error');
    delete_option('webdecoy_encryption_key');
    delete_option('webdecoy_entitlements');
    delete_option('webdecoy_cloud_policy');
    delete_option('webdecoy_actor_feed_cursor');
    delete_option('webdecoy_critical_moment_last');
    delete_option('webdecoy_cached_crawler_counts');
    delete_option('webdecoy_cache_bypass_state');
    delete_option('webdecoy_connect_invite');
    delete_option('webdecoy_review_ask');
    delete_option('webdecoy_review_first_seen');
    delete_transient('webdecoy_llms_txt');

    // Clear scheduled events
    wp_clear_scheduled_hook('webdecoy_cleanup_expired');
    wp_clear_scheduled_hook('webdecoy_sync_blocked_ips');
    wp_clear_scheduled_hook('webdecoy_sync_entitlements');
    wp_clear_scheduled_hook('webdecoy_sync_actor_feed');
    wp_clear_scheduled_hook('webdecoy_flush_ai_referrals');
    wp_clear_scheduled_hook('webdecoy_checkin');
}

// Delete all transients with webdecoy_ prefix

// Delete transients from options table
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Explicit uninstall cleanup of plugin-owned tables/transients; mutation cannot use a cached result.
$wpdb->query(
    $wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like('_transient_webdecoy_') . '%')
); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Explicit uninstall cleanup of plugin-owned tables/transients; mutation cannot use a cached result.
$wpdb->query(
    $wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like('_transient_timeout_webdecoy_') . '%')
); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery

// For multisite, clean up each site
if (is_multisite()) {
    $webdecoy_sites = get_sites(['fields' => 'ids']);

    foreach ($webdecoy_sites as $webdecoy_site_id) {
        switch_to_blog($webdecoy_site_id);

        // Drop tables for this site
        $webdecoy_tables = [
            $wpdb->prefix . 'webdecoy_blocked_ips',
            $wpdb->prefix . 'webdecoy_detections',
            $wpdb->prefix . 'webdecoy_rate_limits',
            $wpdb->prefix . 'webdecoy_checkout_attempts',
            $wpdb->prefix . 'webdecoy_ai_referrals',
            $wpdb->prefix . 'webdecoy_request_counts',
            $wpdb->prefix . 'webdecoy_live_traffic',
            $wpdb->prefix . 'webdecoy_crawler_visits',
            $wpdb->prefix . 'webdecoy_ai_referral_days',
        ];

        foreach ($webdecoy_tables as $webdecoy_table) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Table name is safe, built from $wpdb->prefix
            $wpdb->query("DROP TABLE IF EXISTS {$webdecoy_table}");
        }

        // Delete options for this site
        delete_option('webdecoy_options');
        delete_option('webdecoy_db_version');
        delete_option('webdecoy_request_counts_started_at');
        delete_option('webdecoy_api_status');
        delete_option('webdecoy_api_last_check');
        delete_option('webdecoy_api_last_error');
        delete_option('webdecoy_encryption_key');
        delete_option('webdecoy_entitlements');
        delete_option('webdecoy_actor_feed_cursor');
        delete_option('webdecoy_critical_moment_last');
        delete_option('webdecoy_cached_crawler_counts');
        delete_option('webdecoy_cache_bypass_state');
    delete_option('webdecoy_connect_invite');
    delete_option('webdecoy_review_ask');
    delete_option('webdecoy_review_first_seen');
    delete_transient('webdecoy_llms_txt');

        // Clear scheduled events for this site
        wp_clear_scheduled_hook('webdecoy_cleanup_expired');
        wp_clear_scheduled_hook('webdecoy_sync_blocked_ips');
        wp_clear_scheduled_hook('webdecoy_sync_entitlements');
        wp_clear_scheduled_hook('webdecoy_sync_actor_feed');
        wp_clear_scheduled_hook('webdecoy_flush_ai_referrals');
        wp_clear_scheduled_hook('webdecoy_checkin');

        // Delete transients for this site
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Explicit uninstall cleanup of plugin-owned tables/transients; mutation cannot use a cached result.
        $wpdb->query(
            $wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like('_transient_webdecoy_') . '%')
        ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Explicit uninstall cleanup of plugin-owned tables/transients; mutation cannot use a cached result.
        $wpdb->query(
            $wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like('_transient_timeout_webdecoy_') . '%')
        ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery

        restore_current_blog();
    }
}

// Two-factor login state. User meta is shared by every site in a network, so
// this runs once. The secrets are encrypted with the key deleted above.
foreach (['webdecoy_2fa_secret', 'webdecoy_2fa_pending', 'webdecoy_2fa_last_step', 'webdecoy_2fa_backup', 'webdecoy_2fa_since'] as $webdecoy_meta_key) {
    delete_metadata('user', 0, $webdecoy_meta_key, '', true);
}
