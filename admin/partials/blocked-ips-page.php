<?php
/**
 * WebDecoy Blocked IPs Page
 *
 * @package WebDecoy
 */

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- This partial is included by blocked_ips_page(). Its variables stay in that method.

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

// Capability check
if (!current_user_can('manage_options')) {
    wp_die(esc_html__('You do not have sufficient permissions to access this page.', 'webdecoy'));
}

$blocker = new WebDecoy_Blocker();

// Handle actions
if (isset($_POST['webdecoy_block_ip']) && isset($_POST['_wpnonce']) && wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['_wpnonce'])), 'webdecoy_block_ip') && current_user_can('manage_options')) {
    // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated -- presence check only; the value is validated below after nonce and capability checks
    $ip = sanitize_text_field(wp_unslash($_POST['ip_address']));
    $reason = sanitize_text_field(wp_unslash($_POST['reason'] ?? ''));
    $duration = intval($_POST['duration'] ?? 24);

    if (filter_var($ip, FILTER_VALIDATE_IP)) {
        // force: a human typed this address, so the safety guards do not apply.
        $blocker->block($ip, $reason, $duration > 0 ? $duration : null, true);
        echo '<div class="notice notice-success"><p>' . esc_html__('IP blocked successfully.', 'webdecoy') . '</p></div>';
    } else {
        echo '<div class="notice notice-error"><p>' . esc_html__('Invalid IP address.', 'webdecoy') . '</p></div>';
    }
}

if (isset($_GET['unblock']) && isset($_GET['_wpnonce']) && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['_wpnonce'])), 'webdecoy_unblock') && current_user_can('manage_options')) {
    $ip = sanitize_text_field(wp_unslash($_GET['unblock']));
    // Validate as a real IP before issuing the DELETE, mirroring the block path.
    if (filter_var($ip, FILTER_VALIDATE_IP)) {
        $blocker->unblock($ip);
        echo '<div class="notice notice-success"><p>' . esc_html__('IP unblocked successfully.', 'webdecoy') . '</p></div>';
    } else {
        echo '<div class="notice notice-error"><p>' . esc_html__('Invalid IP address.', 'webdecoy') . '</p></div>';
    }
}

// Reference ID search. Read-only, but nonce-checked like the other actions here.
$wd_ref_searched = false;
$wd_ref_input = '';
$wd_ref_block = null;
$wd_ref_error = '';
if (isset($_GET['wd_ref'])) {
    $wd_ref_searched = true;
    if (!isset($_GET['_wpnonce']) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['_wpnonce'])), 'webdecoy_find_reference') || !current_user_can('manage_options')) {
        $wd_ref_error = __('The search link has expired. Please search again.', 'webdecoy');
    } else {
        // Only the length is checked before normalizing; the value is then
        // reduced to the exact Reference ID form or refused.
        $wd_ref_raw = sanitize_text_field(wp_unslash($_GET['wd_ref']));
        $wd_ref_input = WebDecoy_Block_Reference::normalize_search($wd_ref_raw);
        if ($wd_ref_input === '') {
            $wd_ref_error = __('A Reference ID is 16 characters, using only the digits 0 to 9 and the letters A to F.', 'webdecoy');
        } else {
            $wd_ref_block = $blocker->find_by_reference($wd_ref_input);
        }
    }
}

// Get blocked IPs
$wd_current_page = isset($_GET['paged']) ? max(1, intval($_GET['paged'])) : 1;
$wd_per_page = 20;
$blocked_ips = $blocker->get_blocked_ips([
    'page' => $wd_current_page,
    'per_page' => $wd_per_page,
]);
$total = $blocker->get_blocked_count();
$total_pages = ceil($total / $wd_per_page);

$stats = $blocker->get_stats();
?>

<div class="wrap">
    <h1><?php esc_html_e('Blocked IPs', 'webdecoy'); ?></h1>

    <div class="webdecoy-blocked-stats">
        <div class="webdecoy-stat-box">
            <span class="value"><?php echo esc_html(number_format($stats['active'])); ?></span>
            <span class="label"><?php esc_html_e('Active Blocks', 'webdecoy'); ?></span>
        </div>
        <div class="webdecoy-stat-box">
            <span class="value"><?php echo esc_html(number_format($stats['permanent'])); ?></span>
            <span class="label"><?php esc_html_e('Permanent', 'webdecoy'); ?></span>
        </div>
        <div class="webdecoy-stat-box">
            <span class="value"><?php echo esc_html(number_format($stats['last_24h'])); ?></span>
            <span class="label"><?php esc_html_e('Last 24 Hours', 'webdecoy'); ?></span>
        </div>
    </div>

    <div class="webdecoy-reference-search">
        <h2><?php esc_html_e('Find a Reference ID', 'webdecoy'); ?></h2>
        <p class="description"><?php esc_html_e('Blocked visitors see a Reference ID on the block page. Enter it to see which block it belongs to and why.', 'webdecoy'); ?></p>
        <form method="get" action="<?php echo esc_url(admin_url('admin.php')); ?>" class="webdecoy-inline-form">
            <input type="hidden" name="page" value="webdecoy-blocked" />
            <?php wp_nonce_field('webdecoy_find_reference', '_wpnonce', false); ?>
            <label>
                <?php esc_html_e('Reference ID:', 'webdecoy'); ?>
                <input type="text" name="wd_ref" value="<?php echo esc_attr($wd_ref_input); ?>" maxlength="<?php echo esc_attr((string) WebDecoy_Block_Reference::MAX_SEARCH_LENGTH); ?>" spellcheck="false" autocomplete="off" required />
            </label>
            <button type="submit" class="button"><?php esc_html_e('Search', 'webdecoy'); ?></button>
        </form>

        <?php if ($wd_ref_searched && $wd_ref_error !== '') : ?>
            <div class="notice notice-error inline"><p><?php echo esc_html($wd_ref_error); ?></p></div>
        <?php elseif ($wd_ref_searched && $wd_ref_block === null) : ?>
            <div class="notice notice-warning inline"><p><?php esc_html_e('No block has this Reference ID. The block may have expired and been cleaned up, or been removed. Blocks saved before Reference IDs were added have none.', 'webdecoy'); ?></p></div>
        <?php elseif ($wd_ref_searched) : ?>
            <?php $wd_ref_expired = !empty($wd_ref_block['expires_at']) && strtotime($wd_ref_block['expires_at'] . ' UTC') <= time(); ?>
            <table class="widefat striped webdecoy-reference-result">
                <tbody>
                    <tr><th scope="row"><?php esc_html_e('Reference ID', 'webdecoy'); ?></th><td><code><?php echo esc_html($wd_ref_block['reference_id'] ?? ''); ?></code></td></tr>
                    <tr><th scope="row"><?php esc_html_e('IP Address', 'webdecoy'); ?></th><td><code><?php echo esc_html($wd_ref_block['ip_address'] ?? ''); ?></code></td></tr>
                    <tr><th scope="row"><?php esc_html_e('Why it was blocked', 'webdecoy'); ?></th><td><?php echo esc_html(($wd_ref_block['reason'] ?? '') !== '' ? $wd_ref_block['reason'] : '-'); ?></td></tr>
                    <tr><th scope="row"><?php esc_html_e('Blocked At', 'webdecoy'); ?></th><td><?php echo esc_html(date_i18n(get_option('date_format') . ' ' . get_option('time_format'), strtotime(get_date_from_gmt((string) ($wd_ref_block['blocked_at'] ?? ''))))); ?></td></tr>
                    <tr>
                        <th scope="row"><?php esc_html_e('Expires', 'webdecoy'); ?></th>
                        <td>
                            <?php if (empty($wd_ref_block['expires_at'])) : ?>
                                <em><?php esc_html_e('Never (permanent)', 'webdecoy'); ?></em>
                            <?php else : ?>
                                <?php echo esc_html(date_i18n(get_option('date_format') . ' ' . get_option('time_format'), strtotime(get_date_from_gmt((string) $wd_ref_block['expires_at'])))); ?>
                                <?php if ($wd_ref_expired) : ?>
                                    <em><?php esc_html_e('(expired)', 'webdecoy'); ?></em>
                                <?php endif; ?>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr><th scope="row"><?php esc_html_e('Blocked By', 'webdecoy'); ?></th><td><?php echo esc_html($wd_ref_block['created_by'] ?? 'system'); ?></td></tr>
                </tbody>
            </table>
            <?php if (!$wd_ref_expired && filter_var($wd_ref_block['ip_address'] ?? '', FILTER_VALIDATE_IP)) : ?>
            <p>
                <a href="<?php echo esc_url(wp_nonce_url(add_query_arg('unblock', $wd_ref_block['ip_address'] ?? '', admin_url('admin.php?page=webdecoy-blocked')), 'webdecoy_unblock')); ?>"
                   class="button"
                   onclick="return confirm('<?php esc_attr_e('Are you sure you want to unblock this IP?', 'webdecoy'); ?>')">
                    <?php esc_html_e('Unblock', 'webdecoy'); ?>
                </a>
            </p>
            <?php endif; ?>
        <?php endif; ?>
    </div>

    <div class="webdecoy-add-block">
        <h2><?php esc_html_e('Block an IP', 'webdecoy'); ?></h2>
        <form method="post" class="webdecoy-inline-form">
            <?php wp_nonce_field('webdecoy_block_ip'); ?>
            <input type="hidden" name="webdecoy_block_ip" value="1" />

            <label>
                <?php esc_html_e('IP Address:', 'webdecoy'); ?>
                <input type="text" name="ip_address" required placeholder="192.168.1.1" />
            </label>

            <label>
                <?php esc_html_e('Reason:', 'webdecoy'); ?>
                <input type="text" name="reason" placeholder="<?php esc_attr_e('Optional reason', 'webdecoy'); ?>" />
            </label>

            <label>
                <?php esc_html_e('Duration:', 'webdecoy'); ?>
                <select name="duration">
                    <option value="1"><?php esc_html_e('1 hour', 'webdecoy'); ?></option>
                    <option value="24" selected><?php esc_html_e('24 hours', 'webdecoy'); ?></option>
                    <option value="168"><?php esc_html_e('7 days', 'webdecoy'); ?></option>
                    <option value="720"><?php esc_html_e('30 days', 'webdecoy'); ?></option>
                    <option value="0"><?php esc_html_e('Permanent', 'webdecoy'); ?></option>
                </select>
            </label>

            <button type="submit" class="button button-primary">
                <?php esc_html_e('Block IP', 'webdecoy'); ?>
            </button>
        </form>
    </div>

    <?php if (empty($blocked_ips)) : ?>
        <p><?php esc_html_e('No blocked IPs.', 'webdecoy'); ?></p>
    <?php else : ?>
        <table class="wp-list-table widefat fixed striped">
            <thead>
                <tr>
                    <th><?php esc_html_e('IP Address', 'webdecoy'); ?></th>
                    <th><?php esc_html_e('Reason', 'webdecoy'); ?></th>
                    <th><?php esc_html_e('Reference ID', 'webdecoy'); ?></th>
                    <th><?php esc_html_e('Blocked At', 'webdecoy'); ?></th>
                    <th><?php esc_html_e('Expires', 'webdecoy'); ?></th>
                    <th><?php esc_html_e('Blocked By', 'webdecoy'); ?></th>
                    <th><?php esc_html_e('Actions', 'webdecoy'); ?></th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($blocked_ips as $block) : ?>
                <tr>
                    <td><code><?php echo esc_html($block['ip_address']); ?></code></td>
                    <td><?php echo esc_html($block['reason'] ?: '-'); ?></td>
                    <td>
                        <?php if (WebDecoy_Block_Reference::is_valid($block['reference_id'] ?? '')) : ?>
                            <code style="white-space: nowrap;"><?php echo esc_html($block['reference_id']); ?></code>
                        <?php else : ?>
                            -
                        <?php endif; ?>
                    </td>
                    <?php // blocked_at/expires_at are stored UTC; convert before formatting or the site shows UTC labelled as local. ?>
                    <td><?php echo esc_html(date_i18n(get_option('date_format') . ' ' . get_option('time_format'), strtotime(get_date_from_gmt($block['blocked_at'])))); ?></td>
                    <td>
                        <?php if ($block['expires_at']) : ?>
                            <?php echo esc_html(date_i18n(get_option('date_format') . ' ' . get_option('time_format'), strtotime(get_date_from_gmt($block['expires_at'])))); ?>
                        <?php else : ?>
                            <em><?php esc_html_e('Never (permanent)', 'webdecoy'); ?></em>
                        <?php endif; ?>
                    </td>
                    <td>
                        <?php if (($block['created_by'] ?? '') === 'webdecoy-network') : ?>
                            <span class="webdecoy-badge webdecoy-badge-network" title="<?php esc_attr_e('Auto-blocked from WebDecoy network threat intelligence', 'webdecoy'); ?>">
                                <?php esc_html_e('Network', 'webdecoy'); ?>
                            </span>
                        <?php else : ?>
                            <?php echo esc_html($block['created_by'] ?? 'system'); ?>
                        <?php endif; ?>
                    </td>
                    <td>
                        <a href="<?php echo esc_url(wp_nonce_url(add_query_arg('unblock', $block['ip_address']), 'webdecoy_unblock')); ?>"
                           class="button button-small"
                           onclick="return confirm('<?php esc_attr_e('Are you sure you want to unblock this IP?', 'webdecoy'); ?>')">
                            <?php esc_html_e('Unblock', 'webdecoy'); ?>
                        </a>
                    </td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>

        <?php if ($total_pages > 1) : ?>
        <div class="tablenav bottom">
            <div class="tablenav-pages">
                <?php
                // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- paginate_links returns safe HTML
                echo paginate_links([
                    'base' => add_query_arg('paged', '%#%'),
                    'format' => '',
                    'prev_text' => '&laquo;',
                    'next_text' => '&raquo;',
                    'total' => $total_pages,
                    'current' => $wd_current_page,
                ]);
                ?>
            </div>
        </div>
        <?php endif; ?>
    <?php endif; ?>
</div>

<!-- Styles are loaded via webdecoy-admin.css -->
