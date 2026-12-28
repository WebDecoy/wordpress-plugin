<?php
/**
 * WebDecoy Block Page Template
 *
 * This page is shown to visitors who have been blocked.
 * It can be customized by copying to your theme directory.
 *
 * @package WebDecoy
 */

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- This template is included by block_request(). Its variables stay in that method.

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

// This response is specific to a visitor and must never enter a shared cache.
nocache_headers();
$wd_display_ip = filter_var($visitor_ip ?? '', FILTER_VALIDATE_IP) ?: '';
if ($wd_display_ip === '') {
    // phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.UserControlledHeaders, WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___SERVER__REMOTE_ADDR__ -- FILTER_VALIDATE_IP rejects invalid direct-peer addresses before canonicalization/comparison/display; never trust forwarded headers here. Address is validated with FILTER_VALIDATE_IP; used only for proxy safety checks or an explicitly no-cache block response.
    $wd_display_ip = filter_var(wp_unslash($_SERVER['REMOTE_ADDR'] ?? ''), FILTER_VALIDATE_IP) ?: '';
}

// Get options
$options = get_option('webdecoy_options', []);
// Saved setting key is 'block_page_message' (fall back to legacy 'block_message').
$custom_message = $options['block_page_message'] ?? ($options['block_message'] ?? '');
// The Reference ID saved with this block, set by block_request(). None for a
// block saved before Reference IDs existed: show nothing rather than an ID
// that leads nowhere.
$wd_reference_id = isset($reference_id) && WebDecoy_Block_Reference::is_valid($reference_id) ? $reference_id : '';
// Only the address the owner entered for this link, never the admin email.
$contact_email = WebDecoy_Block_Reference::contact_email($options);
$wd_contact_href = $contact_email !== ''
    ? WebDecoy_Block_Reference::mailto($contact_email, $wd_reference_id, wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES))
    : '';

// Get block reason if available
$block_reason = isset($block_info['reason']) ? $block_info['reason'] : '';
$expires_at = isset($block_info['expires_at']) ? $block_info['expires_at'] : null;

// This is a standalone interstitial served before the theme renders (the
// request exits after this template), so the wp_enqueue_scripts hook never
// fires here. The stylesheet is still registered through the WordPress
// dependency API and printed with wp_print_styles() below.
wp_register_style(
    'webdecoy-block',
    WEBDECOY_PLUGIN_URL . 'public/css/webdecoy-block.css',
    [],
    WEBDECOY_VERSION
);
?>
<!DOCTYPE html>
<html <?php language_attributes(); ?>>
<head>
    <meta charset="<?php bloginfo('charset'); ?>">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title><?php esc_html_e('Access Denied', 'webdecoy'); ?> - <?php bloginfo('name'); ?></title>
    <?php wp_print_styles(['webdecoy-block']); ?>
</head>
<body>
    <div class="block-container">
        <div class="block-icon">
            <svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
                <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zM4 12c0-4.42 3.58-8 8-8 1.85 0 3.55.63 4.9 1.69L5.69 16.9C4.63 15.55 4 13.85 4 12zm8 8c-1.85 0-3.55-.63-4.9-1.69L18.31 7.1C19.37 8.45 20 10.15 20 12c0 4.42-3.58 8-8 8z"/>
            </svg>
        </div>

        <h1><?php esc_html_e('Access Denied', 'webdecoy'); ?></h1>

        <p class="block-message">
            <?php if ($custom_message) : ?>
                <?php echo wp_kses_post($custom_message); ?>
            <?php else : ?>
                <?php esc_html_e('Your access to this website has been temporarily restricted due to suspicious activity detected from your connection.', 'webdecoy'); ?>
            <?php endif; ?>
        </p>

        <div class="block-details">
            <dl>
                <dt><?php esc_html_e('Your IP:', 'webdecoy'); ?></dt>
                <dd><?php echo esc_html($wd_display_ip); ?></dd>
            </dl>
            <?php if ($expires_at) : ?>
            <dl>
                <dt><?php esc_html_e('Block expires:', 'webdecoy'); ?></dt>
                <dd><?php echo esc_html(date_i18n(get_option('date_format') . ' ' . get_option('time_format'), strtotime($expires_at))); ?></dd>
            </dl>
            <?php endif; ?>
        </div>

        <?php if ($wd_contact_href !== '') : ?>
        <div class="contact-section">
            <p><?php esc_html_e('If you believe this is a mistake, please contact us:', 'webdecoy'); ?></p>
            <a href="<?php echo esc_url($wd_contact_href, ['mailto']); ?>" class="contact-link">
                <?php esc_html_e('Contact Support', 'webdecoy'); ?>
            </a>
        </div>
        <?php endif; ?>

        <?php if ($wd_reference_id !== '') : ?>
        <p class="reference-id">
            <?php esc_html_e('Reference ID:', 'webdecoy'); ?>
            <code><?php echo esc_html($wd_reference_id); ?></code>
        </p>
        <?php endif; ?>
    </div>
</body>
</html>
