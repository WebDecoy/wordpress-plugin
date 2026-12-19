<?php
/**
 * Live traffic page: the newest requests WebDecoy acted on.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

$webdecoy_live_options = get_option('webdecoy_options', []);
$webdecoy_live_enabled = is_array($webdecoy_live_options) && !empty($webdecoy_live_options['live_traffic']);
?>
<div class="wrap webdecoy-live">
    <h1><?php esc_html_e('Live Traffic', 'webdecoy'); ?></h1>
    <p class="description"><?php esc_html_e('Requests WebDecoy blocked, challenged or throttled, newest first, and in monitor mode the ones it would have blocked. Other visitors are never recorded. The last 500 requests from the past 7 days are kept; the address, page path (never the query string) and browser name come from the request itself.', 'webdecoy'); ?></p>

    <?php if (!$webdecoy_live_enabled) : ?>
        <div class="notice notice-info inline"><p>
            <?php esc_html_e('Live traffic is turned off.', 'webdecoy'); ?>
            <a href="<?php echo esc_url(admin_url('admin.php?page=webdecoy#tab-blocking')); ?>"><?php esc_html_e('Turn it on under Settings > Blocking.', 'webdecoy'); ?></a>
        </p></div>
    <?php else : ?>
        <div class="webdecoy-live-controls" style="display:flex;gap:12px;align-items:center;margin:12px 0">
            <label for="webdecoy-live-outcome"><?php esc_html_e('Show', 'webdecoy'); ?></label>
            <select id="webdecoy-live-outcome">
                <option value=""><?php esc_html_e('Everything', 'webdecoy'); ?></option>
                <option value="blocked"><?php esc_html_e('Blocked', 'webdecoy'); ?></option>
                <option value="challenged"><?php esc_html_e('Challenged', 'webdecoy'); ?></option>
                <option value="throttled"><?php esc_html_e('Throttled', 'webdecoy'); ?></option>
                <option value="withheld"><?php esc_html_e('Would block (monitor mode)', 'webdecoy'); ?></option>
            </select>
            <button type="button" class="button" id="webdecoy-live-pause" aria-pressed="false"><?php esc_html_e('Pause', 'webdecoy'); ?></button>
            <span id="webdecoy-live-status" class="description" aria-live="polite"></span>
        </div>
        <table class="widefat striped" id="webdecoy-live-table">
            <thead>
                <tr>
                    <th scope="col"><?php esc_html_e('When', 'webdecoy'); ?></th>
                    <th scope="col"><?php esc_html_e('Address', 'webdecoy'); ?></th>
                    <th scope="col"><?php esc_html_e('Country', 'webdecoy'); ?></th>
                    <th scope="col"><?php esc_html_e('Network', 'webdecoy'); ?></th>
                    <th scope="col"><?php esc_html_e('Request', 'webdecoy'); ?></th>
                    <th scope="col"><?php esc_html_e('Browser', 'webdecoy'); ?></th>
                    <th scope="col"><?php esc_html_e('Verdict', 'webdecoy'); ?></th>
                    <th scope="col"><?php esc_html_e('Reason', 'webdecoy'); ?></th>
                </tr>
            </thead>
            <tbody></tbody>
        </table>
        <p class="description"><?php esc_html_e('Country comes from Cloudflare when the site is set as behind Cloudflare, or from WebDecoy Cloud when connected; network names need WebDecoy Cloud.', 'webdecoy'); ?></p>
    <?php endif; ?>
</div>
