<?php
/**
 * Hourly check-in with WebDecoy Cloud: "installed, key works, running this
 * version". Nothing about visitors or requests.
 *
 * A correct install on a quiet site sends no detections, so without this it
 * looked the same as a broken one in the dashboard, and nobody could tell which
 * plugin version a site ran. Sent only when an API key is set, and skipped
 * while WebDecoy is asking clients to back off.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

require_once __DIR__ . '/class-webdecoy-http.php';

class WebDecoy_Checkin
{
    public const CRON_HOOK = 'webdecoy_checkin';

    private const ENDPOINT = 'https://in.webdecoy.com/api/v1/sdk/checkin';

    /**
     * Schedule the hourly check-in when an API key is set; remove it when the
     * key is gone, so a disconnected site stops calling.
     */
    public static function register(string $apiKey): void
    {
        if ($apiKey === '') {
            if (function_exists('wp_next_scheduled') && wp_next_scheduled(self::CRON_HOOK)) {
                wp_clear_scheduled_hook(self::CRON_HOOK);
            }
            return;
        }
        add_action(self::CRON_HOOK, static function () use ($apiKey): void {
            self::send($apiKey);
        });
        if (function_exists('wp_next_scheduled') && !wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + 60, 'hourly', self::CRON_HOOK);
        }
    }

    /**
     * What a check-in says. Every field is reduced to the characters the
     * endpoint accepts, so a host with an unusual PHP version string still
     * checks in instead of being refused.
     *
     * @return array{source:string,version:string,runtime:string}
     */
    public static function payload(string $pluginVersion, string $wpVersion, string $phpVersion): array
    {
        $version = substr((string) preg_replace('/[^0-9A-Za-z.+-]/', '', $pluginVersion), 0, 32);
        $runtime = 'wordpress ' . $wpVersion . '; php ' . $phpVersion;
        $runtime = substr((string) preg_replace('/[^0-9A-Za-z .;:+_-]/', '', $runtime), 0, 64);
        return [
            'source'  => 'wordpress_plugin',
            'version' => $version !== '' ? $version : 'unknown',
            'runtime' => $runtime,
        ];
    }

    /** Send one check-in. Failures are ignored: the next hour tries again. */
    public static function send(string $apiKey): void
    {
        if ($apiKey === '' || !function_exists('wp_remote_post')) {
            return;
        }
        if (class_exists('WebDecoy_Detection_Sender') && WebDecoy_Detection_Sender::backing_off()) {
            return;
        }
        $wp = function_exists('get_bloginfo') ? (string) get_bloginfo('version') : '';
        $body = self::payload(defined('WEBDECOY_VERSION') ? WEBDECOY_VERSION : '', $wp, PHP_VERSION);
        WebDecoy_HTTP::post(self::ENDPOINT, [
            // phpcs:ignore WordPressVIPMinimum.Performance.RemoteRequestTimeout.timeout_timeout -- WebDecoy_HTTP caps this to 3 seconds on VIP; retains the non-VIP caller budget.
            'timeout'  => 5,
            'blocking' => false,
            'headers'  => [
                'Content-Type'  => 'application/json',
                'Authorization' => 'Bearer ' . $apiKey,
            ],
            'body'     => (string) wp_json_encode($body),
        ]);
    }
}
