<?php
/**
 * Allowlisted browser observations sent by the AJAX relay.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

require_once __DIR__ . '/class-webdecoy-input-timing.php';

final class WebDecoy_Browser_Report
{
    private const FLAGS = [
        'webdriver', 'headless', 'honeypot', 'no_language', 'no_user_agent',
        'puppeteer', 'playwright', 'selenium', 'nightmare', 'phantom', 'watir',
        'chromedp', 'cypress', 'protractor', 'jsdom', 'testcafe', 'casperjs', 'zombie',
        'no_chrome_object', 'invalid_chrome_app', 'non_chrome_stack_trace',
        'invalid_performance_memory', 'missing_performance_memory', 'modified_permissions_api',
        'chrome_devtools_protocol', 'empty_languages_array', 'modified_plugins_array',
        'permission_notification_mismatch', 'notification_permission_inconsistent', 'permissions_api_failed',
        'iframe_no_chrome', 'iframe_empty_chrome', 'iframe_webdriver_mismatch', 'iframe_plugins_mismatch',
        'dom_timing_too_fast', 'canvas_timing_too_fast', 'timing_precision_suspicious',
        'lie:Function.prototype.toString', 'lie:navigator.webdriver getter',
        'lie:navigator.permissions.query', 'lie:Notification.requestPermission',
        'lie:HTMLCanvasElement.toDataURL', 'lie:WebGLRenderingContext.getParameter',
        'lie:mediaDevices.enumerateDevices',
        'behavior_no_interaction_5s', 'behavior_instant_interaction',
        'behavior_clicks_without_mouse_movement', 'behavior_robotic_mouse_movement', 'behavior_rapid_clicking',
        'behavior_robotic_scrolling', 'behavior_instant_page_load', 'behavior_suspicious_direct_navigation',
    ];

    private const AI_BOTS = [
        'GPTBot', 'ClaudeBot', 'PerplexityBot', 'CCBot', 'OAI-SearchBot', 'anthropic-ai',
        'Googlebot', 'Bingbot', 'Slurp', 'DuckDuckBot', 'Baiduspider', 'YandexBot',
        'AppleBot', 'Facebookexternalhit', 'Twitterbot', 'LinkedInBot', 'WhatsApp',
        'Slack', 'Telegram', 'Semrush', 'Ahrefs', 'MJ12bot', 'Scrapy', 'Curl', 'Wget', 'Python-Requests',
    ];

    /** Normalize the cloud report after the plugin has made its local decision. */
    public static function build(array $detection, string $user_agent): array
    {
        $flags = is_array($detection['f'] ?? null) ? array_slice($detection['f'], 0, 64) : [];
        $fingerprint = is_array($detection['fp'] ?? null) ? $detection['fp'] : [];
        $behavior = is_array($detection['behavior'] ?? null) ? $detection['behavior'] : [];
        $behavior['maxTouchPoints'] = $fingerprint['maxTouchPoints'] ?? null;
        $report = [
            'source' => 'wordpress_browser',
            'v' => 1,
            's' => max(0, min(100, is_numeric($detection['s'] ?? null) ? (int) $detection['s'] : 0)),
            'f' => array_values(array_filter(self::FLAGS, static function (string $flag) use ($flags): bool {
                return in_array($flag, $flags, true);
            })),
            'url' => self::page_url($detection['url'] ?? null),
            'ref' => self::page_url($detection['ref'] ?? null),
            'ts' => time() * 1000,
        ];
        if (in_array($detection['ai'] ?? null, self::AI_BOTS, true)) {
            $report['ai'] = $detection['ai'];
        }
        // Convert cached scanners' field value and current scanners' marker
        // to the same fixed marker without forwarding what was entered.
        if (is_string($detection['hp'] ?? null) && $detection['hp'] !== '') {
            $report['hp'] = 'filled';
        }
        $metrics = self::bounded_numbers($behavior, [
            'timeOnPage' => 86400000, 'timeToFirstInteraction' => 86400000,
            'mouseMovements' => 100000, 'straightLineRatio' => 1,
            'clicks' => 100000, 'scrollEvents' => 50, 'keyPresses' => 100000, 'maxTouchPoints' => 32,
        ]);
        if ($metrics) {
            $report['behavior'] = $metrics;
        }
        $fp = self::bounded_numbers($fingerprint, [
            'hardwareConcurrency' => 1024, 'deviceMemory' => 1024, 'maxTouchPoints' => 32,
        ]);
        foreach (['language', 'timezone', 'platform', 'vendor', 'webGL'] as $key) {
            $value = $fingerprint[$key] ?? null;
            if (is_string($value) && preg_match('~^[a-zA-Z0-9_./+() -]{0,96}$~D', $value)) {
                $fp[$key] = $value;
            }
        }
        foreach (['canvas', 'cookieEnabled', 'localStorage', 'sessionStorage', 'indexedDB', 'openDatabase'] as $key) {
            if (is_bool($fingerprint[$key] ?? null)) {
                $fp[$key] = $fingerprint[$key];
            }
        }
        $screen = $fingerprint['screenResolution'] ?? null;
        foreach (['width', 'height', 'colorDepth', 'pixelDepth'] as $key) {
            if (is_array($screen) && is_int($screen[$key] ?? null) && $screen[$key] >= 0 && $screen[$key] <= 32768) {
                $fp['screenResolution'][$key] = $screen[$key];
            }
        }
        foreach (['languages' => '~^[A-Za-z0-9-]{1,35}$~D', 'plugins' => '~^[a-zA-Z0-9_.() -]{1,64}$~D'] as $key => $pattern) {
            if (!is_array($fingerprint[$key] ?? null)) {
                continue;
            }
            $fp[$key] = array_values(array_filter(array_slice($fingerprint[$key], 0, 16), static function ($value) use ($pattern): bool {
                return is_string($value) && preg_match($pattern, $value);
            }));
        }
        if (in_array($fingerprint['doNotTrack'] ?? null, ['0', '1', 'unspecified'], true)) {
            $fp['doNotTrack'] = $fingerprint['doNotTrack'];
        }
        $webrtc_ip = $fingerprint['webrtcIP'] ?? null;
        if (is_string($webrtc_ip) && filter_var($webrtc_ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            $fp['webrtcIP'] = $webrtc_ip;
        }
        if ($user_agent !== '') {
            $fp['userAgent'] = $user_agent;
            $report['ua'] = $user_agent;
        }
        if ($fp) {
            $report['fp'] = $fp;
        }
        if (array_key_exists('input_evidence', $detection)) {
            $input_evidence = self::input_evidence($detection['input_evidence']);
            if ($input_evidence !== []) {
                $report['input_evidence'] = $input_evidence;
            }
        }
        return $report;
    }

    /** Whether a caller supplied a structurally valid bounded action sample. */
    public static function has_action_windows(array $detection): bool
    {
        $evidence = self::input_evidence($detection['input_evidence'] ?? null);
        return isset($evidence['behavioral']['actionWindows']);
    }

    /** Whether the relay should forward without local logging or enforcement. */
    public static function is_handoff_observation(array $detection): bool
    {
        return ($detection['s'] ?? null) === 0
            && ($detection['f'] ?? null) === []
            && self::has_action_windows($detection);
    }

    /** Whether a scoreless browser report contains only descriptive evidence. */
    public static function is_observation_only(array $detection): bool
    {
        if (($detection['s'] ?? null) !== 0 || ($detection['f'] ?? null) !== []) {
            return false;
        }
        if (self::has_action_windows($detection)) {
            return true;
        }
        $value = $detection['input_evidence'] ?? null;
        if (!WebDecoy_Input_Timing::has_summary($value)) {
            return false;
        }
        $normalized = WebDecoy_Input_Timing::normalize($value);
        return ($normalized['behavioral']['inputForensics']['keyTiming']['keydowns'] ?? 0) > 0;
    }

    /** @return array<string,array<string,array<string,mixed>>> */
    private static function input_evidence($value): array
    {
        $normalized = WebDecoy_Input_Timing::has_summary($value)
            ? WebDecoy_Input_Timing::normalize($value)
            : [];
        if (!is_array($value) || !is_array($value['behavioral'] ?? null)) {
            return $normalized;
        }
        $sample = $value['behavioral']['actionWindows'] ?? null;
        if (!is_array($sample)
            || ($sample['version'] ?? null) !== 1
            || ($sample['quantumMs'] ?? null) !== 250
            || ($sample['maxWindows'] ?? null) !== 48
            || !is_bool($sample['truncated'] ?? null)
            || !is_array($sample['windows'] ?? null)
            || count($sample['windows']) > 48) {
            return $normalized;
        }

        $kinds = ['click', 'key', 'scroll', 'touch'];
        $families = ['pointer_path', 'pointer_provenance', 'typing_cadence', 'scroll_behavior', 'touch_provenance'];
        $windows = [];
        foreach ($sample['windows'] as $window) {
            if (!is_array($window)
                || !is_int($window['t'] ?? null) || $window['t'] < 0 || $window['t'] > 65535
                || !in_array($window['kind'] ?? null, $kinds, true)
                || !is_int($window['events'] ?? null) || $window['events'] < 0 || $window['events'] > 255) {
                return $normalized;
            }
            $human = self::evidence_families($window['humanEvidenceFamilies'] ?? null, $families);
            $agent = self::evidence_families($window['agentEvidenceFamilies'] ?? null, $families);
            if ($human === null || $agent === null) {
                return $normalized;
            }
            $windows[] = [
                't' => $window['t'],
                'kind' => $window['kind'],
                'events' => $window['events'],
                'humanEvidenceFamilies' => $human,
                'agentEvidenceFamilies' => $agent,
            ];
        }
        if ($windows === []) {
            return $normalized;
        }

        $bounded = [
            'version' => 1,
            'quantumMs' => 250,
            'maxWindows' => 48,
            'truncated' => $sample['truncated'],
            'windows' => $windows,
        ];
        while (strlen((string) wp_json_encode($bounded)) > 8192 && $bounded['windows'] !== []) {
            array_pop($bounded['windows']);
            $bounded['truncated'] = true;
        }
        if ($bounded['windows'] === []) {
            return $normalized;
        }
        $normalized['behavioral']['actionWindows'] = $bounded;
        return $normalized;
    }

    /** @return array<int,string>|null */
    private static function evidence_families($values, array $allowlist): ?array
    {
        if (!is_array($values) || count($values) > 4) {
            return null;
        }
        $result = [];
        foreach ($values as $value) {
            if (!is_string($value) || !in_array($value, $allowlist, true)) {
                return null;
            }
            if (!in_array($value, $result, true)) {
                $result[] = $value;
            }
        }
        sort($result);
        return $result;
    }

    /** @return array<string,int|float> */
    private static function bounded_numbers(array $data, array $limits): array
    {
        $bounded = [];
        foreach ($limits as $key => $maximum) {
            $value = $data[$key] ?? null;
            if ((is_int($value) || is_float($value)) && $value >= 0 && $value <= $maximum) {
                $bounded[$key] = $value;
            }
        }
        return $bounded;
    }

    private static function page_url($value): string
    {
        if (!is_string($value) || strlen($value) > 4096) {
            return '';
        }
        $parts = wp_parse_url($value);
        if (!is_array($parts) || !in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true) || empty($parts['host'])) {
            return '';
        }
        return strtolower($parts['scheme']) . '://' . $parts['host']
            . (isset($parts['port']) ? ':' . $parts['port'] : '')
            . ($parts['path'] ?? '/');
    }
}
