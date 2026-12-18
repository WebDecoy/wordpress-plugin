<?php
/**
 * Challenge fallback: a silent check first, a visible one only when it fails.
 *
 * The challenge page tries to clear a visitor without asking anything of them:
 * a proof-of-work puzzle solved in the background plus a look for automation
 * tells. Only when that fails does the visitor see a visible step, so a real
 * person who trips a strict rule gets a way through instead of a dead end.
 *
 * The visible step is FCaptcha when the owner has added an FCaptcha site key
 * and secret, otherwise the plugin's own checkbox. If FCaptcha cannot be
 * reached, the checkbox takes over, so an outage never locks visitors out.
 *
 * Tripwire challenges skip the silent step: a tripwire path is reachable only
 * from hidden links, so passing one must take a person.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

require_once __DIR__ . '/class-webdecoy-http.php';

final class WebDecoy_Challenge_Fallback
{
    public const DEFAULT_SERVER = 'https://fcaptcha.webdecoy.com';

    /** How long the checkbox stands in after FCaptcha failed to answer. */
    public const DOWN_TTL = 300;

    private const DOWN_TRANSIENT = 'webdecoy_fcaptcha_down';
    private const HEALTH_TRANSIENT = 'webdecoy_fcaptcha_health';

    /**
     * Why the silent check fails, or '' when it passes. Automation tells the
     * page collected: navigator.webdriver and patched native functions (the
     * same strong/weak split the behavioral scorer uses).
     *
     * @param array<string,mixed> $automation
     */
    public static function silent_failure(array $automation): string
    {
        if (!empty($automation['webdriver'])) {
            return 'webdriver';
        }
        $lies = isset($automation['lies']) && is_array($automation['lies']) ? $automation['lies'] : [];
        $strong = isset($lies['strong']) && is_array($lies['strong']) ? count($lies['strong']) : 0;
        if ($strong > 0) {
            return 'patched_natives';
        }
        if (empty($automation['ran'])) {
            // The collector never ran: a forged request, not a browser.
            return 'no_signals';
        }
        return '';
    }

    /**
     * Whether a visitor really interacted with the visible checkbox page: a
     * pointer, touch or key event before the click, and not instantly.
     *
     * @param array<string,mixed> $behavioral
     */
    public static function interacted(array $behavioral): bool
    {
        $tti = $behavioral['timeToInteraction'] ?? null;
        if (!is_int($tti) && !is_float($tti)) {
            return false;
        }
        return $tti >= 0 && (int) ($behavioral['sessionDuration'] ?? 0) >= 300;
    }

    /**
     * Which visible step the page shows: 'fcaptcha' or 'checkbox'.
     *
     * @param array<string,mixed> $options
     */
    public static function visible_step(array $options, bool $fcaptcha_down): string
    {
        return self::is_configured($options) && !$fcaptcha_down ? 'fcaptcha' : 'checkbox';
    }

    /** @param array<string,mixed> $options */
    public static function is_configured(array $options): bool
    {
        return trim((string) ($options['fcaptcha_site_key'] ?? '')) !== ''
            && trim((string) ($options['fcaptcha_secret'] ?? '')) !== '';
    }

    /**
     * The FCaptcha server: the hosted service unless the owner runs their own.
     * Only https, so the secret never travels in the clear.
     *
     * @param array<string,mixed> $options
     */
    public static function server(array $options): string
    {
        $url = trim((string) ($options['fcaptcha_server'] ?? ''));
        return self::valid_server($url) ? rtrim($url, '/') : self::DEFAULT_SERVER;
    }

    public static function valid_server(string $url): bool
    {
        return $url !== '' && preg_match('~^https://[^/\s?#]+(/[^\s?#]*)?$~i', $url) === 1;
    }

    public static function is_down(): bool
    {
        return get_transient(self::DOWN_TRANSIENT) !== false;
    }

    public static function mark_down(): void
    {
        set_transient(self::DOWN_TRANSIENT, 1, self::DOWN_TTL);
    }

    /**
     * Check a token with the FCaptcha server.
     *
     * @param array<string,mixed> $options
     * @return array{ok:bool,unreachable:bool,would_reject:bool,codes:string[]}
     */
    public static function verify(array $options, string $token, string $ip, string $expected_host): array
    {
        if ($token === '' || strlen($token) > 4096) {
            return ['ok' => false, 'unreachable' => false, 'would_reject' => false, 'codes' => ['missing-input-response']];
        }
        $response = WebDecoy_HTTP::post(self::server($options) . '/siteverify', [
            // phpcs:ignore WordPressVIPMinimum.Performance.RemoteRequestTimeout.timeout_timeout -- WebDecoy_HTTP caps this to 3 seconds on VIP; a visitor is waiting, so it stays short everywhere.
            'timeout' => 5,
            'redirection' => 0,
            'body' => [
                'secret' => (string) ($options['fcaptcha_secret'] ?? ''),
                'response' => $token,
                'remoteip' => $ip,
            ],
        ]);
        if (is_wp_error($response)) {
            return ['ok' => false, 'unreachable' => true, 'would_reject' => false, 'codes' => ['unreachable']];
        }
        $body = json_decode((string) wp_remote_retrieve_body($response), true);
        return self::interpret(
            (int) wp_remote_retrieve_response_code($response),
            is_array($body) ? $body : null,
            $expected_host
        );
    }

    /**
     * Read a siteverify answer. A server error or an answer that is not JSON
     * counts as unreachable (the checkbox takes over); a well-formed refusal
     * does not. An answer for another hostname is refused even when it says
     * success, so a token minted on a different site cannot be replayed here.
     *
     * In FCaptcha's observe mode a failed token still answers success with
     * would_reject set; that is the owner's choice in their FCaptcha
     * dashboard, so it is honoured and reported.
     *
     * @param array<string,mixed>|null $body
     * @return array{ok:bool,unreachable:bool,would_reject:bool,codes:string[]}
     */
    public static function interpret(int $status, ?array $body, string $expected_host): array
    {
        if ($status >= 500 || $status === 0 || $status === 429 || $body === null) {
            return ['ok' => false, 'unreachable' => true, 'would_reject' => false, 'codes' => ['unreachable']];
        }
        $codes = [];
        if (isset($body['error-codes']) && is_array($body['error-codes'])) {
            foreach ($body['error-codes'] as $code) {
                if (is_string($code) && preg_match('/^[a-z0-9_-]{1,64}$/i', $code)) {
                    $codes[] = $code;
                }
            }
        }
        $would_reject = !empty($body['would_reject']);
        if (($body['success'] ?? false) !== true) {
            return ['ok' => false, 'unreachable' => false, 'would_reject' => $would_reject, 'codes' => $codes];
        }
        $host = isset($body['hostname']) && is_string($body['hostname']) ? strtolower($body['hostname']) : '';
        if ($host !== '' && $expected_host !== '' && $host !== strtolower($expected_host)) {
            return ['ok' => false, 'unreachable' => false, 'would_reject' => $would_reject, 'codes' => ['hostname-mismatch']];
        }
        return ['ok' => true, 'unreachable' => false, 'would_reject' => $would_reject, 'codes' => $codes];
    }

    /**
     * The page could not load the FCaptcha widget. Ask the server whether it
     * is up (cached briefly, so a flood of these costs one request); when it
     * is not, mark it down so the checkbox takes over.
     *
     * @param array<string,mixed> $options
     */
    public static function confirm_unreachable(array $options): bool
    {
        if (self::is_down()) {
            return true;
        }
        $cached = get_transient(self::HEALTH_TRANSIENT);
        if ($cached === 'up') {
            return false;
        }
        $response = WebDecoy_HTTP::get(self::server($options) . '/health', ['timeout' => 3, 'redirection' => 0]);
        $up = !is_wp_error($response) && (int) wp_remote_retrieve_response_code($response) === 200;
        if ($up) {
            set_transient(self::HEALTH_TRANSIENT, 'up', 60);
            return false;
        }
        self::mark_down();
        return true;
    }
}
