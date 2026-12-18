<?php

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Payment provider callbacks that WebDecoy must never block.
 *
 * A gateway's webhook is a server-to-server POST from the provider: no
 * browser, a non-browser User-Agent, bursts during busy hours, sometimes from
 * an address an earlier detection blocked. Every one of those looks like a
 * bot, and refusing one breaks a real order (paid but never marked paid, a
 * refund that never lands). So these requests skip detection, rate limits,
 * IP blocks, rules and the REST lockdown entirely.
 *
 * Recognised by route only, never by a signature header: a header is
 * something any client can add, and exempting on it would let a bot skip
 * every check on any page. A route only reaches the gateway's own handler,
 * which verifies the provider's signature itself.
 *
 * Routes taken from each plugin's source:
 *  - wc-api=<anything> or /wc-api/<anything>: WooCommerce's gateway callback
 *    mechanism (Stripe uses wc-api=wc_stripe, PayPal Standard uses
 *    wc-api=WC_Gateway_Paypal, and most classic gateways follow it).
 *  - /wc/v3/payments/webhook: WooPayments.
 *  - /paypal/v1/incoming: WooCommerce PayPal Payments.
 *  - /mollie/v1/webhook: Mollie Payments for WooCommerce.
 *  - edd-listener and give-listener: Easy Digital Downloads and GiveWP.
 *
 * Sites add their own with the `webdecoy_payment_webhook_routes` filter.
 */
class WebDecoy_Payment_Webhooks
{
    /** Query keys that name a payment callback whatever their value. */
    public const QUERY_KEYS = ['wc-api', 'edd-listener', 'give-listener'];

    /** Path prefixes (site-relative) for the legacy WooCommerce callback URL. */
    public const PATH_PREFIXES = ['/wc-api/'];

    /** REST routes, exact or followed by '/'. */
    public const REST_ROUTES = [
        '/wc/v3/payments/webhook',
        '/paypal/v1/incoming',
        '/mollie/v1/webhook',
    ];

    /**
     * Whether a request is a payment provider callback.
     *
     * @param string               $method      HTTP method
     * @param string               $path        request path, without the query string
     * @param array<string, mixed> $query       parsed query string
     * @param string               $rest_prefix the REST URL prefix ('wp-json' unless filtered)
     * @param string[]             $extra_routes REST routes a site added
     */
    public static function is_webhook(string $method, string $path, array $query, string $rest_prefix = 'wp-json', array $extra_routes = []): bool
    {
        // Providers deliver with POST. A GET to a callback URL is a browser
        // or a bot, and gets the normal checks.
        if (strtoupper($method) !== 'POST') {
            return false;
        }

        foreach (self::QUERY_KEYS as $key) {
            if (isset($query[$key]) && is_string($query[$key]) && $query[$key] !== '') {
                return true;
            }
        }

        $path = '/' . ltrim($path, '/');
        foreach (self::PATH_PREFIXES as $prefix) {
            if (strpos($path, $prefix) === 0 && strlen($path) > strlen($prefix)) {
                return true;
            }
        }

        // The REST route, from a pretty /wp-json/ path or a plain ?rest_route=.
        $route = '';
        if (isset($query['rest_route']) && is_string($query['rest_route'])) {
            $route = $query['rest_route'];
        } else {
            $rest_base = '/' . trim($rest_prefix, '/') . '/';
            if ($rest_base !== '//' && strpos($path . '/', $rest_base) === 0) {
                $route = substr($path, strlen($rest_base) - 1);
            }
        }
        return $route !== '' && self::is_webhook_route($route, $extra_routes);
    }

    /**
     * Whether a REST route is a payment webhook route.
     *
     * @param string[] $extra_routes
     */
    public static function is_webhook_route(string $route, array $extra_routes = []): bool
    {
        $route = '/' . trim($route, '/');
        foreach (array_merge(self::REST_ROUTES, $extra_routes) as $known) {
            $known = '/' . trim((string) $known, '/');
            if ($known === '/') {
                continue; // '/' would exempt the whole REST API
            }
            if ($route === $known || strpos($route, $known . '/') === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * REST routes a site added through the filter, cleaned.
     *
     * @return string[]
     */
    public static function extra_routes(): array
    {
        if (!function_exists('apply_filters')) {
            return [];
        }
        $routes = apply_filters('webdecoy_payment_webhook_routes', []);
        if (!is_array($routes)) {
            return [];
        }
        return array_values(array_filter(array_map('strval', $routes), static function (string $r): bool {
            return trim($r, '/ ') !== '';
        }));
    }

    /** Whether the current request is a payment callback. */
    public static function current_request_is_webhook(): bool
    {
        // phpcs:ignore WordPressVIPMinimum.Variables.RestrictedVariables.cache_constraints___SERVER__REQUEST_URI__ -- Routing decision for this PHP request only; page caches never serve POST callbacks.
        $uri = isset($_SERVER['REQUEST_URI']) ? (string) wp_unslash($_SERVER['REQUEST_URI']) : '/'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only compared against fixed route prefixes, never output or stored.
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_key(wp_unslash($_SERVER['REQUEST_METHOD']))) : 'GET';
        $path = (string) wp_parse_url($uri, PHP_URL_PATH);

        // The path relative to the site, for a WordPress installed in a subdirectory.
        $home_path = function_exists('home_url') ? (string) wp_parse_url(home_url('/'), PHP_URL_PATH) : '/';
        $home_path = '/' . trim($home_path, '/');
        if ($home_path !== '/' && strpos($path, $home_path . '/') === 0) {
            $path = substr($path, strlen($home_path));
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing: which callback this is, before any handler runs.
        $query = is_array($_GET) ? wp_unslash($_GET) : [];
        $prefix = function_exists('rest_get_url_prefix') ? rest_get_url_prefix() : 'wp-json';

        return self::is_webhook($method, $path, $query, $prefix, self::extra_routes());
    }
}
