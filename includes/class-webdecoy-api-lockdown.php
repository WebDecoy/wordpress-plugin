<?php

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/**
 * XML-RPC and REST API lockdown.
 *
 * Closes the two WordPress endpoints bots lean on hardest, for every visitor
 * rather than for visitors a detection picked out:
 *
 *  - XML-RPC. `limit` refuses system.multicall, which lets one request try
 *    hundreds of passwords; `off` refuses XML-RPC entirely, except signed
 *    Jetpack requests when Jetpack is active and the owner allows them.
 *  - REST API. `logged_in` refuses anonymous REST requests except routes the
 *    owner lists as public (WooCommerce checkout, oEmbed, form plugins).
 *
 * The decisions are pure functions so they can be tested without WordPress.
 * WebDecoy_Plugin applies them, after the IP allowlist and through the same
 * monitor-mode gate as every other refusal: in monitor mode a refusal is
 * counted as withheld and the request goes through.
 */
class WebDecoy_Api_Lockdown
{
    public const XMLRPC_MODES = ['open', 'limit', 'off'];
    public const REST_MODES = ['open', 'logged_in'];

    /** Decision values returned by xmlrpc_decision(). */
    public const REFUSE_XMLRPC_OFF = 'xmlrpc_off';
    public const REFUSE_MULTICALL = 'xmlrpc_multicall';

    /**
     * Anonymous REST routes that keep working in logged_in mode unless the
     * owner removes them: storefront checkout and cart, embeds, and the form
     * plugins that submit over REST. Prefix matches on the route.
     *
     * @var string[]
     */
    public const DEFAULT_PUBLIC_ROUTES = [
        '/oembed/',
        '/wc/store/',
        '/contact-form-7/',
        '/jetpack/',
        '/gf/',
    ];

    /** Longest XML-RPC body read to find the method name. */
    private const METHOD_SCAN_BYTES = 4096;

    /**
     * The XML-RPC method a request body calls, or '' when it names none.
     * Only the first methodName counts: that is the one WordPress dispatches.
     */
    public static function xmlrpc_method(string $body): string
    {
        $head = substr($body, 0, self::METHOD_SCAN_BYTES);
        if (preg_match('#<methodName>\s*([^<\s]+)\s*</methodName>#i', $head, $m) !== 1) {
            return '';
        }
        return $m[1];
    }

    /**
     * Whether an XML-RPC request should be refused, and why.
     *
     * @param string $mode             open | limit | off
     * @param string $method           method named in the body ('' for none, e.g. a GET)
     * @param bool   $jetpack_request  a request Jetpack signs (?for=jetpack) on a site with Jetpack active
     * @param bool   $allow_jetpack    the owner lets Jetpack through when XML-RPC is off
     * @return string '' to allow, else one of the REFUSE_* constants
     */
    public static function xmlrpc_decision(string $mode, string $method, bool $jetpack_request, bool $allow_jetpack): string
    {
        $mode = self::sanitize_xmlrpc_mode($mode);
        if ($mode === 'open') {
            return '';
        }
        // system.multicall is refused in both closed modes, including on a
        // Jetpack-flagged request: the flag is a query string anyone can add.
        if (strcasecmp($method, 'system.multicall') === 0) {
            return self::REFUSE_MULTICALL;
        }
        if ($mode === 'off') {
            // Jetpack verifies its own signature on these, so letting the
            // flagged request reach Jetpack exposes nothing a forged flag
            // could use.
            if ($jetpack_request && $allow_jetpack) {
                return '';
            }
            return self::REFUSE_XMLRPC_OFF;
        }
        return '';
    }

    /**
     * Whether a REST route stays open to anonymous visitors in logged_in mode.
     *
     * @param string[] $public_prefixes
     */
    public static function rest_route_is_public(string $route, array $public_prefixes): bool
    {
        $route = '/' . ltrim($route, '/');
        foreach ($public_prefixes as $prefix) {
            $prefix = (string) $prefix;
            if ($prefix === '' || $prefix === '/') {
                continue; // '/' would open every route, which is the open mode
            }
            if (substr($prefix, -1) === '/') {
                if (strpos($route, $prefix) === 0 || $route === rtrim($prefix, '/')) {
                    return true;
                }
                continue;
            }
            // Without a trailing slash a prefix names a whole segment:
            // '/wc/store' matches '/wc/store' and '/wc/store/v1/cart', never
            // '/wc/storefront'.
            if ($route === $prefix || strpos($route, $prefix . '/') === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether an anonymous REST request should be refused.
     *
     * @param string[] $public_prefixes
     */
    public static function rest_should_refuse(string $mode, bool $logged_in, string $route, array $public_prefixes): bool
    {
        if (self::sanitize_rest_mode($mode) !== 'logged_in' || $logged_in) {
            return false;
        }
        return !self::rest_route_is_public($route, $public_prefixes);
    }

    public static function sanitize_xmlrpc_mode($mode): string
    {
        $mode = is_string($mode) ? strtolower(trim($mode)) : '';
        return in_array($mode, self::XMLRPC_MODES, true) ? $mode : 'open';
    }

    public static function sanitize_rest_mode($mode): string
    {
        $mode = is_string($mode) ? strtolower(trim($mode)) : '';
        return in_array($mode, self::REST_MODES, true) ? $mode : 'open';
    }

    /**
     * Clean a public route list typed one per line (or given as an array).
     * Keeps route prefixes only: starts with '/', no whitespace, no query.
     *
     * @param string|array<int, mixed> $input
     * @return string[]
     */
    public static function sanitize_public_routes($input): array
    {
        $lines = is_array($input) ? $input : preg_split('/[\r\n,]+/', (string) $input);
        $routes = [];
        foreach ((array) $lines as $line) {
            $line = trim((string) $line);
            if ($line === '') {
                continue;
            }
            if ($line[0] !== '/') {
                $line = '/' . $line;
            }
            if ($line === '/' || preg_match('#^/[A-Za-z0-9._~/-]+$#', $line) !== 1) {
                continue;
            }
            $routes[$line] = true;
            if (count($routes) >= 50) {
                break;
            }
        }
        return array_keys($routes);
    }

    /**
     * Send the refusal for an XML-RPC request: 403 with an XML-RPC fault body,
     * so clients that parse the response show a clear error.
     */
    public static function send_xmlrpc_refusal(string $decision): void
    {
        $message = $decision === self::REFUSE_MULTICALL
            ? 'system.multicall is disabled on this site.'
            : 'XML-RPC is disabled on this site.';

        if (!headers_sent()) {
            status_header(403);
            nocache_headers();
            header('Content-Type: text/xml; charset=UTF-8');
        }
        echo '<?xml version="1.0"?>' . "\n"
            . '<methodResponse><fault><value><struct>'
            . '<member><name>faultCode</name><value><int>403</int></value></member>'
            . '<member><name>faultString</name><value><string>' . esc_html($message) . '</string></value></member>'
            . '</struct></value></fault></methodResponse>';
        exit;
    }
}
