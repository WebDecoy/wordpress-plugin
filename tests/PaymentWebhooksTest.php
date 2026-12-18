<?php

declare(strict_types=1);

/**
 * Payment provider callbacks are never blocked: which requests count as one,
 * and the wiring that puts the exemption ahead of every check.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
require_once dirname(__DIR__) . '/includes/class-webdecoy-payment-webhooks.php';

$t = ['TestRunner', 'test'];
$true = ['TestRunner', 'assertTrue'];

/** Shorthand: is this a webhook? */
function pw(string $method, string $path, array $query = [], array $extra = []): bool
{
    return WebDecoy_Payment_Webhooks::is_webhook($method, $path, $query, 'wp-json', $extra);
}

echo "\nPayment webhooks: recognised\n";

$t('WooCommerce wc-api callbacks, as a query or a path', function () use ($true) {
    $true(pw('POST', '/', ['wc-api' => 'wc_stripe']), 'Stripe');
    $true(pw('POST', '/', ['wc-api' => 'WC_Gateway_Paypal']), 'PayPal Standard');
    $true(pw('post', '/checkout/', ['wc-api' => 'mollie_return']), 'any wc-api value, any page, any letter case of POST');
    $true(pw('POST', '/wc-api/wc_gateway_paypal/'), 'legacy /wc-api/ path');
});

$t('REST webhooks, pretty and plain permalinks', function () use ($true) {
    $true(pw('POST', '/wp-json/wc/v3/payments/webhook'), 'WooPayments');
    $true(pw('POST', '/wp-json/paypal/v1/incoming'), 'PayPal Payments');
    $true(pw('POST', '/wp-json/mollie/v1/webhook/'), 'Mollie, trailing slash');
    $true(pw('POST', '/', ['rest_route' => '/wc/v3/payments/webhook']), 'plain permalinks');
    $true(WebDecoy_Payment_Webhooks::is_webhook('POST', '/api/paypal/v1/incoming', [], 'api'), 'a filtered REST prefix');
});

$t('Easy Digital Downloads and GiveWP listeners', function () use ($true) {
    $true(pw('POST', '/', ['edd-listener' => 'stripe']));
    $true(pw('POST', '/', ['give-listener' => 'paypal']));
});

$t('a route a site adds through the filter', function () use ($true) {
    $true(pw('POST', '/wp-json/my-gateway/v1/notify', [], ['/my-gateway/v1/notify']));
    $true(!pw('POST', '/wp-json/my-gateway/v1/notify'), 'not without the filter');
});

echo "\nPayment webhooks: not recognised\n";

$t('a GET to a callback URL gets the normal checks', function () use ($true) {
    $true(!pw('GET', '/', ['wc-api' => 'wc_stripe']));
    $true(!pw('GET', '/wp-json/wc/v3/payments/webhook'));
    $true(!pw('HEAD', '/wc-api/x'));
});

$t('lookalikes and empty values are not callbacks', function () use ($true) {
    $true(!pw('POST', '/', ['wc-api' => '']), 'empty wc-api');
    $true(!pw('POST', '/', ['wc-api' => ['x']]), 'array wc-api');
    $true(!pw('POST', '/wc-api/'), 'bare /wc-api/');
    $true(!pw('POST', '/wc-api-evil/x'), 'lookalike path');
    $true(!pw('POST', '/wp-json/wc/v3/payments/webhooks-admin'), 'lookalike route');
    $true(!pw('POST', '/wp-json/wc/v3/orders'), 'other WooCommerce REST');
    $true(!pw('POST', '/blog/wp-json/paypal/v1/incoming'), 'REST prefix must start the path');
    $true(!pw('POST', '/wp-login.php'), 'login');
});

$t('a "/" added through the filter never exempts the whole REST API', function () use ($true) {
    $true(!pw('POST', '/wp-json/wp/v2/users', [], ['/', '']));
});

echo "\nPayment webhooks: wiring\n";

$t('the exemption runs ahead of every check in early_check, after the allowlist', function () use ($true) {
    $src = (string) file_get_contents(dirname(__DIR__) . '/webdecoy.php');
    $start = strpos($src, 'public function early_check(');
    $body = substr($src, $start, strpos($src, "\n    /**", $start) - $start);
    $hook = strpos($body, 'WebDecoy_Payment_Webhooks::current_request_is_webhook()');
    $true($hook !== false, 'early_check calls the exemption');
    foreach (['is_blocked($ip)', 'build_rule_engine()', 'apply_xmlrpc_lockdown(', 'new WebDecoy_Detector('] as $check) {
        $at = strpos($body, $check);
        $true($at !== false && $hook < $at, "exemption precedes {$check}");
    }
});

$t('the REST lockdown lets a payment webhook through', function () use ($true) {
    $src = (string) file_get_contents(dirname(__DIR__) . '/webdecoy.php');
    $start = strpos($src, 'public function guard_rest_access(');
    $body = substr($src, $start, strpos($src, "\n    /**", $start) - $start);
    $hook = strpos($body, 'WebDecoy_Payment_Webhooks::is_webhook_route(');
    $true($hook !== false && $hook < strpos($body, "mark('blocked')"), 'checked before refusing');
});

$t('no signature header ever exempts a request', function () use ($true) {
    $src = strtolower((string) file_get_contents(dirname(__DIR__) . '/includes/class-webdecoy-payment-webhooks.php'));
    foreach (['http_stripe_signature', 'http_paypal_transmission', 'http_x_square', 'http_x_razorpay'] as $header) {
        $true(strpos($src, $header) === false, $header);
    }
});
