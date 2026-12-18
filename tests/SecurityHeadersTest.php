<?php

declare(strict_types=1);

/**
 * Security headers.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
require_once dirname(__DIR__) . '/includes/class-webdecoy-security-headers.php';

$t = ['TestRunner', 'test'];
$same = ['TestRunner', 'assertSame'];
$true = ['TestRunner', 'assertTrue'];

echo "\nSecurity headers\n";

$all = ['header_nosniff' => true, 'header_referrer' => true, 'header_frame' => true, 'header_hsts' => true, 'header_csp' => true];

$t('every header over HTTPS on a normal page', function () use ($same, $all) {
    $same([
        'X-Content-Type-Options' => 'nosniff',
        'Referrer-Policy' => 'strict-origin-when-cross-origin',
        'X-Frame-Options' => 'SAMEORIGIN',
        'Strict-Transport-Security' => 'max-age=31536000',
        'Content-Security-Policy' => "base-uri 'self'; object-src 'none'; frame-ancestors 'self'; upgrade-insecure-requests",
    ], WebDecoy_Security_Headers::headers($all, ['https' => true]));
});

$t('nothing unless turned on, one at a time', function () use ($same) {
    $same([], WebDecoy_Security_Headers::headers([], ['https' => true]), 'all off');
    $same(['Referrer-Policy' => 'strict-origin-when-cross-origin'], WebDecoy_Security_Headers::headers(['header_referrer' => true], ['https' => true]), 'only the one asked for');
    $same(false, WebDecoy_Security_Headers::any_enabled(['header_hsts' => false]), 'any_enabled: none');
    $same(true, WebDecoy_Security_Headers::any_enabled(['header_csp' => true]), 'any_enabled: one');
});

$t('HSTS and the HTTPS upgrade are never sent over plain HTTP', function () use ($same, $true, $all) {
    $h = WebDecoy_Security_Headers::headers($all, ['https' => false]);
    $true(!isset($h['Strict-Transport-Security']), 'no HSTS over HTTP');
    $same("base-uri 'self'; object-src 'none'; frame-ancestors 'self'", $h['Content-Security-Policy'], 'no upgrade-insecure-requests over HTTP');
    $true(strpos(WebDecoy_Security_Headers::headers($all, ['https' => true])['Strict-Transport-Security'], 'includeSubDomains') === false, 'never includeSubDomains or preload');
});

$t('embeds and wp-admin are not given framing rules', function () use ($same, $true, $all) {
    foreach (['embed' => 'a post embedded in another site', 'admin' => 'wp-admin, where WordPress already sends it'] as $ctx => $why) {
        $h = WebDecoy_Security_Headers::headers($all, ['https' => true, $ctx => true]);
        $true(!isset($h['X-Frame-Options']) && strpos($h['Content-Security-Policy'], 'frame-ancestors') === false, $why);
        $same('nosniff', $h['X-Content-Type-Options'] ?? null, $why . ': other headers still sent');
    }
    $h = WebDecoy_Security_Headers::headers(['header_csp' => true], ['https' => true]);
    $true(strpos($h['Content-Security-Policy'], 'frame-ancestors') === false, 'frame-ancestors only with framing protection on');
});

$t('a header already set by the server or another plugin is left alone', function () use ($same, $true, $all) {
    $h = WebDecoy_Security_Headers::headers($all, ['https' => true], ['x-frame-options', 'Content-Security-Policy', 'Cache-Control']);
    $true(!isset($h['X-Frame-Options']) && !isset($h['Content-Security-Policy']), 'existing ones skipped, any case');
    $same(3, count($h), 'the rest still sent');
});

$t('wiring', function () use ($true) {
    $root = dirname(__DIR__);
    $main = (string) file_get_contents($root . '/webdecoy.php');
    $activator = (string) file_get_contents($root . '/includes/class-webdecoy-activator.php');
    $true(strpos($main, "add_action('template_redirect', function (): void {\n                WebDecoy_Security_Headers::send(\$this->options, false);") !== false, 'front end after the query, so embeds are known');
    $true(strpos($main, "foreach (['admin_init', 'login_init'] as \$hook)") !== false, 'wp-admin and the login page too');
    foreach (WebDecoy_Security_Headers::OPTIONS as $key) {
        $true(strpos($main, "'{$key}' => false,") !== false, "{$key} off for upgrades");
    }
    $true(strpos($activator, "'header_nosniff' => true,") !== false && strpos($activator, "'header_frame' => true,") !== false && strpos($activator, "'header_hsts'") === false && strpos($activator, "'header_csp'") === false, 'new installs: the safe three, never HSTS or CSP');
    $send = (string) file_get_contents($root . '/includes/class-webdecoy-security-headers.php');
    $true(strpos($send, 'self::headers($options, $context, self::existing())') !== false && strpos($send, 'headers_sent()') !== false, 'send() honours existing headers');
});
