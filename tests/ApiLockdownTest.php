<?php

declare(strict_types=1);

/**
 * XML-RPC and REST API lockdown: the decisions, the setting cleaners, and the
 * wiring that keeps both refusals behind the allowlist and monitor mode.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
require_once dirname(__DIR__) . '/includes/class-webdecoy-api-lockdown.php';
require_once dirname(__DIR__) . '/includes/class-webdecoy-runtime-config.php';
require_once dirname(__DIR__) . '/includes/class-webdecoy-cli.php';

$t = ['TestRunner', 'test'];
$same = ['TestRunner', 'assertSame'];
$true = ['TestRunner', 'assertTrue'];

const LOCKDOWN_MULTICALL = "<?xml version=\"1.0\"?>\n<methodCall><methodName>system.multicall</methodName><params><param><value><array><data>"
    . '<value><struct><member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member></struct></value>'
    . '</data></array></value></param></params></methodCall>';
const LOCKDOWN_GETPOSTS = '<?xml version="1.0"?><methodCall><methodName> wp.getPosts </methodName><params/></methodCall>';

echo "\nAPI lockdown: XML-RPC\n";

$t('reads the dispatched method, not the ones nested inside multicall', function () use ($same) {
    $same('system.multicall', WebDecoy_Api_Lockdown::xmlrpc_method(LOCKDOWN_MULTICALL));
    $same('wp.getPosts', WebDecoy_Api_Lockdown::xmlrpc_method(LOCKDOWN_GETPOSTS));
    $same('', WebDecoy_Api_Lockdown::xmlrpc_method(''));
    $same('', WebDecoy_Api_Lockdown::xmlrpc_method('<methodCall><params/></methodCall>'));
});

$t('open refuses nothing', function () use ($same) {
    $same('', WebDecoy_Api_Lockdown::xmlrpc_decision('open', 'system.multicall', false, true));
    $same('', WebDecoy_Api_Lockdown::xmlrpc_decision('open', '', false, true));
});

$t('limit refuses multicall only, in any letter case', function () use ($same) {
    $same('xmlrpc_multicall', WebDecoy_Api_Lockdown::xmlrpc_decision('limit', 'system.multicall', false, true));
    $same('xmlrpc_multicall', WebDecoy_Api_Lockdown::xmlrpc_decision('limit', 'SYSTEM.MultiCall', false, true));
    $same('', WebDecoy_Api_Lockdown::xmlrpc_decision('limit', 'wp.getPosts', false, true));
    $same('', WebDecoy_Api_Lockdown::xmlrpc_decision('limit', 'pingback.ping', false, true));
});

$t('off refuses everything, including a bodiless GET', function () use ($same) {
    $same('xmlrpc_off', WebDecoy_Api_Lockdown::xmlrpc_decision('off', 'wp.getPosts', false, true));
    $same('xmlrpc_off', WebDecoy_Api_Lockdown::xmlrpc_decision('off', '', false, true));
});

$t('off lets a Jetpack request through only when the owner allows it', function () use ($same) {
    $same('', WebDecoy_Api_Lockdown::xmlrpc_decision('off', 'jetpack.verifyRegistration', true, true));
    $same('xmlrpc_off', WebDecoy_Api_Lockdown::xmlrpc_decision('off', 'jetpack.verifyRegistration', true, false));
});

$t('a forged Jetpack flag never unlocks multicall', function () use ($same) {
    $same('xmlrpc_multicall', WebDecoy_Api_Lockdown::xmlrpc_decision('off', 'system.multicall', true, true));
    $same('xmlrpc_multicall', WebDecoy_Api_Lockdown::xmlrpc_decision('limit', 'system.multicall', true, true));
});

$t('an unknown stored mode reads as open', function () use ($same) {
    $same('open', WebDecoy_Api_Lockdown::sanitize_xmlrpc_mode('closed'));
    $same('open', WebDecoy_Api_Lockdown::sanitize_xmlrpc_mode(null));
    $same('off', WebDecoy_Api_Lockdown::sanitize_xmlrpc_mode(' OFF '));
    $same('', WebDecoy_Api_Lockdown::xmlrpc_decision('closed', 'system.multicall', false, true));
});

echo "\nAPI lockdown: REST API\n";

$t('open and logged-in visitors are never refused', function () use ($same) {
    $same(false, WebDecoy_Api_Lockdown::rest_should_refuse('open', false, '/wp/v2/posts', []));
    $same(false, WebDecoy_Api_Lockdown::rest_should_refuse('logged_in', true, '/wp/v2/posts', []));
});

$t('logged_in refuses anonymous routes not on the public list', function () use ($same) {
    $routes = WebDecoy_Api_Lockdown::DEFAULT_PUBLIC_ROUTES;
    $same(true, WebDecoy_Api_Lockdown::rest_should_refuse('logged_in', false, '/wp/v2/posts', $routes));
    $same(true, WebDecoy_Api_Lockdown::rest_should_refuse('logged_in', false, '/', $routes));
    $same(false, WebDecoy_Api_Lockdown::rest_should_refuse('logged_in', false, '/wc/store/v1/cart', $routes));
    $same(false, WebDecoy_Api_Lockdown::rest_should_refuse('logged_in', false, '/oembed/1.0/embed', $routes));
    $same(false, WebDecoy_Api_Lockdown::rest_should_refuse('logged_in', false, '/contact-form-7/v1/contact-forms/5/feedback', $routes));
});

$t('a prefix without a trailing slash matches its namespace, not a lookalike', function () use ($true) {
    $true(WebDecoy_Api_Lockdown::rest_route_is_public('/wc/store', ['/wc/store']));
    $true(WebDecoy_Api_Lockdown::rest_route_is_public('/wc/store/v1/checkout', ['/wc/store']));
    $true(!WebDecoy_Api_Lockdown::rest_route_is_public('/wc/storefront-leak', ['/wc/store']));
});

$t('a listed "/" never opens every route', function () use ($true) {
    $true(!WebDecoy_Api_Lockdown::rest_route_is_public('/wp/v2/users', ['/']));
    $true(WebDecoy_Api_Lockdown::rest_should_refuse('logged_in', false, '/wp/v2/users', ['/', '']));
});

$t('the public route list keeps clean prefixes only', function () use ($same) {
    $same(
        ['/wc/store/', '/my-plugin/v1'],
        WebDecoy_Api_Lockdown::sanitize_public_routes("/wc/store/\n\n  my-plugin/v1  \n/\n/bad path\n/q?x=1\n/wc/store/")
    );
    $same(['/gf/'], WebDecoy_Api_Lockdown::sanitize_public_routes(['/gf/', 42 => '']));
    $same([], WebDecoy_Api_Lockdown::sanitize_public_routes(''));
});

$t('the default list covers WooCommerce checkout and the form plugins', function () use ($true) {
    foreach (['/wc/store/', '/oembed/', '/contact-form-7/', '/gf/', '/jetpack/'] as $route) {
        $true(in_array($route, WebDecoy_Api_Lockdown::DEFAULT_PUBLIC_ROUTES, true), $route);
    }
    // Every default must survive its own cleaner, or a save would drop it.
    $true(WebDecoy_Api_Lockdown::sanitize_public_routes(WebDecoy_Api_Lockdown::DEFAULT_PUBLIC_ROUTES) === WebDecoy_Api_Lockdown::DEFAULT_PUBLIC_ROUTES);
});

echo "\nAPI lockdown: settings and wiring\n";

$t('wp webdecoy config accepts the lockdown keys', function () use ($same) {
    $same(['xmlrpc_mode', 'off'], WebDecoy_CLI_Command::parse_config_value('xmlrpc_mode', 'OFF'));
    $same(null, WebDecoy_CLI_Command::parse_config_value('xmlrpc_mode', 'closed'));
    $same(['rest_access', 'logged_in'], WebDecoy_CLI_Command::parse_config_value('rest_access', 'logged_in'));
    $same(['xmlrpc_allow_jetpack', false], WebDecoy_CLI_Command::parse_config_value('xmlrpc_allow_jetpack', 'no'));
});

/** Body of a method in webdecoy.php, for the wiring checks below. */
function lockdown_method_source(string $name): string
{
    $src = (string) file_get_contents(dirname(__DIR__) . '/webdecoy.php');
    $start = strpos($src, 'function ' . $name . '(');
    if ($start === false) {
        return '';
    }
    $next = strpos($src, "\n    /**", $start);
    return substr($src, $start, $next === false ? null : $next - $start);
}

$t('both refusals go through the allowlist and the monitor-mode gate', function () use ($true) {
    $rest = lockdown_method_source('guard_rest_access');
    $true($rest !== '', 'guard_rest_access exists');
    $true(strpos($rest, 'is_allowlisted(') !== false, 'REST guard checks the allowlist');
    $true(strpos($rest, 'suppression_reason()') !== false, 'REST guard honours monitor mode');
    $true(strpos($rest, 'suppression_reason()') < strpos($rest, "mark('blocked')"), 'REST guard checks monitor mode before refusing');

    $xml = lockdown_method_source('apply_xmlrpc_lockdown');
    $true($xml !== '', 'apply_xmlrpc_lockdown exists');
    $true(strpos($xml, 'suppression_reason()') !== false, 'XML-RPC lockdown honours monitor mode');
    $true(strpos($xml, 'suppression_reason()') < strpos($xml, 'send_xmlrpc_refusal('), 'XML-RPC lockdown checks monitor mode before refusing');

    // The XML-RPC lockdown runs inside early_check, after the allowlist return.
    $early = lockdown_method_source('early_check');
    $allow = strpos($early, 'is_allowlisted($ip)');
    $call = strpos($early, 'apply_xmlrpc_lockdown(');
    $true($allow !== false && $call !== false && $allow < $call, 'XML-RPC lockdown runs after the allowlist');
});

$t('upgrades stay open; only new installs start on limit', function () use ($true) {
    $plugin = (string) file_get_contents(dirname(__DIR__) . '/webdecoy.php');
    $activator = (string) file_get_contents(dirname(__DIR__) . '/includes/class-webdecoy-activator.php');
    $true(preg_match("/'xmlrpc_mode' => 'open'/", $plugin) === 1, 'load_options default is open');
    $true(preg_match("/'rest_access' => 'open'/", $plugin) === 1, 'REST default is open');
    $true(preg_match("/'xmlrpc_mode' => 'limit'/", $activator) === 1, 'new installs refuse multicall');
});
