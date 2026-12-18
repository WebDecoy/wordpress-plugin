<?php

declare(strict_types=1);

/**
 * Early blocking: the gate that runs before WordPress refuses only what the
 * plugin would refuse, and falls through whenever it cannot be sure.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
if (!defined('WP_CONTENT_DIR')) {
    define('WP_CONTENT_DIR', sys_get_temp_dir() . '/webdecoy-early-test');
}
require_once dirname(__DIR__) . '/includes/class-webdecoy-early-gate.php';
require_once dirname(__DIR__) . '/includes/class-webdecoy-early-blocking.php';

$t = ['TestRunner', 'test'];
$same = ['TestRunner', 'assertSame'];
$true = ['TestRunner', 'assertTrue'];
$null = ['TestRunner', 'assertNull'];

const EG_KEY = 'k1-0123456789abcdef0123456789abcdef';
const EG_NOW = 1800000000;

/** Rules as the plugin writes them, round-tripped through the file format. */
function eg_rules(array $overrides = []): array
{
    $rules = WebDecoy_Early_Blocking::build_rules(
        $overrides['blocks'] ?? [
            ['ip_address' => '203.0.113.7', 'expires_at' => null],
            ['ip_address' => '198.51.100.0/24', 'expires_at' => gmdate('Y-m-d H:i:s', EG_NOW + 3600)],
            ['ip_address' => '192.0.2.9', 'expires_at' => gmdate('Y-m-d H:i:s', EG_NOW - 60)],
            ['ip_address' => '2001:DB8::1', 'expires_at' => null],
        ],
        array_merge(['early_blocking' => true, 'enabled' => true, 'ip_allowlist' => ['203.0.113.50'], 'allow_social_bots' => false], $overrides['options'] ?? []),
        array_merge(['suppressed' => false, 'proxies' => [], 'home_path' => '/', 'rest_prefix' => 'wp-json', 'webhook_routes' => []], $overrides['context'] ?? []),
        EG_NOW
    );
    if ($rules === null) {
        return [];
    }
    $decoded = WebDecoy_Early_Gate::decode(WebDecoy_Early_Gate::encode($rules, EG_KEY), EG_KEY, EG_NOW);
    return $decoded ?? [];
}

function eg_decide(array $server, ?array $rules = null, array $cookies = [], array $query = []): string
{
    $server = array_merge(['REMOTE_ADDR' => '203.0.113.7', 'REQUEST_URI' => '/', 'REQUEST_METHOD' => 'GET', 'HTTP_USER_AGENT' => 'curl/8.0'], $server);
    return WebDecoy_Early_Gate::decide($server, $cookies, $query, $rules ?? eg_rules(), EG_NOW);
}

echo "\nEarly blocking: rules file\n";

$t('a signed file round-trips; tampering, another key, old format or age is rejected', function () use ($same, $true, $null) {
    $rules = WebDecoy_Early_Blocking::build_rules([['ip_address' => '203.0.113.7', 'expires_at' => null]], ['early_blocking' => true, 'enabled' => true], [], EG_NOW);
    $raw = WebDecoy_Early_Gate::encode($rules, EG_KEY);
    $true(strpos($raw, "<?php exit; ?>\n") === 0, 'a web request for the file outputs nothing');
    $same(EG_NOW, WebDecoy_Early_Gate::decode($raw, EG_KEY, EG_NOW)['generated'] ?? null, 'valid');
    $null(WebDecoy_Early_Gate::decode(str_replace('203.0.113.7', '203.0.113.8', $raw), EG_KEY, EG_NOW), 'edited body');
    $null(WebDecoy_Early_Gate::decode($raw, 'another-site-key-0123456789abcdef', EG_NOW), 'another key');
    $null(WebDecoy_Early_Gate::decode($raw, '', EG_NOW), 'no key');
    $null(WebDecoy_Early_Gate::decode($raw, EG_KEY, EG_NOW + WebDecoy_Early_Gate::MAX_AGE + 1), 'too old: a missed refresh fails open');
    $null(WebDecoy_Early_Gate::decode(substr($raw, strlen(WebDecoy_Early_Gate::FILE_HEADER)), EG_KEY, EG_NOW), 'no header');
    $old = $rules;
    $old['format'] = 0;
    $null(WebDecoy_Early_Gate::decode(WebDecoy_Early_Gate::encode($old, EG_KEY), EG_KEY, EG_NOW), 'older format');
    $null(WebDecoy_Early_Gate::decode('garbage', EG_KEY, EG_NOW), 'garbage');
});

$t('no rules when the plugin would refuse nothing', function () use ($null) {
    $ctx = ['suppressed' => false];
    $rows = [['ip_address' => '203.0.113.7', 'expires_at' => null]];
    $null(WebDecoy_Early_Blocking::build_rules($rows, ['early_blocking' => false, 'enabled' => true], $ctx, EG_NOW), 'feature off');
    $null(WebDecoy_Early_Blocking::build_rules($rows, ['early_blocking' => true, 'enabled' => false], $ctx, EG_NOW), 'plugin disabled');
    $null(WebDecoy_Early_Blocking::build_rules($rows, ['early_blocking' => true, 'enabled' => true], ['suppressed' => true], EG_NOW), 'monitor mode, kill switch or unconfigured proxy');
    $many = array_fill(0, WebDecoy_Early_Blocking::MAX_BLOCKS + 1, ['ip_address' => '203.0.113.7', 'expires_at' => null]);
    $null(WebDecoy_Early_Blocking::build_rules($many, ['early_blocking' => true, 'enabled' => true], $ctx, EG_NOW), 'too many blocks');
});

$t('blocks keep their expiry; expired rows are left out; repeats keep the longest', function () use ($same, $true) {
    $rules = eg_rules();
    $same(0, $rules['exact']['203.0.113.7'] ?? null, 'permanent');
    $true(!isset($rules['exact']['192.0.2.9']), 'expired row dropped');
    $same([['198.51.100.0/24', EG_NOW + 3600]], $rules['cidrs'], 'range with its end');
    $true(isset($rules['exact']['2001:db8::1']), 'stored lower case');
    $rules = eg_rules(['blocks' => [
        ['ip_address' => '203.0.113.7', 'expires_at' => gmdate('Y-m-d H:i:s', EG_NOW + 60)],
        ['ip_address' => '203.0.113.7', 'expires_at' => null],
        ['ip_address' => '203.0.113.8', 'expires_at' => gmdate('Y-m-d H:i:s', EG_NOW + 600)],
        ['ip_address' => '203.0.113.8', 'expires_at' => gmdate('Y-m-d H:i:s', EG_NOW + 60)],
    ]]);
    $same(0, $rules['exact']['203.0.113.7'], 'permanent wins');
    $same(EG_NOW + 600, $rules['exact']['203.0.113.8'], 'later end wins');
});

echo "\nEarly blocking: decisions\n";

$t('refuses a blocked address and a blocked range', function () use ($same) {
    $same('refuse', eg_decide([]), 'exact');
    $same('refuse', eg_decide(['REMOTE_ADDR' => '198.51.100.20']), 'in range');
    $same('refuse', eg_decide(['REMOTE_ADDR' => '2001:db8::1']), 'IPv6, either case');
    $same('refuse', eg_decide(['REQUEST_URI' => '/wp-login.php', 'REQUEST_METHOD' => 'POST']), 'login brute force');
    $same('refuse', eg_decide(['REQUEST_URI' => '/xmlrpc.php', 'REQUEST_METHOD' => 'POST']), 'xmlrpc');
});

$t('everything else goes on to WordPress', function () use ($same) {
    $same('not_blocked', eg_decide(['REMOTE_ADDR' => '203.0.113.99']), 'not on the list');
    $same('not_blocked', eg_decide(['REMOTE_ADDR' => '192.0.2.9']), 'expired block');
    $same('not_blocked', eg_decide(['REMOTE_ADDR' => '198.51.100.20'], ['cidrs' => [['198.51.100.0/24', EG_NOW - 1]]] + eg_rules()), 'expired range');
    $same('not_blocked', eg_decide(['REMOTE_ADDR' => 'not-an-ip']), 'no valid address');
    $later = eg_rules(['blocks' => [['ip_address' => '203.0.113.7', 'expires_at' => gmdate('Y-m-d H:i:s', EG_NOW + 60)]]]);
    $same(true, WebDecoy_Early_Gate::is_blocked('203.0.113.7', $later, EG_NOW + 59), 'still blocked just before its end');
    $same(false, WebDecoy_Early_Gate::is_blocked('203.0.113.7', $later, EG_NOW + 61), 'a block that ends after the file was written stops applying');
});

$t('never locks the owner out', function () use ($same) {
    $same('admin', eg_decide(['REQUEST_URI' => '/wp-admin/']), 'wp-admin');
    $same('admin', eg_decide(['REQUEST_URI' => '/wp-admin']), 'wp-admin, no slash');
    $same('admin', eg_decide(['REQUEST_URI' => '/wp-admin/admin-ajax.php?action=x']), 'admin-ajax');
    $same('admin', eg_decide(['REQUEST_URI' => '//wp-admin//options.php']), 'doubled slashes');
    $same('admin', eg_decide(['REQUEST_URI' => '/%77p-admin/']), 'encoded');
    $same('admin', eg_decide(['REQUEST_URI' => '/blog/wp-admin/'], eg_rules(['context' => ['home_path' => '/blog/']])), 'WordPress in a subdirectory');
    $same('logged_in', eg_decide([], null, ['wordpress_logged_in_abc123' => 'owner|...']), 'login cookie');
    $same('allowlisted', eg_decide([], eg_rules(['options' => ['ip_allowlist' => ['203.0.113.0/28']]])), 'allowlisted range wins over a block');
    $same('refuse', eg_decide([], null, ['wordpress_test_cookie' => 'WP Cookie check']), 'the test cookie is not a login');
});

$t('payment callbacks, the setup test and crawlers go to WordPress', function () use ($same) {
    $same('webhook', eg_decide(['REQUEST_METHOD' => 'POST'], null, [], ['wc-api' => 'wc_stripe']), 'wc-api');
    $same('webhook', eg_decide(['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-json/wc/v3/payments/webhook']), 'REST webhook');
    $same('webhook', eg_decide(['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/api/mollie/v1/webhook'], eg_rules(['context' => ['rest_prefix' => 'api']])), 'filtered REST prefix');
    $same('webhook', eg_decide(['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-json/acme/v1/hook'], eg_rules(['context' => ['webhook_routes' => ['/acme/v1/hook']]])), 'route added by filter');
    $same('refuse', eg_decide(['REQUEST_METHOD' => 'GET'], null, [], ['wc-api' => 'wc_stripe']), 'a GET to a callback URL is not a callback');
    $same('test', eg_decide(['HTTP_USER_AGENT' => 'WebDecoy-Test/1.0']), 'setup test');
    $same('good_bot', eg_decide(['HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)']), 'Googlebot is verified in WordPress');
    $same('refuse', eg_decide(['HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'], eg_rules(['options' => ['allow_search_engines' => false]])), 'unless search engines get no pass');
    $same('refuse', eg_decide(['HTTP_USER_AGENT' => 'python-requests/2.31']), 'a scraper library is not a crawler');
    $same('refuse', eg_decide(['HTTP_USER_AGENT' => 'curl/8.0']), 'curl, with social bots not allowed');
    $same('refuse', eg_decide(['HTTP_USER_AGENT' => 'curl/8.0'], eg_rules(['options' => ['allow_social_bots' => true]])), 'curl even when social bots are allowed: nothing to verify');
    $same('refuse', eg_decide(['HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; SiteAuditBot/0.97; +http://www.semrush.com/bot.html)']), 'an SEO tool with no DNS rule');
    $same('refuse', eg_decide(['HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; SiteAuditBot/0.97; +http://www.semrush.com/bot.html)'], eg_rules(['options' => ['custom_allowlist' => ['SiteAuditBot']]])), 'nor by naming it in the bot allowlist');
    $same('good_bot', eg_decide(['HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)']), 'Bingbot goes on to its DNS check');
    $same('refuse', eg_decide(['HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)'], eg_rules(['options' => ['block_ai_crawlers' => true]])), 'AI crawlers when the site blocks them');
});

$t('client address resolves through trusted proxies only', function () use ($same) {
    $cf = eg_rules(['context' => ['proxies' => ['173.245.48.0/20']]]);
    $same('refuse', eg_decide(['REMOTE_ADDR' => '173.245.48.5', 'HTTP_CF_CONNECTING_IP' => '203.0.113.7'], $cf), 'real client behind Cloudflare');
    $same('not_blocked', eg_decide(['REMOTE_ADDR' => '203.0.113.99', 'HTTP_CF_CONNECTING_IP' => '203.0.113.7'], $cf), 'a direct client cannot frame a blocked address');
    $same('refuse', eg_decide(['REMOTE_ADDR' => '203.0.113.7', 'HTTP_CF_CONNECTING_IP' => '203.0.113.99']), 'nor escape its own block with a header');
    $same('203.0.113.7', WebDecoy_Early_Gate::client_ip(['REMOTE_ADDR' => '173.245.48.5', 'HTTP_X_FORWARDED_FOR' => '1.1.1.1, 203.0.113.7'], ['173.245.48.0/20']), 'rightmost untrusted hop');
});

echo "\nEarly blocking: install and wiring\n";

$t('the stub is valid PHP that loads the gate from the plugin folder', function () use ($true) {
    $stub = WebDecoy_Early_Blocking::stub_contents('webdecoy');
    $file = tempnam(sys_get_temp_dir(), 'wdstub') . '.php';
    file_put_contents($file, $stub);
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($file) . ' 2>&1', $out, $code);
    @unlink($file);
    $true($code === 0, 'php -l: ' . implode(' ', $out));
    $true(strpos($stub, "WP_PLUGIN_DIR . '/webdecoy/includes/class-webdecoy-early-gate.php'") !== false, 'path relative to the plugins folder survives a site move');
    $true(strpos($stub, WebDecoy_Early_Blocking::STUB_MARKER) !== false, 'marked, so removal never deletes someone else\'s file');
    $true(strpos($stub, 'WEBDECOY_DISABLE') !== false, 'honours the kill switch');
    $true(strpos($stub, 'is_file(') !== false, 'a deleted plugin leaves an inert stub');
});

$t('the gate calls no WordPress function', function () use ($true) {
    $src = (string) file_get_contents(dirname(__DIR__) . '/includes/class-webdecoy-early-gate.php');
    foreach (['get_option(', 'wp_', 'esc_', '__(', 'apply_filters(', 'add_action(', '$wpdb', 'home_url(', 'is_multisite('] as $wp) {
        $true(strpos($src, $wp) === false, "no {$wp}");
    }
});

$t('every change to blocks or settings rebuilds the rules; deactivation removes the files', function () use ($true, $same) {
    $root = dirname(__DIR__);
    $blocker = (string) file_get_contents($root . '/includes/class-webdecoy-blocker.php');
    foreach (['public function block(', 'public function unblock(', 'public function extend_block(', 'public function clear_all('] as $fn) {
        $start = strpos($blocker, $fn);
        $next = strpos($blocker, "\n    public function", $start + 1);
        $body = substr($blocker, $start, ($next === false ? strlen($blocker) : $next) - $start);
        $true(strpos($body, 'self::blocks_changed()') !== false, "{$fn} rebuilds the rules");
    }
    $true(strpos((string) file_get_contents($root . '/includes/class-webdecoy-actor-feed.php'), 'WebDecoy_Blocker::blocks_changed()') !== false, 'feed purge rebuilds the rules');

    $main = (string) file_get_contents($root . '/webdecoy.php');
    $true(strpos($main, "add_action('update_option_' . \$early_option, [WebDecoy_Early_Blocking::class, 'refresh_soon']") !== false, 'settings saves rebuild the rules');
    $true(strpos($main, "['webdecoy_options', 'webdecoy_proxy_detected']") !== false, 'including the proxy flag that suppresses enforcement');
    $deactivate = substr($main, strpos($main, 'public function deactivate('), 400);
    $true(strpos($deactivate, 'WebDecoy_Early_Blocking::remove_files()') !== false, 'deactivation removes the stub and rules');
    $true(strpos((string) file_get_contents($root . '/includes/class-webdecoy-activator.php'), 'WebDecoy_Early_Blocking::remove_files()') !== false, 'uninstall removes them');
    $early = substr($main, strpos($main, 'public function early_check('), 1200);
    $true(strpos($early, 'WebDecoy_Early_Blocking::maybe_refresh()') !== false, 'requests WordPress handles keep the file fresh');
    $same(true, strpos($main, "'early_blocking' => false,") !== false, 'off by default');
});
