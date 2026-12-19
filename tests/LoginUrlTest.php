<?php

declare(strict_types=1);

/**
 * Custom login URL.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
require_once dirname(__DIR__) . '/includes/class-webdecoy-login-url.php';

$t = ['TestRunner', 'test'];
$same = ['TestRunner', 'assertSame'];
$true = ['TestRunner', 'assertTrue'];

echo "\nCustom login URL\n";

$t('slugs: safe characters, sensible length, no obvious guesses', function () use ($same) {
    $same('team-entrance', WebDecoy_Login_Url::clean_slug(' /Team-Entrance/ '), 'trimmed and lowercased');
    $same('k9x', WebDecoy_Login_Url::clean_slug('k9x'), 'three characters');
    $same('', WebDecoy_Login_Url::clean_slug('ab'), 'too short');
    $same('', WebDecoy_Login_Url::clean_slug(str_repeat('a', 51)), 'too long');
    $same('', WebDecoy_Login_Url::clean_slug('my login'), 'space');
    $same('', WebDecoy_Login_Url::clean_slug('-start'), 'leading dash');
    $same('', WebDecoy_Login_Url::clean_slug('a/b'), 'slash inside');
    $same('', WebDecoy_Login_Url::clean_slug('../wp'), 'traversal');
    foreach (['login', 'admin', 'wp-admin', 'dashboard', 'wp-json', 'my-account'] as $reserved) {
        $same('', WebDecoy_Login_Url::clean_slug($reserved), "reserved: {$reserved}");
    }
});

$t('the login page is found at /slug, with or without pretty permalinks', function () use ($same) {
    $is = ['WebDecoy_Login_Url', 'is_login_request'];
    $same(true, $is('/team-entrance', [], '', 'team-entrance', true), 'pretty');
    $same(true, $is('/team-entrance/', ['action' => 'lostpassword'], '', 'team-entrance', true), 'trailing slash and query');
    $same(true, $is('/blog/team-entrance', [], '/blog', 'team-entrance', true), 'site in a subfolder');
    $same(false, $is('/team-entrance', [], '/blog', 'team-entrance', true), 'outside the subfolder');
    $same(false, $is('/team-entrance-2', [], '', 'team-entrance', true), 'a longer path');
    $same(false, $is('/x/team-entrance', [], '', 'team-entrance', true), 'deeper path');
    $same(true, $is('/', ['team-entrance' => ''], '', 'team-entrance', false), 'plain permalinks: /?slug');
    $same(false, $is('/', ['team-entrance' => ''], '', 'team-entrance', true), '/?slug only without pretty permalinks');
    $same(false, $is('/team-entrance', [], '', '', true), 'off');
});

$t('login links point to the new page, nothing else changes', function () use ($same) {
    $rw = ['WebDecoy_Login_Url', 'rewrite'];
    $home = 'https://shop.example';
    $same('https://shop.example/team-entrance', $rw('https://shop.example/wp-login.php', 'team-entrance', $home, true), 'login');
    $same('https://shop.example/team-entrance?action=rp&key=abc&login=jo', $rw('https://shop.example/wp-login.php?action=rp&key=abc&login=jo', 'team-entrance', $home, true), 'password reset email link keeps its query');
    $same('https://shop.example/team-entrance?action=webdecoy_2fa&wd2fa=Tok', $rw('https://shop.example/wp/wp-login.php?action=webdecoy_2fa&wd2fa=Tok', 'team-entrance', $home, true), 'WordPress in a subfolder: served from home');
    $same('https://shop.example/?team-entrance&action=logout', $rw('https://shop.example/wp-login.php?action=logout', 'team-entrance', $home, false), 'plain permalinks');
    $same('https://shop.example/wp-admin/', $rw('https://shop.example/wp-admin/', 'team-entrance', $home, true), 'other URLs untouched');
    $same('https://shop.example/?s=wp-login.php', $rw('https://shop.example/?s=wp-login.php', 'team-entrance', $home, true), 'wp-login.php in a query is not a login link');
    $same('https://shop.example/wp-login.php', $rw('https://shop.example/wp-login.php', '', $home, true), 'off');
});

$t('wp-login.php and wp-admin are hidden from visitors who are not logged in', function () use ($same) {
    $hide = ['WebDecoy_Login_Url', 'should_hide'];
    $same(true, $hide('wp-login.php', false, false, ''), 'wp-login.php');
    $same(true, $hide('wp-login.php', false, true, 'logout'), 'wp-login.php even when logged in (links use the new address)');
    $same(true, $hide('wp-register.php', false, false, ''), 'wp-register.php');
    $same(false, $hide('wp-login.php', false, false, 'postpass'), 'password-protected post form still works from old cached pages');
    $same(true, $hide('index.php', true, false, ''), 'wp-admin, not logged in');
    $same(false, $hide('index.php', true, true, ''), 'wp-admin, logged in');
    $same(false, $hide('admin-ajax.php', true, false, ''), 'admin-ajax.php (front-end features)');
    $same(false, $hide('admin-post.php', true, false, ''), 'admin-post.php (front-end forms)');
    $same(false, $hide('index.php', false, false, ''), 'the site itself');
});

$t('wiring', function () use ($true) {
    $root = dirname(__DIR__);
    $main = (string) file_get_contents($root . '/webdecoy.php');
    $cls = (string) file_get_contents($root . '/includes/class-webdecoy-login-url.php');
    $true(strpos($main, "'login_slug' => '',") !== false, 'off by default');
    $true(strpos($main, "if ((\$this->options['login_slug'] ?? '') !== '' && !is_multisite()) {") !== false, 'single sites only');
    $true(strpos($cls, "add_filter('site_url', [\$this, 'filter_url'], 100);") !== false && strpos($cls, "add_filter('wp_redirect', [\$this, 'filter_url'], 100);") !== false, 'every login link and redirect is moved');
    $true(strpos($cls, "remove_action('template_redirect', 'wp_redirect_admin_locations', 1000);") !== false, '/login and /admin shortcuts never reveal the address');
    $true(strpos($cls, 'global $error, $interim_login, $action, $user_login, $pagenow;') !== false && strpos($cls, "require_once ABSPATH . 'wp-login.php';") !== false, 'served by WordPress\'s own login page with its globals');
    $true(strpos($main, 'get_page_by_path($slug') !== false, 'a slug already used by a page or post is refused');
});
