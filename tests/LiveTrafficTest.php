<?php

declare(strict_types=1);

/**
 * Live traffic feed.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
require_once dirname(__DIR__) . '/includes/class-webdecoy-live-traffic.php';
require_once dirname(__DIR__) . '/includes/class-webdecoy-request-counts.php';

$t = ['TestRunner', 'test'];
$same = ['TestRunner', 'assertSame'];
$true = ['TestRunner', 'assertTrue'];

echo "\nLive traffic\n";

$t('a row keeps the path, never the query string', function () use ($same) {
    $row = WebDecoy_Live_Traffic::row('203.0.113.7', [
        'REQUEST_URI' => '/wp-login.php?log=admin&pwd=hunter2#x',
        'REQUEST_METHOD' => 'post',
        'HTTP_USER_AGENT' => 'python-requests/2.32',
    ], 'blocked', 'Firewall: secret_files', ['location' => ['country' => 'nl'], 'network' => ['asn' => 14061, 'asn_org' => 'DigitalOcean']], 1800000000);
    $same([
        'created_at' => '2027-01-15 08:00:00',
        'ip_address' => '203.0.113.7',
        'method' => 'POST',
        'path' => '/wp-login.php',
        'user_agent' => 'python-requests/2.32',
        'country' => 'NL',
        'asn' => 'AS14061',
        'asn_org' => 'DigitalOcean',
        'outcome' => 'blocked',
        'reason' => 'Firewall: secret_files',
    ], $row);
});

$t('hostile input is cleaned and clipped', function () use ($same, $true) {
    $row = WebDecoy_Live_Traffic::row('198.51.100.1', [
        'REQUEST_URI' => "/a\x00b\x1b[31m",
        'REQUEST_METHOD' => "GET<script>",
        'HTTP_USER_AGENT' => str_repeat('A', 400) . "\n",
    ], 'challenged', "Rule: x\r\ny", null, 1800000000);
    $same('/ab[31m', $row['path'], 'control characters removed');
    $same('GET', $row['method'], 'method letters only');
    $same(255, strlen($row['user_agent']), 'user agent clipped to the column');
    $same('Rule: xy', $row['reason'], 'reason cleaned');
    $same(['', '', ''], [$row['country'], $row['asn'], $row['asn_org']], 'no enrichment: blanks, never guesses');
    $same('/', WebDecoy_Live_Traffic::row('1.2.3.4', ['REQUEST_URI' => '?only=query'], 'blocked', '', null, 0)['path'], 'empty path becomes /');
    $same('', WebDecoy_Live_Traffic::row('1.2.3.4', [], 'allowed', '', null, 0)['outcome'], 'not one of our outcomes: row is not written');
    $same('AS16509', WebDecoy_Live_Traffic::row('1.2.3.4', [], 'blocked', '', ['network' => ['asn' => 'as16509']], 0)['asn'], 'AS prefix normalised');
    $same('', WebDecoy_Live_Traffic::row('1.2.3.4', [], 'blocked', '', ['network' => ['asn' => 'evil<b>']], 0)['asn'], 'junk ASN dropped');
    $true(strlen(WebDecoy_Live_Traffic::row('1.2.3.4', ['HTTP_USER_AGENT' => str_repeat('é', 200)], 'blocked', '', null, 0)['user_agent']) <= 255, 'multibyte clipped within the column');
});

$t('the reason follows the outcome that wins', function () use ($same) {
    $r = ['WebDecoy_Request_Counts', 'choose_reason'];
    $same('Bot score 80', $r('', '', 'challenged', 'Bot score 80'), 'first mark');
    $same('On the block list', $r('challenged', 'Bot score 80', 'blocked', 'On the block list'), 'a stronger outcome brings its reason');
    $same('On the block list', $r('blocked', 'On the block list', 'withheld', 'Monitor'), 'a weaker one does not');
    $same('First', $r('blocked', 'First', 'blocked', 'Second'), 'same outcome: first reason stays');
    $same('Second', $r('blocked', '', 'blocked', 'Second'), 'unless the first had none');
});

$t('wiring', function () use ($true) {
    $root = dirname(__DIR__);
    $main = (string) file_get_contents($root . '/webdecoy.php');
    $counts = (string) file_get_contents($root . '/includes/class-webdecoy-request-counts.php');
    $flush = substr($counts, strpos($counts, 'public static function flush'), 2200);
    $true(strpos($flush, 'matches_response') < strpos($flush, '(self::$on_flush)'), 'only requests the counters count reach the feed');
    $true(strpos($flush, 'INSERT INTO') < strpos($flush, '(self::$on_flush)'), 'written in the same flush, after the counter');
    $true(preg_match("/WebDecoy_Request_Counts::mark\\('[a-z]+'\\)/", $main) === 0, 'every enforcement path gives a reason');
    $record = substr($main, strpos($main, 'private function record_live_traffic'), 1200);
    $true(strpos($record, 'WebDecoy_IP_Enrichment::cached($ip)') !== false && strpos($record, '->enrich(') === false, 'no new remote lookup for a refused bot');
    $true(strpos($main, "check_ajax_referer('webdecoy_live_traffic', 'nonce');") !== false && strpos($main, "current_user_can('manage_options')") !== false, 'feed endpoint: nonce and admins only');
    $js = (string) file_get_contents($root . '/admin/js/webdecoy-live-traffic.js');
    $true(strpos($js, 'innerHTML') === false && strpos($js, 'insertAdjacentHTML') === false && strpos($js, 'textContent') !== false, 'request values are only ever inserted as text');
    $activator = (string) file_get_contents($root . '/includes/class-webdecoy-activator.php');
    $true(preg_match("/DB_VERSION = '([0-9.]+)'/", $activator, $m) === 1 && version_compare($m[1], WebDecoy_Live_Traffic::SINCE_DB_VERSION, '>='), 'upgrades create the table');
    $true(strpos((string) file_get_contents($root . '/uninstall.php'), "'webdecoy_live_traffic'") !== false, 'uninstall drops it');
});
