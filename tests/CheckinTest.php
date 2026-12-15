<?php

declare(strict_types=1);

/**
 * What the hourly check-in says. Scheduling is not tested here: the wp-cron
 * stubs are shared by every test file, so one file cannot observe its own calls.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
require_once dirname(__DIR__) . '/includes/class-webdecoy-checkin.php';

$t = ['TestRunner', 'test'];
$same = ['TestRunner', 'assertSame'];
$true = ['TestRunner', 'assertTrue'];

echo "\nCheck-in\n";

$t('says which plugin, WordPress and PHP version it runs', function () use ($same) {
    $same(
        ['source' => 'wordpress_plugin', 'version' => '2.17.5', 'runtime' => 'wordpress 6.7.1; php 8.2.12'],
        WebDecoy_Checkin::payload('2.17.5', '6.7.1', '8.2.12')
    );
});

$t('reduces an unusual PHP version to what the endpoint accepts', function () use ($same, $true) {
    $p = WebDecoy_Checkin::payload('2.17.5', '6.7.1', '8.2.12-1+ubuntu22.04.1+deb.sury.org+1 (cli) <x>');
    $true(strlen($p['runtime']) <= 64, 'runtime fits the column');
    $same(1, preg_match('/^[0-9A-Za-z .;:+_-]{0,64}$/', $p['runtime']), 'runtime uses only accepted characters');
});

$t('never sends an empty version', function () use ($same) {
    $same('unknown', WebDecoy_Checkin::payload('', '6.7.1', '8.2.12')['version']);
});

$t('reports the enforcement mode and the Block AI crawlers setting when given', function () use ($same) {
    $p = WebDecoy_Checkin::payload('2.18.0', '6.7.1', '8.2.12', 'block', true);
    $same('block', $p['mode']);
    $same(true, $p['blocks_ai_crawlers']);
    $p = WebDecoy_Checkin::payload('2.18.0', '6.7.1', '8.2.12');
    $same(false, array_key_exists('mode', $p), 'no mode when the caller cannot read settings');
    $same(false, array_key_exists('blocks_ai_crawlers', $p));
});

$t('maps the plugin suppression answer to a check-in mode', function () use ($same) {
    $same('block', WebDecoy_Checkin::mode(true, ''));
    $same('monitor', WebDecoy_Checkin::mode(true, 'monitor'));
    $same('disabled', WebDecoy_Checkin::mode(true, 'disabled'));
    $same('disabled', WebDecoy_Checkin::mode(false, ''), 'detection switched off');
    $same('suppressed', WebDecoy_Checkin::mode(true, 'proxy'));
});
