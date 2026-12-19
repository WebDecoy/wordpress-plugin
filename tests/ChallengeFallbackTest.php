<?php

declare(strict_types=1);

/**
 * Challenge fallback: silent check first, a visible step only on failure.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
if (!defined('AUTH_KEY')) {
    define('AUTH_KEY', 'challenge-fallback-test-key');
}
if (!function_exists('get_transient')) {
    function get_transient($key) // phpcs:ignore
    {
        return false;
    }
}
if (!function_exists('set_transient')) {
    function set_transient($key, $value, $ttl = 0) // phpcs:ignore
    {
        return true;
    }
}
if (!function_exists('sanitize_text_field')) {
    function sanitize_text_field($s) // phpcs:ignore
    {
        return trim((string) $s);
    }
}
if (!function_exists('wp_unslash')) {
    function wp_unslash($s) // phpcs:ignore
    {
        return $s;
    }
}
require_once dirname(__DIR__) . '/includes/class-webdecoy-pow.php';
require_once dirname(__DIR__) . '/includes/class-webdecoy-challenge-fallback.php';

$t = ['TestRunner', 'test'];
$same = ['TestRunner', 'assertSame'];
$true = ['TestRunner', 'assertTrue'];

/** Solve a challenge by brute force, as the page's worker does. */
function wd_solve(array $c): array
{
    $target = str_repeat('0', (int) $c['difficulty']);
    for ($n = 0; $n < 5000000; $n++) {
        $h = hash('sha256', $c['prefix'] . $n);
        if (strpos($h, $target) === 0) {
            return [$n, $h];
        }
    }
    return [0, ''];
}

echo "\nChallenge fallback: silent step\n";

$t('a real browser passes silently; automation tells go to the visible step', function () use ($same) {
    $same('', WebDecoy_Challenge_Fallback::silent_failure(['ran' => true, 'webdriver' => false, 'lies' => ['strong' => [], 'weak' => []]]), 'clean browser');
    $same('', WebDecoy_Challenge_Fallback::silent_failure(['ran' => true, 'lies' => ['weak' => ['a', 'b', 'c']]]), 'weak tells alone (privacy extensions) pass');
    $same('webdriver', WebDecoy_Challenge_Fallback::silent_failure(['ran' => true, 'webdriver' => true]), 'navigator.webdriver');
    $same('patched_natives', WebDecoy_Challenge_Fallback::silent_failure(['ran' => true, 'lies' => ['strong' => ['Function.prototype.toString']]]), 'stealth patch');
    $same('no_signals', WebDecoy_Challenge_Fallback::silent_failure([]), 'a forged request with no collector output');
});

$t('the silent flag is signed, so it cannot be added or removed', function () use ($same, $true) {
    $pow = new WebDecoy_PoW();
    $silent = $pow->generate_challenge('203.0.113.9', 1, true);
    $same(true, $silent['silent'] ?? null, 'silent challenge is marked');
    [$n, $h] = wd_solve($silent);
    $r = $pow->verify_solution($silent, $n, $h);
    $true($r['valid'] && $r['silent'] === true, 'silent challenge verifies as silent');

    $visible = $pow->generate_challenge('203.0.113.9', 1);
    $same(false, isset($visible['silent']), 'visible challenge carries no flag');
    [$n, $h] = wd_solve($visible);
    $r = $pow->verify_solution($visible, $n, $h);
    $true($r['valid'] && $r['silent'] === false, 'visible challenge verifies as visible');

    $forged = $visible;
    $forged['silent'] = true;
    $same(false, $pow->verify_solution($forged, $n, $h)['valid'], 'a visible challenge relabelled silent is refused');

    $stripped = $pow->generate_challenge('203.0.113.9', 1, true);
    unset($stripped['silent']);
    [$n, $h] = wd_solve($stripped);
    $same(false, $pow->verify_solution($stripped, $n, $h)['valid'], 'a silent challenge with the flag removed is refused');
    $same(false, $pow->verify_solution('not-an-array', 0, '')['valid'], 'garbage challenge');
});

echo "\nChallenge fallback: visible step\n";

$t('the checkbox needs a real interaction before the click', function () use ($same) {
    $same(true, WebDecoy_Challenge_Fallback::interacted(['timeToInteraction' => 850, 'sessionDuration' => 2400]), 'moved then clicked');
    $same(false, WebDecoy_Challenge_Fallback::interacted(['timeToInteraction' => null, 'sessionDuration' => 2400]), 'no interaction');
    $same(false, WebDecoy_Challenge_Fallback::interacted(['sessionDuration' => 2400]), 'field missing');
    $same(false, WebDecoy_Challenge_Fallback::interacted(['timeToInteraction' => 5, 'sessionDuration' => 40]), 'instant');
    $same(false, WebDecoy_Challenge_Fallback::interacted(['timeToInteraction' => '850', 'sessionDuration' => 2400]), 'string, not a number');
});

$t('FCaptcha is the visible step only when configured and reachable', function () use ($same) {
    $on = ['fcaptcha_site_key' => 'fc_site', 'fcaptcha_secret' => 'fcs1.secret'];
    $same('fcaptcha', WebDecoy_Challenge_Fallback::visible_step($on, false), 'configured');
    $same('checkbox', WebDecoy_Challenge_Fallback::visible_step($on, true), 'configured but down');
    $same('checkbox', WebDecoy_Challenge_Fallback::visible_step(['fcaptcha_site_key' => 'fc_site'], false), 'key without secret');
    $same('checkbox', WebDecoy_Challenge_Fallback::visible_step([], false), 'not configured');
});

$t('the FCaptcha server is the hosted one unless an https URL is set', function () use ($same) {
    $same(WebDecoy_Challenge_Fallback::DEFAULT_SERVER, WebDecoy_Challenge_Fallback::server([]), 'default');
    $same('https://captcha.example.com', WebDecoy_Challenge_Fallback::server(['fcaptcha_server' => 'https://captcha.example.com/']), 'self-hosted');
    $same(WebDecoy_Challenge_Fallback::DEFAULT_SERVER, WebDecoy_Challenge_Fallback::server(['fcaptcha_server' => 'http://captcha.example.com']), 'http refused: the secret would travel in the clear');
    $same(WebDecoy_Challenge_Fallback::DEFAULT_SERVER, WebDecoy_Challenge_Fallback::server(['fcaptcha_server' => 'https://x.example.com/?a=b']), 'query refused');
});

$t('siteverify answers', function () use ($same) {
    $ok = WebDecoy_Challenge_Fallback::interpret(200, ['success' => true, 'hostname' => 'Shop.Example.com'], 'shop.example.com');
    $same([true, false], [$ok['ok'], $ok['unreachable']], 'success on this host');
    $same(false, WebDecoy_Challenge_Fallback::interpret(200, ['success' => true, 'hostname' => 'other.example.com'], 'shop.example.com')['ok'], 'token minted on another host');
    $no = WebDecoy_Challenge_Fallback::interpret(200, ['success' => false, 'error-codes' => ['timeout-or-duplicate', '<bad>']], 'shop.example.com');
    $same([false, false, ['timeout-or-duplicate']], [$no['ok'], $no['unreachable'], $no['codes']], 'refusal, codes filtered');
    $same(false, WebDecoy_Challenge_Fallback::interpret(200, ['success' => 'true'], 'shop.example.com')['ok'], 'success must be boolean true');
    foreach ([[500, ['success' => true]], [503, null], [0, null], [429, ['success' => false]], [200, null]] as [$status, $body]) {
        $same(true, WebDecoy_Challenge_Fallback::interpret($status, $body, 'shop.example.com')['unreachable'], "status {$status} is unreachable, so the checkbox takes over");
    }
    $observe = WebDecoy_Challenge_Fallback::interpret(200, ['success' => true, 'would_reject' => true, 'mode' => 'observe'], 'shop.example.com');
    $same([true, true], [$observe['ok'], $observe['would_reject']], 'observe mode is the owner\'s choice and is honoured');
});

$t('wiring: score challenges start silent, tripwire challenges never do', function () use ($true) {
    $main = (string) file_get_contents(dirname(__DIR__) . '/webdecoy.php');
    $true(strpos($main, '$this->serve_challenge_page($ip, true, ') !== false, 'score-based challenge is silent');
    $tripwire = substr($main, strpos($main, "if (\$mode === 'challenge') {"), 300);
    $true(strpos($tripwire, '$this->serve_challenge_page($ip, false, ') !== false, 'tripwire challenge is visible only');
    $verify = substr($main, strpos($main, 'public function ajax_pow_verify'), 4000);
    $true(strpos($verify, "if (\$this->visible_fallback() === 'fcaptcha') {") !== false, 'the checkbox cannot be used to skip FCaptcha');
    $true(strpos($verify, 'WebDecoy_Challenge_Fallback::interacted($behavioral)') !== false, 'the checkbox needs interaction');
    $true(strpos($main, "? \$this->encrypt_value(\$fcaptcha_secret)") !== false, 'the FCaptcha secret is stored encrypted');
    $unreachable = substr($main, strpos($main, 'public function ajax_fcaptcha_unreachable'), 900);
    $true(strpos($unreachable, 'confirm_unreachable') !== false, 'the checkbox takes over only after the server confirms FCaptcha is down');
});

$t('the page\'s SHA-256 matches PHP, or no challenge can ever be solved', function () use ($same, $true) {
    $js = (string) file_get_contents(dirname(__DIR__) . '/public/js/webdecoy-challenge.js');
    $true(strpos($js, 'bitLen >>> (i * 8)) & 255);') === false || strpos($js, 'hiLen') !== false, 'no 64-bit shift of bitLen (JS shifts are mod 32)');
    $node = trim((string) shell_exec('command -v node 2>/dev/null'));
    if ($node === '') {
        echo "    (node not found: hash comparison skipped)\n";
        return;
    }
    $inputs = ['abc', '3fa19f270a949503' . '0', '3fa19f270a949503' . '16777215', str_repeat('a', 55), str_repeat('b', 56), str_repeat('c', 64), str_repeat('d', 119)];
    $script = 'const src=require("fs").readFileSync(process.argv[1],"utf8");'
        . 'const m=src.match(/var workerCode = \\[([\\s\\S]*?)\\]\\.join/);'
        . 'const code=eval("["+m[1].replace(/^\\s*\\/\\/.*$/mg,"")+"]").join("\\n");'
        . 'const sha=new Function(code.replace(/self\\.onmessage[\\s\\S]*?\\n\\};\\n/,"")+";return sha256;")();'
        . 'process.stdout.write(JSON.stringify(JSON.parse(process.argv[2]).map(sha)));';
    $cmd = escapeshellarg($node) . ' -e ' . escapeshellarg($script) . ' ' . escapeshellarg(dirname(__DIR__) . '/public/js/webdecoy-challenge.js') . ' ' . escapeshellarg((string) json_encode($inputs));
    $out = json_decode((string) shell_exec($cmd), true);
    $same(array_map(function ($s) { return hash('sha256', $s); }, $inputs), $out, 'worker hashes equal PHP hash()');
});
