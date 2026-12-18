<?php

declare(strict_types=1);

/**
 * Two-factor login: TOTP codes, backup codes, encryption, the QR encoder,
 * per-user state, and how the login step is wired.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
if (!defined('AUTH_KEY')) {
    define('AUTH_KEY', 'two-factor-test-key');
}

// In-memory user meta and simple password hashing, only when no earlier test
// defined them.
$GLOBALS['wd2fa_meta'] = [];
if (!function_exists('get_user_meta')) {
    function get_user_meta($id, $key = '', $single = false)
    {
        return $GLOBALS['wd2fa_meta'][$id][$key] ?? '';
    }
}
if (!function_exists('update_user_meta')) {
    function update_user_meta($id, $key, $value)
    {
        $GLOBALS['wd2fa_meta'][$id][$key] = $value;
        return true;
    }
}
if (!function_exists('delete_user_meta')) {
    function delete_user_meta($id, $key)
    {
        unset($GLOBALS['wd2fa_meta'][$id][$key]);
        return true;
    }
}
if (!function_exists('wp_hash_password')) {
    function wp_hash_password($plain)
    {
        return password_hash($plain, PASSWORD_DEFAULT);
    }
}
if (!function_exists('wp_check_password')) {
    function wp_check_password($plain, $hash)
    {
        return password_verify($plain, $hash);
    }
}

require_once dirname(__DIR__) . '/includes/class-webdecoy-two-factor.php';
require_once dirname(__DIR__) . '/includes/class-webdecoy-qr.php';

$t = ['TestRunner', 'test'];
$same = ['TestRunner', 'assertSame'];
$true = ['TestRunner', 'assertTrue'];

echo "\nTwo-factor: codes\n";

$t('codes match the RFC 6238 test vectors', function () use ($same) {
    $secret = '12345678901234567890';
    // RFC 6238 appendix B (SHA-1), last six digits.
    foreach ([59 => '287082', 1111111109 => '081804', 1111111111 => '050471', 1234567890 => '005924', 2000000000 => '279037', 20000000000 => '353130'] as $time => $code) {
        $same($code, WebDecoy_Two_Factor::code_at($secret, intdiv($time, 30)), "T={$time}");
    }
});

$t('base32 round-trips and matches the standard alphabet', function () use ($same, $true) {
    $same('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', WebDecoy_Two_Factor::base32_encode('12345678901234567890'), 'encode');
    $same('12345678901234567890', WebDecoy_Two_Factor::base32_decode('gezd gnbv gy3t qojq gezd gnbv gy3t qojq'), 'decode ignores case and spaces');
    $same(null, WebDecoy_Two_Factor::base32_decode('NOT1BASE32'), 'garbage');
    $secret = WebDecoy_Two_Factor::generate_secret();
    $true(strlen($secret) === 32 && strlen((string) WebDecoy_Two_Factor::base32_decode($secret)) === 20, '160-bit secrets');
    $true($secret !== WebDecoy_Two_Factor::generate_secret(), 'random');
});

$t('a code is accepted for one step either side, and only once', function () use ($same) {
    $secret = '12345678901234567890';
    $now = 1800000000;
    $step = intdiv($now, 30);
    $code = WebDecoy_Two_Factor::code_at($secret, $step);
    $same($step, WebDecoy_Two_Factor::match_code($secret, $code, $now), 'current');
    $same($step - 1, WebDecoy_Two_Factor::match_code($secret, WebDecoy_Two_Factor::code_at($secret, $step - 1), $now), 'previous (clock behind)');
    $same($step + 1, WebDecoy_Two_Factor::match_code($secret, WebDecoy_Two_Factor::code_at($secret, $step + 1), $now), 'next (clock ahead)');
    $same(null, WebDecoy_Two_Factor::match_code($secret, WebDecoy_Two_Factor::code_at($secret, $step - 2), $now), 'two steps old');
    $same(null, WebDecoy_Two_Factor::match_code($secret, WebDecoy_Two_Factor::code_at($secret, $step + 2), $now), 'two steps ahead');
    $same(null, WebDecoy_Two_Factor::match_code($secret, $code, $now, $step), 'the same code again');
    $same(null, WebDecoy_Two_Factor::match_code($secret, WebDecoy_Two_Factor::code_at($secret, $step - 1), $now, $step), 'an older code after a newer one');
    $same($step, WebDecoy_Two_Factor::match_code($secret, substr($code, 0, 3) . ' ' . substr($code, 3), $now), 'a space in the middle is fine');
    $same(null, WebDecoy_Two_Factor::match_code($secret, 'abcdef', $now), 'not digits');
    $same(null, WebDecoy_Two_Factor::match_code($secret, '', $now), 'empty');
});

$t('the setup address is what authenticator apps read', function () use ($same) {
    $same(
        'otpauth://totp/My%20Shop:jo%40example.com?secret=ABC&issuer=My%20Shop&algorithm=SHA1&digits=6&period=30',
        WebDecoy_Two_Factor::otpauth_uri('ABC', 'jo@example.com', 'My Shop')
    );
});

echo "\nTwo-factor: backup codes and encryption\n";

$t('backup codes are unique, readable, and matched loosely', function () use ($same, $true) {
    $codes = WebDecoy_Two_Factor::generate_backup_codes();
    $same(10, count(array_unique($codes)), 'ten different codes');
    $true((bool) preg_match('/^[a-hjkmnp-z2-9]{4}-[a-hjkmnp-z2-9]{4}$/', $codes[0]), 'xxxx-xxxx without look-alike characters');
    $hashes = array_map(function ($c) {
        return password_hash(WebDecoy_Two_Factor::normalize_backup_code($c), PASSWORD_DEFAULT);
    }, $codes);
    $check = function ($plain, $hash) {
        return password_verify($plain, $hash);
    };
    $same(3, WebDecoy_Two_Factor::match_backup_code(strtoupper(str_replace('-', ' ', $codes[3])), $hashes, $check), 'case, spaces and dashes ignored');
    $same(null, WebDecoy_Two_Factor::match_backup_code('aaaa-aaaa', $hashes, $check), 'unknown code');
    $same(null, WebDecoy_Two_Factor::match_backup_code(substr($codes[0], 0, 6), $hashes, $check), 'a short prefix never matches');
});

$t('secrets are encrypted, and a changed key is detected', function () use ($same, $true) {
    $key = hash('sha256', 'k1', true);
    $stored = WebDecoy_Two_Factor::encrypt('GEZDGNBVGY3TQOJQ', $key);
    $true(strpos($stored, 'g1:') === 0 && strpos($stored, 'GEZDGNBV') === false, 'not stored in the clear');
    $same('GEZDGNBVGY3TQOJQ', WebDecoy_Two_Factor::decrypt($stored, $key), 'round trip');
    $same(null, WebDecoy_Two_Factor::decrypt($stored, hash('sha256', 'k2', true)), 'another key: refused, not garbage');
    $raw = base64_decode(substr($stored, 3));
    $raw[strlen($raw) - 1] = chr(ord($raw[strlen($raw) - 1]) ^ 1);
    $same(null, WebDecoy_Two_Factor::decrypt('g1:' . base64_encode($raw), $key), 'tampered: refused');
    $true($stored !== WebDecoy_Two_Factor::encrypt('GEZDGNBVGY3TQOJQ', $key), 'a fresh IV every time');
});

echo "\nTwo-factor: per-user state\n";

$t('setup, login with a code, backup codes used once, turning off', function () use ($same, $true) {
    $GLOBALS['wd2fa_meta'] = [];
    $uid = 7;
    $now = 1800000000;
    $same(false, WebDecoy_Two_Factor::is_enabled($uid), 'off to start');
    $secret = WebDecoy_Two_Factor::pending_secret($uid);
    $same($secret, WebDecoy_Two_Factor::pending_secret($uid), 'the setup secret stays the same between page loads');
    $bytes = (string) WebDecoy_Two_Factor::base32_decode($secret);

    $same(null, WebDecoy_Two_Factor::enable($uid, '000000' === WebDecoy_Two_Factor::code_at($bytes, intdiv($now, 30)) ? '111111' : '000000', $now), 'a wrong code does not turn it on');
    $same(false, WebDecoy_Two_Factor::is_enabled($uid), 'still off');
    $codes = WebDecoy_Two_Factor::enable($uid, WebDecoy_Two_Factor::code_at($bytes, intdiv($now, 30)), $now);
    $true(is_array($codes) && count($codes) === 10, 'on, with ten backup codes');
    $true(WebDecoy_Two_Factor::is_enabled($uid), 'on');
    $same('', get_user_meta($uid, WebDecoy_Two_Factor::META_PENDING, true), 'setup secret removed');
    $true(strpos((string) get_user_meta($uid, WebDecoy_Two_Factor::META_SECRET, true), $secret) === false, 'stored secret is encrypted');

    $same(null, WebDecoy_Two_Factor::verify_login_code($uid, WebDecoy_Two_Factor::code_at($bytes, intdiv($now, 30)), $now), 'the code used for setup cannot log in');
    $later = $now + 60;
    $same('totp', WebDecoy_Two_Factor::verify_login_code($uid, WebDecoy_Two_Factor::code_at($bytes, intdiv($later, 30)), $later), 'a new code logs in');
    $same(null, WebDecoy_Two_Factor::verify_login_code($uid, WebDecoy_Two_Factor::code_at($bytes, intdiv($later, 30)), $later), 'and only once');

    $same('backup', WebDecoy_Two_Factor::verify_login_code($uid, $codes[0], $later), 'a backup code logs in');
    $same(null, WebDecoy_Two_Factor::verify_login_code($uid, $codes[0], $later), 'a backup code works once');
    $same(9, WebDecoy_Two_Factor::backup_codes_left($uid), 'nine left');

    $fresh = WebDecoy_Two_Factor::regenerate_backup_codes($uid);
    $same(null, WebDecoy_Two_Factor::verify_login_code($uid, $codes[1], $later), 'old backup codes stop working after making new ones');
    $same('backup', WebDecoy_Two_Factor::verify_login_code($uid, $fresh[1], $later), 'new ones work');

    WebDecoy_Two_Factor::disable($uid);
    $same(false, WebDecoy_Two_Factor::is_enabled($uid), 'off');
    $same([], $GLOBALS['wd2fa_meta'][$uid] ?? [], 'every trace removed');
});

$t('when the secret cannot be read, backup codes still work', function () use ($same) {
    $GLOBALS['wd2fa_meta'] = [];
    $uid = 8;
    $now = 1800000000;
    $bytes = (string) WebDecoy_Two_Factor::base32_decode(WebDecoy_Two_Factor::pending_secret($uid));
    $codes = WebDecoy_Two_Factor::enable($uid, WebDecoy_Two_Factor::code_at($bytes, intdiv($now, 30)), $now);
    // As if the site's keys changed.
    update_user_meta($uid, WebDecoy_Two_Factor::META_SECRET, WebDecoy_Two_Factor::encrypt('GEZDGNBVGY3TQOJQ', hash('sha256', 'old key', true)));
    $same(null, WebDecoy_Two_Factor::secret_bytes($uid), 'secret unreadable');
    $same(true, WebDecoy_Two_Factor::is_enabled($uid), 'still on: never fails open');
    $later = $now + 90;
    $same(null, WebDecoy_Two_Factor::verify_login_code($uid, WebDecoy_Two_Factor::code_at($bytes, intdiv($later, 30)), $later), 'app codes refused');
    $same('backup', WebDecoy_Two_Factor::verify_login_code($uid, $codes[2], $later), 'backup code accepted');
});

echo "\nTwo-factor: QR code\n";

$t('the QR encoder is stable and sized by content', function () use ($same, $true) {
    $uri = 'otpauth://totp/Example%20Site:admin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example%20Site&algorithm=SHA1&digits=6&period=30';
    $m = WebDecoy_QR::matrix($uri);
    $rows = array_map(function ($r) {
        return implode('', array_map(function ($b) {
            return $b ? '1' : '0';
        }, $r));
    }, $m);
    // This exact grid was decoded by a real QR reader (CoreImage) when the
    // encoder was written; any change to the encoder must be re-verified.
    $same(['n' => 49, 'sha1' => '00f3bd2e97ed64a0bc5710861260eb12fd159b7f'], ['n' => count($m), 'sha1' => sha1(implode("\n", $rows))], 'golden grid (version 8)');
    $same(21, count(WebDecoy_QR::matrix('x')), 'one byte: version 1');
    $same(77, count(WebDecoy_QR::matrix(str_repeat('x', 412))), '412 bytes: version 15');
    $same([], WebDecoy_QR::matrix(str_repeat('x', 413)), 'too long: nothing, not a broken code');
    $svg = WebDecoy_QR::svg('x');
    $true(strpos($svg, '<svg ') === 0 && strpos($svg, '<path fill="#000" d="M') !== false, 'renders as SVG');
    $same('', WebDecoy_QR::svg(str_repeat('x', 413)), 'too long: no SVG');
});

$t('the login token survives the trip through the address bar', function () use ($same, $true) {
    if (!class_exists('WebDecoy_Two_Factor_Login')) {
        require_once dirname(__DIR__) . '/includes/class-webdecoy-two-factor-login.php';
    }
    $same('eijxJ7i68WnyUECB31KWI29j19SFlF4bgvGXebbW', WebDecoy_Two_Factor_Login::clean_token('eijxJ7i68WnyUECB31KWI29j19SFlF4bgvGXebbW'), 'mixed case kept');
    $same('abcscript123', WebDecoy_Two_Factor_Login::clean_token('abc<script>/123'), 'anything but letters and digits removed');
    $login = (string) file_get_contents(dirname(__DIR__) . '/includes/class-webdecoy-two-factor-login.php');
    $true(strpos($login, "self::clean_token(sanitize_text_field(wp_unslash(\$_REQUEST['wd2fa'])))") !== false, 'the code step reads the token with it');
});

$t('wiring', function () use ($true) {
    $root = dirname(__DIR__);
    $main = (string) file_get_contents($root . '/webdecoy.php');
    $login = (string) file_get_contents($root . '/includes/class-webdecoy-two-factor-login.php');
    $true(strpos($login, "add_filter('authenticate', [\$this, 'gate'], PHP_INT_MAX, 3);") !== false && strpos($main, "add_filter('authenticate', [\$this, 'enforce_login_lockout'], 99, 3);") !== false, 'the code step comes after the password check and the lockout');
    $gate = substr($login, strpos($login, 'public function gate'), 2400);
    $true(strpos($gate, '$this->app_password_user === (int) $user->ID') !== false && strpos($gate, '$this->app_password_user = 0;') !== false, 'an application password excuses only the login it authenticated');
    $true(strpos($gate, 'did_action(') === false, 'never a request-wide flag: a later password-only login in the same request is still refused');
    $true(strpos($gate, 'XMLRPC_REQUEST') !== false && strpos($gate, 'new \\WP_Error(') !== false, 'XML-RPC with a password alone is refused');
    $step = substr($login, strpos($login, 'public function step'), 3200);
    $true(strpos($step, '($this->refuse)($user)') !== false, 'a locked-out address cannot use the code step');
    $true(strpos($step, "do_action('wp_login_failed'") !== false, 'wrong codes count toward the lockout');
    $true(strpos($step, 'self::MAX_ATTEMPTS') !== false && strpos($step, 'wp_verify_nonce(') !== false, 'attempts capped; form nonce checked');
    $true(strpos($step, "header('Referrer-Policy: no-referrer')") !== false, 'the token never leaks in a Referer');
    $complete = substr($login, strpos($login, 'private function complete'), 900);
    $true(strpos($complete, 'wp_set_auth_cookie') !== false && strpos($complete, "do_action('wp_login'") !== false, 'only a correct code logs in, and fires wp_login');
    $true(strpos($login, 'wp_kses(WebDecoy_QR::svg($uri), self::svg_tags())') !== false, 'the QR code is drawn locally and filtered');
    $true(strpos($main, "'two_factor' => true,") !== false && strpos($main, "'two_factor_require_admins' => false,") !== false, 'offered by default, never required by default');
    $uninstall = (string) file_get_contents($root . '/uninstall.php');
    $true(strpos($uninstall, "'webdecoy_2fa_secret'") !== false && strpos($uninstall, "delete_metadata('user', 0, \$webdecoy_meta_key, '', true)") !== false, 'uninstall removes two-factor state');
});
