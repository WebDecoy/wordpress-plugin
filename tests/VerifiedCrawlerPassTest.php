<?php

declare(strict_types=1);

/**
 * Verified crawlers the site allows are never blocked by the browser scanner.
 *
 * Googlebot and Semrush Site Audit render pages in headless Chrome, so the
 * browser scanner scores them as automation. The AJAX report used to block
 * their IP without asking whether "Allow search engine bots" covered them,
 * and the next crawl got a 403. Both the report handler and the IP-block
 * check now ask WebDecoy_Detector::analyze(), the same decision the
 * server-side path makes.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
if (!function_exists('get_transient')) {
    function get_transient($key) { return false; }
}
if (!function_exists('set_transient')) {
    function set_transient($key, $value, $ttl = 0) { return true; }
}
if (!function_exists('esc_url_raw')) {
    function esc_url_raw($url) { return (string) $url; }
}
if (!function_exists('is_user_logged_in')) {
    function is_user_logged_in() { return false; }
}
if (!function_exists('is_admin')) {
    function is_admin() { return false; }
}
if (!function_exists('wp_doing_ajax')) {
    function wp_doing_ajax() { return false; }
}
if (!function_exists('wp_doing_cron')) {
    function wp_doing_cron() { return false; }
}
if (!isset($GLOBALS['__wd_opts'])) {
    $GLOBALS['__wd_opts'] = [];
}
if (!function_exists('get_option')) {
    function get_option($k, $d = false)
    {
        return $GLOBALS['__wd_opts'][$k] ?? $d;
    }
}
foreach (['DetectionResult', 'AgentRegistry', 'GoodBotList', 'RouteResolution', 'SignalCollector', 'MitreMapping', 'BotDetector'] as $class) {
    $file = dirname(__DIR__) . '/sdk/src/' . $class . '.php';
    if (is_file($file)) {
        require_once $file;
    }
}
require_once dirname(__DIR__) . '/includes/class-webdecoy-detector.php';

/** Answers reverse DNS without the network. */
class VerifiedCrawlerDnsStub extends \WebDecoy\GoodBotList
{
    /** @var bool */
    private $verified;

    public function __construct(bool $verified)
    {
        $this->verified = $verified;
    }

    public function verifyBotIP(string $userAgent, string $ip): array
    {
        return ['verified' => $this->verified, 'hostname' => null, 'reason' => 'stub'];
    }
}

const VERIFIED_CRAWLER_GOOGLE_WRS = 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/131.0.6778.204 Safari/537.36';
const VERIFIED_CRAWLER_SEMRUSH_AUDIT = 'Mozilla/5.0 (compatible; SiteAuditBot/0.97; +http://www.semrush.com/bot.html)';

/** What the plugin's is_allowed_good_bot() decides for this request. */
function verified_crawler_allowed(string $ua, bool $dnsVerifies, array $options = []): bool
{
    $result = verified_crawler_result($ua, $dnsVerifies, $options);
    return $result !== null && $result->isGoodBot();
}

/** Would an existing IP block let this request through? */
function verified_crawler_passes_block(string $ua, bool $dnsVerifies, array $options = []): bool
{
    $result = verified_crawler_result($ua, $dnsVerifies, $options);
    return $result !== null && WebDecoy_Detector::passes_ip_block($result);
}

function verified_crawler_result(string $ua, bool $dnsVerifies, array $options = []): ?\WebDecoy\DetectionResult
{
    $saved = $_SERVER;
    $_SERVER = ['HTTP_USER_AGENT' => $ua, 'REMOTE_ADDR' => '192.178.4.3', 'REQUEST_URI' => '/wp-admin/admin-ajax.php'];
    try {
        $detector = new WebDecoy_Detector($options + ['allow_search_engines' => true]);
        $prop = new ReflectionProperty(\WebDecoy\BotDetector::class, 'goodBotList');
        if (PHP_VERSION_ID < 80100) {
            $prop->setAccessible(true);
        }
        $prop->setValue($detector->get_sdk_detector(), new VerifiedCrawlerDnsStub($dnsVerifies));
        if ($detector->identify_bot() === null) {
            return null;
        }
        return $detector->analyze();
    } finally {
        $_SERVER = $saved;
    }
}

TestRunner::test('a verified Googlebot render passes when search engines are allowed', function () {
    TestRunner::assertTrue(verified_crawler_allowed(VERIFIED_CRAWLER_GOOGLE_WRS, true));
});

TestRunner::test('a Googlebot claim whose address does not verify is still blockable', function () {
    TestRunner::assertTrue(!verified_crawler_allowed(VERIFIED_CRAWLER_GOOGLE_WRS, false));
});

TestRunner::test('turning off "Allow search engine bots" lets the scanner block Googlebot', function () {
    TestRunner::assertTrue(!verified_crawler_allowed(VERIFIED_CRAWLER_GOOGLE_WRS, true, ['allow_search_engines' => false]));
});

TestRunner::test('Semrush Site Audit passes as an SEO crawler', function () {
    TestRunner::assertTrue(verified_crawler_allowed(VERIFIED_CRAWLER_SEMRUSH_AUDIT, true));
});

TestRunner::test('a headless browser with no crawler identity is still blockable', function () {
    TestRunner::assertTrue(!verified_crawler_allowed('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36', true));
});

TestRunner::test('an existing IP block lifts only for a crawler whose address verifies', function () {
    TestRunner::assertTrue(verified_crawler_passes_block(VERIFIED_CRAWLER_GOOGLE_WRS, true), 'verified Googlebot');
    TestRunner::assertTrue(!verified_crawler_passes_block(VERIFIED_CRAWLER_GOOGLE_WRS, false), 'Googlebot claim that fails DNS');
    TestRunner::assertTrue(!verified_crawler_passes_block(VERIFIED_CRAWLER_SEMRUSH_AUDIT, true), 'Semrush publishes no DNS: the UA alone lifts nothing');
    TestRunner::assertTrue(!verified_crawler_passes_block('curl/8.14.1', true, ['allow_social_bots' => true]), 'curl, even with social bots allowed');
    TestRunner::assertTrue(!verified_crawler_passes_block('Wget/1.21.4', true, ['allow_social_bots' => true]), 'Wget');
    TestRunner::assertTrue(!verified_crawler_passes_block('Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)', true), 'a monitoring UA');
    TestRunner::assertTrue(!verified_crawler_passes_block(VERIFIED_CRAWLER_SEMRUSH_AUDIT, true, ['custom_allowlist' => ['SiteAuditBot']]), 'naming it in the bot allowlist is still only a UA');
});

TestRunner::test('both automatic IP-block paths ask the allowed-good-bot question', function () {
    $src = (string) file_get_contents(dirname(__DIR__) . '/webdecoy.php');

    $start = strpos($src, 'public function ajax_client_detection(');
    $end = strpos($src, 'private function is_detection_rate_limited(', (int) $start);
    TestRunner::assertTrue($start !== false && $end !== false, 'ajax_client_detection found');
    $handler = substr($src, (int) $start, (int) $end - (int) $start);
    $guard = strpos($handler, '!$this->is_allowed_good_bot()');
    $block = strpos($handler, '$this->enforce_block(');
    TestRunner::assertTrue($guard !== false && $block !== false && $guard < $block, 'browser report checks the crawler before blocking');

    TestRunner::assertTrue(
        strpos($src, '$blocker->is_blocked($ip) && !$this->enforcement_suppressed() && !$this->is_verified_allowed_crawler()') !== false,
        'an existing IP block lifts only for a DNS-verified crawler, never on User-Agent alone'
    );
});
