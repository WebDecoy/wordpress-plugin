<?php

declare(strict_types=1);

/**
 * Country and network blocking: parsing the lists, end dates, the compiled
 * rule, where the country comes from, and the wiring into the rule engine.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
require_once dirname(__DIR__) . '/includes/class-webdecoy-geo-rules.php';
require_once dirname(__DIR__) . '/sdk/src/SignalCollector.php';

$t = ['TestRunner', 'test'];
$same = ['TestRunner', 'assertSame'];
$true = ['TestRunner', 'assertTrue'];

echo "\nCountry and network blocking: lists\n";

$t('country lines take a code and an optional end date', function () use ($same) {
    $same(
        [
            ['value' => 'CN', 'until' => ''],
            ['value' => 'RU', 'until' => '2027-01-31'],
            ['value' => 'KP', 'until' => '2027-02-01'],
        ],
        WebDecoy_Geo_Rules::parse_countries("cn\nRU until 2027-01-31\n\n KP 2027-02-01 ")
    );
});

$t('unknown codes and bad dates are dropped, never blocked forever', function () use ($same) {
    $same([], WebDecoy_Geo_Rules::parse_countries("XX\nT1\nUSA\nCN until 2027-02-30\nRU until soon"));
});

$t('a repeated code keeps the longer block', function () use ($same) {
    $same([['value' => 'CN', 'until' => '2027-06-01']], WebDecoy_Geo_Rules::parse_countries("CN until 2027-01-01\nCN until 2027-06-01"));
    $same([['value' => 'CN', 'until' => '']], WebDecoy_Geo_Rules::parse_countries("CN until 2027-01-01\nCN"));
});

$t('ASN lines accept AS16509 or 16509', function () use ($same) {
    $same(
        [['value' => 16509, 'until' => ''], ['value' => 14061, 'until' => '2027-03-31']],
        WebDecoy_Geo_Rules::parse_asns("AS16509\n14061 until 2027-03-31\nas0\nASX\n99999999999")
    );
});

$t('stored entries round-trip through the textarea format', function () use ($same) {
    $countries = WebDecoy_Geo_Rules::parse_countries("CN\nRU until 2027-01-31");
    $same("CN\nRU until 2027-01-31", WebDecoy_Geo_Rules::to_text($countries));
    $same($countries, WebDecoy_Geo_Rules::parse_countries($countries), 'already-stored arrays parse to themselves');
    $asns = WebDecoy_Geo_Rules::parse_asns('AS14061 until 2027-03-31');
    $same('AS14061 until 2027-03-31', WebDecoy_Geo_Rules::to_text($asns, true));
});

$t('an entry applies through its end date and not after', function () use ($same) {
    $entries = WebDecoy_Geo_Rules::parse_countries("CN\nRU until 2027-01-31");
    $same(['CN', 'RU'], WebDecoy_Geo_Rules::active($entries, '2027-01-31'));
    $same(['CN'], WebDecoy_Geo_Rules::active($entries, '2027-02-01'));
});

echo "\nCountry and network blocking: the rule\n";

$t('compiles to one expression the rule engine parses', function () use ($same, $true) {
    $expr = WebDecoy_Geo_Rules::expression(['CN', 'RU'], [16509]);
    $same('ip.country in ["CN", "RU"] or ip.asn in [16509, "16509"]', $expr);
    $rule = new \WebDecoy\Rules\FilterRule(['expression' => $expr]);
    $true($rule->needsEnrichment(), 'the rule asks for enrichment');
});

$t('nothing in force compiles to no rule', function () use ($same) {
    $same('', WebDecoy_Geo_Rules::expression([], []));
    $same('', WebDecoy_Geo_Rules::expression(['ZZ', 'cn"]or true or["'], [0, -5]));
});

/** Evaluate the compiled rule against an enrichment payload. */
function geo_denies(string $expr, ?array $enrichment): bool
{
    $engine = new \WebDecoy\Rules\RuleEngine([new \WebDecoy\Rules\FilterRule(['expression' => $expr])]);
    $ctx = new \WebDecoy\Rules\RuleContext('203.0.113.5', '/', 'GET', 'Mozilla/5.0', [], null, $enrichment);
    return !$engine->evaluate($ctx)->isAllowed();
}

$t('blocks a listed country or network and nothing else', function () use ($true) {
    $expr = WebDecoy_Geo_Rules::expression(['CN'], [14061]);
    $true(geo_denies($expr, ['location' => ['country' => 'CN']]), 'listed country');
    $true(geo_denies($expr, ['network' => ['asn' => 14061]]), 'listed ASN as a number');
    $true(geo_denies($expr, ['network' => ['asn' => '14061']]), 'listed ASN as a string');
    $true(!geo_denies($expr, ['location' => ['country' => 'US'], 'network' => ['asn' => 7922]]), 'other country and network');
    $true(!geo_denies($expr, null), 'no country data matches no one');
});

echo "\nCountry and network blocking: where the country comes from\n";

$t('Cloudflare\'s header counts only from a Cloudflare connection on a site set behind Cloudflare', function () use ($same) {
    $same(['location' => ['country' => 'CN']], WebDecoy_Geo_Rules::cloudflare_enrichment(true, true, 'cn'));
    $same(null, WebDecoy_Geo_Rules::cloudflare_enrichment(false, true, 'CN'), 'site not set behind Cloudflare');
    $same(null, WebDecoy_Geo_Rules::cloudflare_enrichment(true, false, 'CN'), 'header sent by the client itself');
    $same(null, WebDecoy_Geo_Rules::cloudflare_enrichment(true, true, 'XX'), 'unknown');
    $same(null, WebDecoy_Geo_Rules::cloudflare_enrichment(true, true, 'T1'), 'Tor is not a country');
});

$t('the Cloudflare range check is the shared IP matcher', function () use ($true) {
    $true(\WebDecoy\SignalCollector::ipInRanges('104.16.1.1', ['104.16.0.0/13']));
    $true(\WebDecoy\SignalCollector::ipInRanges('2606:4700::1', ['2606:4700::/32']));
    $true(!\WebDecoy\SignalCollector::ipInRanges('203.0.113.5', ['104.16.0.0/13']));
});

$t('the engine and the context use the geo rule and the Cloudflare fallback', function () use ($true) {
    $src = (string) file_get_contents(dirname(__DIR__) . '/webdecoy.php');
    $start = strpos($src, 'private function build_rule_engine(');
    $engine = substr($src, $start, strpos($src, "\n    /**", $start) - $start);
    $true(strpos($engine, 'WebDecoy_Geo_Rules::expression(') !== false, 'build_rule_engine compiles the lists');
    $true(strpos($engine, 'WebDecoy_Geo_Rules::active(') !== false, 'expired entries are left out');
    $start = strpos($src, 'private function build_rule_context(');
    $ctx = substr($src, $start, strpos($src, "\n    /**", $start) - $start);
    $true(strpos($ctx, 'cloudflare_country_enrichment()') !== false, 'context falls back to Cloudflare');
    $true(strpos($ctx, 'cloudflare_country_enrichment()') > strpos($ctx, '->enrich('), 'Cloud enrichment is asked first');
});
