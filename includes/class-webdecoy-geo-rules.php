<?php

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Country and ASN blocking, without writing rule expressions.
 *
 * The owner picks countries and networks (each with an optional end date);
 * this compiles them into one filter-rule expression, so they run through
 * the same rule engine, monitor-mode gate and block page as every other
 * rule rather than a second matcher.
 *
 * Where the country comes from (one answer, used by every ip.country rule):
 *  1. WebDecoy Cloud IP enrichment, on a connected plan that includes it;
 *  2. otherwise Cloudflare's CF-IPCountry header, but only when the site is
 *     set as behind Cloudflare and the connection really came from a
 *     Cloudflare address, since any client can send the header itself.
 * ASN comes from Cloud enrichment only.
 */
class WebDecoy_Geo_Rules
{
    /** Most entries kept per list. */
    private const MAX_ENTRIES = 300;

    /**
     * ISO 3166-1 alpha-2 codes, the values Cloudflare and Cloud enrichment
     * both use. Display names come from PHP intl when it is installed.
     *
     * @var string[]
     */
    public const COUNTRY_CODES = [
        'AD', 'AE', 'AF', 'AG', 'AI', 'AL', 'AM', 'AO', 'AQ', 'AR', 'AS', 'AT', 'AU', 'AW', 'AX', 'AZ',
        'BA', 'BB', 'BD', 'BE', 'BF', 'BG', 'BH', 'BI', 'BJ', 'BL', 'BM', 'BN', 'BO', 'BQ', 'BR', 'BS',
        'BT', 'BV', 'BW', 'BY', 'BZ', 'CA', 'CC', 'CD', 'CF', 'CG', 'CH', 'CI', 'CK', 'CL', 'CM', 'CN',
        'CO', 'CR', 'CU', 'CV', 'CW', 'CX', 'CY', 'CZ', 'DE', 'DJ', 'DK', 'DM', 'DO', 'DZ', 'EC', 'EE',
        'EG', 'EH', 'ER', 'ES', 'ET', 'FI', 'FJ', 'FK', 'FM', 'FO', 'FR', 'GA', 'GB', 'GD', 'GE', 'GF',
        'GG', 'GH', 'GI', 'GL', 'GM', 'GN', 'GP', 'GQ', 'GR', 'GS', 'GT', 'GU', 'GW', 'GY', 'HK', 'HM',
        'HN', 'HR', 'HT', 'HU', 'ID', 'IE', 'IL', 'IM', 'IN', 'IO', 'IQ', 'IR', 'IS', 'IT', 'JE', 'JM',
        'JO', 'JP', 'KE', 'KG', 'KH', 'KI', 'KM', 'KN', 'KP', 'KR', 'KW', 'KY', 'KZ', 'LA', 'LB', 'LC',
        'LI', 'LK', 'LR', 'LS', 'LT', 'LU', 'LV', 'LY', 'MA', 'MC', 'MD', 'ME', 'MF', 'MG', 'MH', 'MK',
        'ML', 'MM', 'MN', 'MO', 'MP', 'MQ', 'MR', 'MS', 'MT', 'MU', 'MV', 'MW', 'MX', 'MY', 'MZ', 'NA',
        'NC', 'NE', 'NF', 'NG', 'NI', 'NL', 'NO', 'NP', 'NR', 'NU', 'NZ', 'OM', 'PA', 'PE', 'PF', 'PG',
        'PH', 'PK', 'PL', 'PM', 'PN', 'PR', 'PS', 'PT', 'PW', 'PY', 'QA', 'RE', 'RO', 'RS', 'RU', 'RW',
        'SA', 'SB', 'SC', 'SD', 'SE', 'SG', 'SH', 'SI', 'SJ', 'SK', 'SL', 'SM', 'SN', 'SO', 'SR', 'SS',
        'ST', 'SV', 'SX', 'SY', 'SZ', 'TC', 'TD', 'TF', 'TG', 'TH', 'TJ', 'TK', 'TL', 'TM', 'TN', 'TO',
        'TR', 'TT', 'TV', 'TW', 'TZ', 'UA', 'UG', 'UM', 'US', 'UY', 'UZ', 'VA', 'VC', 'VE', 'VG', 'VI',
        'VN', 'VU', 'WF', 'WS', 'YE', 'YT', 'ZA', 'ZM', 'ZW',
    ];

    /**
     * Parse a country list: one entry per line, a code with an optional end
     * date ("CN", "CN until 2027-01-31" or "CN 2027-01-31"). Unknown codes and
     * malformed dates are dropped; a repeated code keeps the later end date.
     *
     * @param string|array<int, mixed> $input
     * @return array<int, array{value: string, until: string}>
     */
    public static function parse_countries($input): array
    {
        $out = [];
        foreach (self::entries($input) as [$token, $until]) {
            $code = strtoupper($token);
            if (!in_array($code, self::COUNTRY_CODES, true)) {
                continue;
            }
            $out[$code] = self::merge_until($out[$code] ?? null, $until);
        }
        return self::listed($out);
    }

    /**
     * Parse an ASN list: "AS16509", "16509", each with an optional end date.
     *
     * @param string|array<int, mixed> $input
     * @return array<int, array{value: int, until: string}>
     */
    public static function parse_asns($input): array
    {
        $out = [];
        foreach (self::entries($input) as [$token, $until]) {
            $number = preg_replace('/^AS/i', '', $token);
            if (!is_string($number) || !ctype_digit($number) || strlen($number) > 10) {
                continue;
            }
            $asn = (int) $number;
            if ($asn < 1 || $asn > 4294967295) {
                continue;
            }
            $out[$asn] = self::merge_until($out[$asn] ?? null, $until);
        }
        return self::listed($out);
    }

    /**
     * The values still in force on $today (YYYY-MM-DD, UTC). An entry whose
     * end date is today still applies today.
     *
     * @param array<int, array{value: string|int, until: string}> $entries
     * @return array<int, string|int>
     */
    public static function active(array $entries, string $today): array
    {
        $values = [];
        foreach ($entries as $entry) {
            if (!is_array($entry) || !isset($entry['value'])) {
                continue;
            }
            $until = (string) ($entry['until'] ?? '');
            if ($until !== '' && $until < $today) {
                continue;
            }
            $values[] = $entry['value'];
        }
        return $values;
    }

    /**
     * One filter-rule expression for the active countries and ASNs, or '' when
     * nothing is in force. ASNs are listed as numbers and strings, so the rule
     * matches whichever form enrichment returns.
     *
     * @param string[] $countries
     * @param int[]    $asns
     */
    public static function expression(array $countries, array $asns): string
    {
        $parts = [];
        $countries = array_values(array_filter($countries, static function ($c): bool {
            return is_string($c) && in_array($c, self::COUNTRY_CODES, true);
        }));
        if ($countries !== []) {
            $parts[] = 'ip.country in [' . implode(', ', array_map(static function (string $c): string {
                return '"' . $c . '"';
            }, $countries)) . ']';
        }
        $asns = array_values(array_filter($asns, static function ($a): bool {
            return is_int($a) && $a > 0;
        }));
        if ($asns !== []) {
            $items = [];
            foreach ($asns as $asn) {
                $items[] = (string) $asn;
                $items[] = '"' . $asn . '"';
            }
            $parts[] = 'ip.asn in [' . implode(', ', $items) . ']';
        }
        return implode(' or ', $parts);
    }

    /**
     * Enrichment from Cloudflare's country header, in the shape ip.country
     * reads, or null when the header cannot be trusted or says nothing.
     *
     * @param bool     $behind_cloudflare the owner set the site as behind Cloudflare
     * @param bool     $from_cloudflare   the connection came from a Cloudflare address
     * @param string   $header            the CF-IPCountry value
     * @return array<string, array<string, string>>|null
     */
    public static function cloudflare_enrichment(bool $behind_cloudflare, bool $from_cloudflare, string $header): ?array
    {
        if (!$behind_cloudflare || !$from_cloudflare) {
            return null;
        }
        $code = strtoupper(trim($header));
        // XX is "unknown" and T1 is Tor in Cloudflare's header; neither is a country.
        if (!in_array($code, self::COUNTRY_CODES, true)) {
            return null;
        }
        return ['location' => ['country' => $code]];
    }

    /** A country's display name in the admin's language, or the code. */
    public static function country_name(string $code, string $locale = 'en'): string
    {
        if (class_exists('Locale')) {
            $name = \Locale::getDisplayRegion('-' . $code, $locale);
            if (is_string($name) && $name !== '' && $name !== $code) {
                return $name;
            }
        }
        return $code;
    }

    /**
     * Render stored entries back into the textarea format.
     *
     * @param array<int, array{value: string|int, until: string}> $entries
     */
    public static function to_text(array $entries, bool $asn = false): string
    {
        $lines = [];
        foreach ($entries as $entry) {
            if (!is_array($entry) || !isset($entry['value'])) {
                continue;
            }
            $line = ($asn ? 'AS' : '') . $entry['value'];
            if (!empty($entry['until'])) {
                $line .= ' until ' . $entry['until'];
            }
            $lines[] = $line;
        }
        return implode("\n", $lines);
    }

    /**
     * Split input into [token, until] pairs.
     *
     * @param string|array<int, mixed> $input
     * @return array<int, array{0: string, 1: string}>
     */
    private static function entries($input): array
    {
        if (is_array($input)) {
            // Already-stored entries (a CLI write, or an option carried over).
            $lines = [];
            foreach ($input as $item) {
                if (is_array($item) && isset($item['value'])) {
                    $lines[] = $item['value'] . (empty($item['until']) ? '' : ' ' . $item['until']);
                } elseif (is_scalar($item)) {
                    $lines[] = (string) $item;
                }
            }
        } else {
            $lines = preg_split('/[\r\n,]+/', (string) $input) ?: [];
        }

        $pairs = [];
        foreach ($lines as $line) {
            $words = preg_split('/\s+/', trim((string) $line)) ?: [];
            $words = array_values(array_filter($words, 'strlen'));
            if ($words === []) {
                continue;
            }
            $token = $words[0];
            $rest = array_slice($words, 1);
            if (isset($rest[0]) && strtolower($rest[0]) === 'until') {
                array_shift($rest);
            }
            $until = '';
            if (isset($rest[0])) {
                $until = self::valid_date($rest[0]);
                if ($until === '') {
                    continue; // a date was given but is not one: drop rather than block forever
                }
            }
            $pairs[] = [$token, $until];
            if (count($pairs) >= self::MAX_ENTRIES) {
                break;
            }
        }
        return $pairs;
    }

    private static function valid_date(string $raw): string
    {
        if (preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $raw, $m) !== 1) {
            return '';
        }
        return checkdate((int) $m[2], (int) $m[3], (int) $m[1]) ? $raw : '';
    }

    /** No end date beats any end date; otherwise the later one wins. */
    private static function merge_until(?string $previous, string $until): string
    {
        if ($previous === null) {
            return $until;
        }
        if ($previous === '' || $until === '') {
            return '';
        }
        return max($previous, $until);
    }

    /**
     * @param array<string|int, string> $map value => until
     * @return array<int, array{value: string|int, until: string}>
     */
    private static function listed(array $map): array
    {
        $out = [];
        foreach ($map as $value => $until) {
            $out[] = ['value' => $value, 'until' => $until];
        }
        return $out;
    }
}
