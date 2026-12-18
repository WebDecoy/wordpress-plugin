<?php
/**
 * Security headers: nosniff, Referrer-Policy, framing protection, HSTS and a
 * starter Content-Security-Policy that does not restrict scripts or styles.
 *
 * Which headers to send is a pure function (headers()) so it can be tested;
 * send() emits them, never replacing a header the server or another plugin
 * already set.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

class WebDecoy_Security_Headers
{
    /** HSTS lifetime: one year. No includeSubDomains or preload: both are hard to undo. */
    public const HSTS_MAX_AGE = 31536000;

    /** The settings that turn each header on. */
    public const OPTIONS = ['header_nosniff', 'header_referrer', 'header_frame', 'header_hsts', 'header_csp'];

    /**
     * The headers to send for one response.
     *
     * @param array<string,mixed> $options  plugin options
     * @param array<string,bool>  $context  https, embed (a post shown inside another site),
     *                                      admin (wp-admin or wp-login.php, where WordPress itself
     *                                      already sends X-Frame-Options)
     * @param string[]            $existing header names already set, any case
     * @return array<string,string> name => value
     */
    public static function headers(array $options, array $context, array $existing = []): array
    {
        $https = !empty($context['https']);
        $embed = !empty($context['embed']);
        $admin = !empty($context['admin']);

        $out = [];
        if (!empty($options['header_nosniff'])) {
            $out['X-Content-Type-Options'] = 'nosniff';
        }
        if (!empty($options['header_referrer'])) {
            $out['Referrer-Policy'] = 'strict-origin-when-cross-origin';
        }
        // Embeds exist to be framed by other sites; wp-admin already has it.
        if (!empty($options['header_frame']) && !$embed && !$admin) {
            $out['X-Frame-Options'] = 'SAMEORIGIN';
        }
        // Over plain HTTP the header is ignored by browsers and would only
        // mislead.
        if (!empty($options['header_hsts']) && $https) {
            $out['Strict-Transport-Security'] = 'max-age=' . self::HSTS_MAX_AGE;
        }
        if (!empty($options['header_csp'])) {
            $csp = ["base-uri 'self'", "object-src 'none'"];
            if (!empty($options['header_frame']) && !$embed && !$admin) {
                $csp[] = "frame-ancestors 'self'";
            }
            if ($https) {
                $csp[] = 'upgrade-insecure-requests';
            }
            $out['Content-Security-Policy'] = implode('; ', $csp);
        }

        $taken = array_map('strtolower', $existing);
        foreach (array_keys($out) as $name) {
            if (in_array(strtolower($name), $taken, true)) {
                unset($out[$name]);
            }
        }
        return $out;
    }

    /** Header names already set on this response. @return string[] */
    public static function existing(): array
    {
        $names = [];
        foreach (headers_list() as $line) {
            $names[] = trim((string) strstr($line, ':', true));
        }
        return $names;
    }

    /**
     * @param array<string,mixed> $options
     */
    public static function send(array $options, bool $admin): void
    {
        if (headers_sent()) {
            return;
        }
        $context = [
            'https' => is_ssl(),
            'embed' => !$admin && function_exists('is_embed') && is_embed(),
            'admin' => $admin,
        ];
        foreach (self::headers($options, $context, self::existing()) as $name => $value) {
            header($name . ': ' . $value);
        }
    }

    /** @param array<string,mixed> $options */
    public static function any_enabled(array $options): bool
    {
        foreach (self::OPTIONS as $key) {
            if (!empty($options[$key])) {
                return true;
            }
        }
        return false;
    }
}
