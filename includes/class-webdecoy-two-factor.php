<?php
/**
 * Two-factor login: authenticator-app codes (TOTP, RFC 6238) and backup codes.
 *
 * The pure parts (codes, base32, encryption) are static so they can be tested
 * without WordPress. Per-user state lives in user meta:
 *   webdecoy_2fa_secret     encrypted authenticator secret; present = 2FA is on
 *   webdecoy_2fa_pending    encrypted secret shown during setup, not yet confirmed
 *   webdecoy_2fa_last_step  last accepted 30-second step, so a code works once
 *   webdecoy_2fa_backup     password hashes of the unused backup codes
 *   webdecoy_2fa_since      when it was turned on
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

class WebDecoy_Two_Factor
{
    public const META_SECRET = 'webdecoy_2fa_secret';
    public const META_PENDING = 'webdecoy_2fa_pending';
    public const META_LAST_STEP = 'webdecoy_2fa_last_step';
    public const META_BACKUP = 'webdecoy_2fa_backup';
    public const META_SINCE = 'webdecoy_2fa_since';
    public const META_KEYS = [self::META_SECRET, self::META_PENDING, self::META_LAST_STEP, self::META_BACKUP, self::META_SINCE];

    public const PERIOD = 30;
    public const DIGITS = 6;
    /** Accept the previous and next code too, for clock drift. */
    public const DRIFT_STEPS = 1;
    public const BACKUP_CODES = 10;

    private const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    /** Backup code alphabet: no 0/o, 1/l/i. */
    private const BACKUP_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';

    // ---------------------------------------------------------------------
    // Codes
    // ---------------------------------------------------------------------

    public static function base32_encode(string $bytes): string
    {
        $bits = '';
        foreach (str_split($bytes) as $ch) {
            $bits .= str_pad(decbin(ord($ch)), 8, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 5) as $chunk) {
            $out .= self::BASE32[(int) bindec(str_pad($chunk, 5, '0'))];
        }
        return $out;
    }

    /** Decoded bytes, or null when the text is not base32. Spaces and case are ignored. */
    public static function base32_decode(string $text): ?string
    {
        $text = strtoupper(str_replace([' ', '-', '='], '', $text));
        if ($text === '' || strspn($text, self::BASE32) !== strlen($text)) {
            return null;
        }
        $bits = '';
        foreach (str_split($text) as $ch) {
            $bits .= str_pad(decbin((int) strpos(self::BASE32, $ch)), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $out .= chr((int) bindec($byte));
            }
        }
        return $out;
    }

    /** A new random secret, base32 (160 bits, as authenticator apps expect). */
    public static function generate_secret(): string
    {
        return self::base32_encode(random_bytes(20));
    }

    /** The code for one 30-second step (RFC 6238, HMAC-SHA1). */
    public static function code_at(string $secret_bytes, int $step): string
    {
        $hash = hash_hmac('sha1', pack('N2', ($step >> 32) & 0xFFFFFFFF, $step & 0xFFFFFFFF), $secret_bytes, true);
        $offset = ord($hash[19]) & 0x0F;
        $value = ((ord($hash[$offset]) & 0x7F) << 24)
            | (ord($hash[$offset + 1]) << 16)
            | (ord($hash[$offset + 2]) << 8)
            | ord($hash[$offset + 3]);
        return str_pad((string) ($value % (10 ** self::DIGITS)), self::DIGITS, '0', STR_PAD_LEFT);
    }

    /**
     * The step a code matches, or null. A step at or before $last_step is
     * refused, so a code cannot be used twice (or an older one replayed).
     */
    public static function match_code(string $secret_bytes, string $code, int $now, int $last_step = 0): ?int
    {
        $code = preg_replace('/\s+/', '', $code);
        if (!is_string($code) || !preg_match('/^\d{' . self::DIGITS . '}$/', $code)) {
            return null;
        }
        $current = intdiv($now, self::PERIOD);
        for ($delta = -self::DRIFT_STEPS; $delta <= self::DRIFT_STEPS; $delta++) {
            $step = $current + $delta;
            if ($step > $last_step && hash_equals(self::code_at($secret_bytes, $step), $code)) {
                return $step;
            }
        }
        return null;
    }

    /** The otpauth:// address an authenticator app reads from the QR code. */
    public static function otpauth_uri(string $secret, string $account, string $issuer): string
    {
        $label = rawurlencode($issuer) . ':' . rawurlencode($account);
        return 'otpauth://totp/' . $label . '?secret=' . $secret . '&issuer=' . rawurlencode($issuer)
            . '&algorithm=SHA1&digits=' . self::DIGITS . '&period=' . self::PERIOD;
    }

    /** @return string[] Plain backup codes, formatted xxxx-xxxx. */
    public static function generate_backup_codes(int $count = self::BACKUP_CODES): array
    {
        $codes = [];
        $max = strlen(self::BACKUP_ALPHABET) - 1;
        while (count($codes) < $count) {
            $code = '';
            for ($i = 0; $i < 8; $i++) {
                $code .= self::BACKUP_ALPHABET[random_int(0, $max)];
            }
            $codes[] = substr($code, 0, 4) . '-' . substr($code, 4);
        }
        return array_values(array_unique($codes));
    }

    /** A backup code as typed, normalised: case, spaces and dashes ignored. */
    public static function normalize_backup_code(string $code): string
    {
        return strtolower((string) preg_replace('/[\s\-]+/', '', $code));
    }

    /**
     * Which stored hash a backup code matches, or null.
     *
     * @param string[] $hashes
     * @param callable(string, string): bool $check  (plain, hash) => matches
     */
    public static function match_backup_code(string $code, array $hashes, callable $check): ?int
    {
        $code = self::normalize_backup_code($code);
        if (strlen($code) !== 8) {
            return null;
        }
        foreach ($hashes as $i => $hash) {
            if (is_string($hash) && $check($code, $hash)) {
                return (int) $i;
            }
        }
        return null;
    }

    // ---------------------------------------------------------------------
    // Encryption at rest. AES-256-GCM, so a changed key is detected (null)
    // rather than producing a wrong secret.
    // ---------------------------------------------------------------------

    public static function encrypt(string $plain, string $key): string
    {
        if (!function_exists('openssl_encrypt')) {
            return 'raw:' . $plain;
        }
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($cipher === false) {
            return 'raw:' . $plain;
        }
        // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- binary ciphertext stored as text, not obfuscation.
        return 'g1:' . base64_encode($iv . $tag . $cipher);
    }

    public static function decrypt(string $stored, string $key): ?string
    {
        if (strpos($stored, 'raw:') === 0) {
            return substr($stored, 4);
        }
        if (strpos($stored, 'g1:') !== 0 || !function_exists('openssl_decrypt')) {
            return null;
        }
        // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- see encrypt().
        $data = base64_decode(substr($stored, 3), true);
        if ($data === false || strlen($data) < 29) {
            return null;
        }
        $plain = openssl_decrypt(substr($data, 28), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr($data, 0, 12), substr($data, 12, 16));
        return $plain === false ? null : $plain;
    }

    /** The site's key for 2FA secrets. Same source as the plugin's other secrets, separate context. */
    public static function site_key(): string
    {
        if (defined('AUTH_KEY') && AUTH_KEY !== '') {
            return hash('sha256', AUTH_KEY . 'webdecoy_2fa', true);
        }
        $key = get_option('webdecoy_encryption_key');
        if (!$key) {
            $key = wp_generate_password(64, true, true);
            update_option('webdecoy_encryption_key', $key, false);
        }
        return hash('sha256', $key . 'webdecoy_2fa', true);
    }

    // ---------------------------------------------------------------------
    // Per-user state
    // ---------------------------------------------------------------------

    public static function is_enabled(int $user_id): bool
    {
        return (string) get_user_meta($user_id, self::META_SECRET, true) !== '';
    }

    /**
     * The user's authenticator secret as bytes; null when it cannot be read
     * (the site's keys changed). Backup codes still work then.
     */
    public static function secret_bytes(int $user_id): ?string
    {
        $stored = (string) get_user_meta($user_id, self::META_SECRET, true);
        if ($stored === '') {
            return null;
        }
        $secret = self::decrypt($stored, self::site_key());
        return $secret === null ? null : self::base32_decode($secret);
    }

    /** The secret shown during setup, created on first view and kept until confirmed. */
    public static function pending_secret(int $user_id): string
    {
        $stored = (string) get_user_meta($user_id, self::META_PENDING, true);
        $secret = $stored === '' ? null : self::decrypt($stored, self::site_key());
        if ($secret === null || self::base32_decode($secret) === null) {
            $secret = self::generate_secret();
            update_user_meta($user_id, self::META_PENDING, self::encrypt($secret, self::site_key()));
        }
        return $secret;
    }

    /**
     * Confirm setup with a code from the app. Returns the plain backup codes
     * (shown once) on success, or null when the code is wrong.
     *
     * @return string[]|null
     */
    public static function enable(int $user_id, string $code, int $now): ?array
    {
        $secret = self::pending_secret($user_id);
        $bytes = (string) self::base32_decode($secret);
        $step = self::match_code($bytes, $code, $now);
        if ($step === null) {
            return null;
        }
        update_user_meta($user_id, self::META_SECRET, self::encrypt($secret, self::site_key()));
        update_user_meta($user_id, self::META_LAST_STEP, $step);
        update_user_meta($user_id, self::META_SINCE, $now);
        delete_user_meta($user_id, self::META_PENDING);
        return self::regenerate_backup_codes($user_id);
    }

    /** @return string[] New plain backup codes; the old ones stop working. */
    public static function regenerate_backup_codes(int $user_id): array
    {
        $codes = self::generate_backup_codes();
        $hashes = array_map(static function (string $code): string {
            return wp_hash_password(self::normalize_backup_code($code));
        }, $codes);
        update_user_meta($user_id, self::META_BACKUP, $hashes);
        return $codes;
    }

    public static function backup_codes_left(int $user_id): int
    {
        $hashes = get_user_meta($user_id, self::META_BACKUP, true);
        return is_array($hashes) ? count($hashes) : 0;
    }

    public static function disable(int $user_id): void
    {
        foreach (self::META_KEYS as $key) {
            delete_user_meta($user_id, $key);
        }
    }

    /**
     * Check a code typed at login: an authenticator code or a backup code.
     * Returns 'totp', 'backup' or null. A used backup code is removed, an
     * authenticator code's step is recorded so it cannot be reused.
     */
    public static function verify_login_code(int $user_id, string $code, int $now): ?string
    {
        $bytes = self::secret_bytes($user_id);
        if ($bytes !== null) {
            $last = (int) get_user_meta($user_id, self::META_LAST_STEP, true);
            $step = self::match_code($bytes, $code, $now, $last);
            if ($step !== null) {
                update_user_meta($user_id, self::META_LAST_STEP, $step);
                return 'totp';
            }
        }
        $hashes = get_user_meta($user_id, self::META_BACKUP, true);
        $hashes = is_array($hashes) ? $hashes : [];
        $index = self::match_backup_code($code, $hashes, static function (string $plain, string $hash): bool {
            return wp_check_password($plain, $hash);
        });
        if ($index !== null) {
            unset($hashes[$index]);
            update_user_meta($user_id, self::META_BACKUP, array_values($hashes));
            return 'backup';
        }
        return null;
    }
}
