<?php
/**
 * Escalating lockouts and subnet aggregation.
 *
 * Two jobs, one ledger:
 *
 * 1. Failed logins. Each failure is counted for the address and for its
 *    network (/24 for IPv4, /64 for IPv6). Too many failures from one address
 *    locks that address out of logging in; too many from a network locks the
 *    network out, but only when at least three different addresses failed, so
 *    one person behind an office or carrier NAT cannot lock out everyone
 *    sharing it. Lockouts escalate: 10 minutes, then an hour, then a day, and
 *    the ladder resets after a quiet day.
 *
 * 2. Automatic IP blocks. An address blocked again soon after an earlier block
 *    gets a longer one (the configured duration, then 6x, then 24x, never more
 *    than 30 days), resetting after a quiet week. Optionally, when three
 *    addresses in the same /24 (or /64) are blocked within a day, the whole
 *    network is blocked.
 *
 * Storage is injected so the decisions can be tested without WordPress; the
 * default store is transients, which expire on their own.
 *
 * @package WebDecoy
 */

if (!defined('ABSPATH')) {
    exit;
}

final class WebDecoy_Lockouts
{
    /** Failed logins are counted over this window. */
    public const LOGIN_WINDOW = 15 * MINUTE_IN_SECONDS;

    /** Login lockout lengths, by how many times the key was locked out recently. */
    public const LOGIN_LADDER = [10 * MINUTE_IN_SECONDS, HOUR_IN_SECONDS, DAY_IN_SECONDS];

    /** A login lockout ladder resets after this long without a lockout. */
    public const LOGIN_DECAY = DAY_IN_SECONDS;

    /** A network needs failures from at least this many addresses to be locked. */
    public const SUBNET_MIN_ADDRESSES = 3;

    /** A network is locked at this many times the per-address limit. */
    public const SUBNET_MULTIPLIER = 4;

    /** Automatic block multipliers for a first, second and later offense. */
    public const BLOCK_MULTIPLIERS = [1, 6, 24];

    /** No automatic block is longer than this, in hours. */
    public const BLOCK_MAX_HOURS = 720;

    /** The block ladder resets after this long without a block. */
    public const BLOCK_DECAY = WEEK_IN_SECONDS;

    /** Blocked addresses in one network within this window block the network. */
    public const SUBNET_BLOCK_WINDOW = DAY_IN_SECONDS;

    /** How many distinct addresses are remembered per network. */
    private const MAX_TRACKED = 50;

    /** @var callable(string):mixed */
    private $get;

    /** @var callable(string,mixed,int):void */
    private $set;

    /** @var callable(string):void */
    private $delete;

    /** @var callable():int */
    private $clock;

    /**
     * @param callable(string):mixed|null          $get
     * @param callable(string,mixed,int):void|null $set
     * @param callable(string):void|null           $delete
     * @param callable():int|null                  $clock
     */
    public function __construct(?callable $get = null, ?callable $set = null, ?callable $delete = null, ?callable $clock = null)
    {
        $this->get = $get ?? static function (string $key) {
            return get_transient($key);
        };
        $this->set = $set ?? static function (string $key, $value, int $ttl): void {
            set_transient($key, $value, $ttl);
        };
        $this->delete = $delete ?? static function (string $key): void {
            delete_transient($key);
        };
        $this->clock = $clock ?? static function (): int {
            return time();
        };
    }

    /**
     * The network an address belongs to for aggregation: /24 for IPv4, /64 for
     * IPv6 (IPv4-mapped IPv6 counts as IPv4). '' for anything that is not an IP.
     */
    public static function subnet_of(string $ip): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $parts = explode('.', $ip);
            return $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.0/24';
        }
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return '';
        }
        $packed = inet_pton($ip);
        if ($packed === false) {
            return '';
        }
        if (substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            return self::subnet_of((string) inet_ntop(substr($packed, 12)));
        }
        return inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    /** Login lockout length for the Nth recent lockout (1-based). */
    public static function login_lockout_seconds(int $offense): int
    {
        $ladder = self::LOGIN_LADDER;
        return $ladder[max(0, min($offense, count($ladder)) - 1)];
    }

    /**
     * Automatic block length for the Nth recent block. Null (permanent) stays
     * permanent.
     */
    public static function escalated_hours(?int $base_hours, int $offense): ?int
    {
        if ($base_hours === null || $base_hours <= 0) {
            return $base_hours;
        }
        $m = self::BLOCK_MULTIPLIERS;
        $multiplier = $m[max(0, min($offense, count($m)) - 1)];
        return min($base_hours * $multiplier, max($base_hours, self::BLOCK_MAX_HOURS));
    }

    /**
     * Record a failed login. Returns the lockout it caused, if any.
     *
     * @return array{locked:bool,scope:string,key:string,until:int,offense:int}
     */
    public function record_login_failure(string $ip, int $max_attempts): array
    {
        $max_attempts = max(1, $max_attempts);
        $now = ($this->clock)();
        $none = ['locked' => false, 'scope' => '', 'key' => '', 'until' => 0, 'offense' => 0];
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return $none;
        }

        $ip_count = $this->bump_failures('ip:' . $ip, $ip, $now);
        if ($ip_count['n'] >= $max_attempts) {
            return $this->lock_login('ip', $ip, $now);
        }

        $subnet = self::subnet_of($ip);
        if ($subnet !== '') {
            $net = $this->bump_failures('net:' . $subnet, $ip, $now);
            if ($net['n'] >= $max_attempts * self::SUBNET_MULTIPLIER && count($net['ips']) >= self::SUBNET_MIN_ADDRESSES) {
                return $this->lock_login('subnet', $subnet, $now);
            }
        }
        return $none;
    }

    /**
     * Whether an address may not log in now, and until when.
     *
     * @return array{locked:bool,scope:string,until:int}
     */
    public function login_lock(string $ip): array
    {
        $now = ($this->clock)();
        foreach (['ip' => $ip, 'subnet' => self::subnet_of($ip)] as $scope => $key) {
            if ($key === '') {
                continue;
            }
            $until = (int) ($this->get)(self::k('lock', 'login:' . $key));
            if ($until > $now) {
                return ['locked' => true, 'scope' => $scope, 'until' => $until];
            }
        }
        return ['locked' => false, 'scope' => '', 'until' => 0];
    }

    /** A successful login clears the address's failure count (not its ladder). */
    public function clear_login_failures(string $ip): void
    {
        ($this->delete)(self::k('fail', 'ip:' . $ip));
    }

    /** Lift every login lockout and count for an address and its network. */
    public function unlock(string $ip): void
    {
        $subnet = self::subnet_of($ip);
        foreach (['ip:' . $ip, 'net:' . $subnet] as $key) {
            ($this->delete)(self::k('fail', $key));
        }
        foreach ([$ip, $subnet] as $key) {
            ($this->delete)(self::k('lock', 'login:' . $key));
            ($this->delete)(self::k('off', 'login:' . $key));
        }
    }

    /**
     * The duration for an automatic block of this address, escalated by how
     * often it was blocked recently, and record the offense.
     */
    public function escalate_block(string $ip, ?int $base_hours): ?int
    {
        $offense = $this->bump_offense('block:' . $ip, self::BLOCK_DECAY);
        $hours = self::escalated_hours($base_hours, $offense);
        if ($hours !== null && $hours > 0) {
            // The quiet period counts from when this block ends, not when it
            // starts, or a long block would outlast its own ladder.
            $this->settle_offense('block:' . $ip, $offense, ($this->clock)() + $hours * HOUR_IN_SECONDS, self::BLOCK_DECAY);
        }
        return $hours;
    }

    /**
     * Note an automatic block of a single address. Returns the network to block
     * when this makes enough distinct blocked addresses in it, else ''.
     */
    public function note_block_for_subnet(string $ip): string
    {
        $subnet = self::subnet_of($ip);
        if ($subnet === '' || strpos($ip, '/') !== false) {
            return '';
        }
        $now = ($this->clock)();
        $key = self::k('netblk', $subnet);
        $state = ($this->get)($key);
        $ips = is_array($state) && isset($state['ips']) && is_array($state['ips']) ? $state['ips'] : [];
        $ips[self::h($ip)] = $now;
        foreach ($ips as $hash => $at) {
            if ($now - (int) $at > self::SUBNET_BLOCK_WINDOW) {
                unset($ips[$hash]);
            }
        }
        $ips = array_slice($ips, -self::MAX_TRACKED, null, true);
        if (count($ips) >= self::SUBNET_MIN_ADDRESSES) {
            ($this->delete)($key);
            return $subnet;
        }
        ($this->set)($key, ['ips' => $ips], self::SUBNET_BLOCK_WINDOW);
        return '';
    }

    /**
     * @return array{n:int,ips:array<string,int>}
     */
    private function bump_failures(string $key, string $ip, int $now): array
    {
        $k = self::k('fail', $key);
        $state = ($this->get)($k);
        if (!is_array($state) || $now - (int) ($state['first'] ?? 0) > self::LOGIN_WINDOW) {
            $state = ['first' => $now, 'n' => 0, 'ips' => []];
        }
        $state['n'] = (int) $state['n'] + 1;
        $ips = is_array($state['ips'] ?? null) ? $state['ips'] : [];
        $ips[self::h($ip)] = 1;
        $state['ips'] = array_slice($ips, -self::MAX_TRACKED, null, true);
        ($this->set)($k, $state, self::LOGIN_WINDOW);
        return ['n' => $state['n'], 'ips' => $state['ips']];
    }

    /**
     * @return array{locked:bool,scope:string,key:string,until:int,offense:int}
     */
    private function lock_login(string $scope, string $key, int $now): array
    {
        $offense = $this->bump_offense('login:' . $key, self::LOGIN_DECAY);
        $seconds = self::login_lockout_seconds($offense);
        $until = $now + $seconds;
        ($this->set)(self::k('lock', 'login:' . $key), $until, $seconds);
        // The quiet day counts from when the lockout ends.
        $this->settle_offense('login:' . $key, $offense, $until, self::LOGIN_DECAY);
        // The count starts again after a lockout, so the next one needs a full
        // set of fresh failures.
        ($this->delete)(self::k('fail', ($scope === 'ip' ? 'ip:' : 'net:') . $key));
        return ['locked' => true, 'scope' => $scope, 'key' => $key, 'until' => $until, 'offense' => $offense];
    }

    private function bump_offense(string $key, int $decay): int
    {
        $now = ($this->clock)();
        $k = self::k('off', $key);
        $state = ($this->get)($k);
        $count = is_array($state) && $now - (int) ($state['last'] ?? 0) <= $decay ? (int) ($state['count'] ?? 0) : 0;
        $count++;
        ($this->set)($k, ['count' => $count, 'last' => $now], $decay);
        return $count;
    }

    /** Record that an offense's penalty runs until $until. */
    private function settle_offense(string $key, int $count, int $until, int $decay): void
    {
        $now = ($this->clock)();
        ($this->set)(self::k('off', $key), ['count' => $count, 'last' => $until], max(1, $until - $now) + $decay);
    }

    private static function k(string $kind, string $key): string
    {
        return 'webdecoy_lo_' . $kind . '_' . md5($key);
    }

    private static function h(string $ip): string
    {
        return substr(md5($ip), 0, 12);
    }
}
