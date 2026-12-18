<?php

declare(strict_types=1);

/**
 * Escalating lockouts and subnet aggregation.
 *
 * Run: php tests/run.php
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', '/tmp/');
}
foreach (['MINUTE_IN_SECONDS' => 60, 'HOUR_IN_SECONDS' => 3600, 'DAY_IN_SECONDS' => 86400, 'WEEK_IN_SECONDS' => 604800] as $const => $value) {
    if (!defined($const)) {
        define($const, $value);
    }
}
require_once dirname(__DIR__) . '/includes/class-webdecoy-lockouts.php';

$t = ['TestRunner', 'test'];
$same = ['TestRunner', 'assertSame'];
$true = ['TestRunner', 'assertTrue'];

/** A lockout ledger over an in-memory store with a clock the test moves. */
final class WdLockoutHarness
{
    /** @var array<string,array{0:mixed,1:int}> */
    public $store = [];
    /** @var int */
    public $now = 1800000000;

    public function ledger(): WebDecoy_Lockouts
    {
        return new WebDecoy_Lockouts(
            function (string $k) {
                if (!isset($this->store[$k]) || $this->store[$k][1] <= $this->now) {
                    return false;
                }
                return $this->store[$k][0];
            },
            function (string $k, $v, int $ttl): void {
                $this->store[$k] = [$v, $this->now + max(1, $ttl)];
            },
            function (string $k): void {
                unset($this->store[$k]);
            },
            function (): int {
                return $this->now;
            }
        );
    }
}

echo "\nLockouts: networks\n";

$t('addresses group into /24 and /64 networks', function () use ($same) {
    $same('203.0.113.0/24', WebDecoy_Lockouts::subnet_of('203.0.113.77'), 'IPv4');
    $same('2001:db8:1:2::/64', WebDecoy_Lockouts::subnet_of('2001:db8:1:2:aaaa:bbbb:cccc:dddd'), 'IPv6');
    $same('198.51.100.0/24', WebDecoy_Lockouts::subnet_of('::ffff:198.51.100.9'), 'IPv4-mapped IPv6 counts as IPv4');
    $same('', WebDecoy_Lockouts::subnet_of('not-an-ip'), 'garbage');
});

echo "\nLockouts: failed logins\n";

$t('an address is locked out at the limit, and the ladder escalates', function () use ($same, $true) {
    $h = new WdLockoutHarness();
    $l = $h->ledger();
    for ($i = 1; $i < 5; $i++) {
        $same(false, $l->record_login_failure('203.0.113.7', 5)['locked'], "failure {$i} of 5");
    }
    $first = $l->record_login_failure('203.0.113.7', 5);
    $same([true, 'ip', 1], [$first['locked'], $first['scope'], $first['offense']], 'fifth failure locks the address');
    $same(600, $first['until'] - $h->now, 'first lockout is 10 minutes');
    $true($l->login_lock('203.0.113.7')['locked'], 'locked now');
    $same(false, $l->login_lock('203.0.113.8')['locked'], 'a neighbour is not');

    $h->now += 601;
    $same(false, $l->login_lock('203.0.113.7')['locked'], 'lockout ends');
    for ($i = 0; $i < 4; $i++) {
        $l->record_login_failure('203.0.113.7', 5);
    }
    $second = $l->record_login_failure('203.0.113.7', 5);
    $same(3600, $second['until'] - $h->now, 'second lockout is an hour (a full fresh set of failures was needed)');

    $h->now += 3601;
    for ($i = 0; $i < 5; $i++) {
        $third = $l->record_login_failure('203.0.113.7', 5);
    }
    $same(86400, $third['until'] - $h->now, 'third lockout is a day');
    $h->now += 86401;
    for ($i = 0; $i < 5; $i++) {
        $fourth = $l->record_login_failure('203.0.113.7', 5);
    }
    $same(86400, $fourth['until'] - $h->now, 'stays at a day');
});

$t('the ladder resets after a quiet day; failures outside the window do not add up', function () use ($same) {
    $h = new WdLockoutHarness();
    $l = $h->ledger();
    for ($i = 0; $i < 5; $i++) {
        $l->record_login_failure('203.0.113.7', 5);
    }
    $h->now += 600 + 86400 + 1;
    for ($i = 0; $i < 5; $i++) {
        $again = $l->record_login_failure('203.0.113.7', 5);
    }
    $same(600, $again['until'] - $h->now, 'back to 10 minutes after a quiet day');

    $h2 = new WdLockoutHarness();
    $l2 = $h2->ledger();
    for ($i = 0; $i < 4; $i++) {
        $l2->record_login_failure('198.51.100.1', 5);
    }
    $h2->now += 16 * 60;
    $same(false, $l2->record_login_failure('198.51.100.1', 5)['locked'], 'four failures, a gap of 16 minutes, then one more: no lockout');

    // Spread out so the stored count never expires: the 15-minute window
    // itself must start the count again.
    $h3 = new WdLockoutHarness();
    $l3 = $h3->ledger();
    foreach ([0, 5, 5, 4] as $gap) {
        $h3->now += $gap * 60;
        $l3->record_login_failure('198.51.100.2', 5);
    }
    $h3->now += 2 * 60;
    $same(false, $l3->record_login_failure('198.51.100.2', 5)['locked'], 'five failures over 16 minutes, none more than 5 minutes apart: no lockout');
});

$t('a successful login clears the count; unlock lifts everything', function () use ($same) {
    $h = new WdLockoutHarness();
    $l = $h->ledger();
    for ($i = 0; $i < 4; $i++) {
        $l->record_login_failure('203.0.113.7', 5);
    }
    $l->clear_login_failures('203.0.113.7');
    $same(false, $l->record_login_failure('203.0.113.7', 5)['locked'], 'count started again after a success');

    for ($i = 0; $i < 5; $i++) {
        $l->record_login_failure('203.0.113.7', 5);
    }
    $same(true, $l->login_lock('203.0.113.7')['locked'], 'locked');
    $l->unlock('203.0.113.7');
    $same(false, $l->login_lock('203.0.113.7')['locked'], 'unlocked');
    for ($i = 0; $i < 5; $i++) {
        $after = $l->record_login_failure('203.0.113.7', 5);
    }
    $same(600, $after['until'] - $h->now, 'unlock also reset the ladder');
});

$t('a network is locked only when several addresses in it failed', function () use ($same, $true) {
    // One person behind a NAT: every failure comes from the same address.
    $h = new WdLockoutHarness();
    $l = $h->ledger();
    for ($round = 0; $round < 5; $round++) {
        for ($i = 0; $i < 4; $i++) {
            $l->record_login_failure('203.0.113.7', 5);
        }
        $l->clear_login_failures('203.0.113.7');
    }
    $same(false, $l->login_lock('203.0.113.99')['locked'], '20 failures from one address never lock its network');

    // A spread attack: four failures each from five neighbours.
    $h = new WdLockoutHarness();
    $l = $h->ledger();
    $hit = null;
    foreach ([11, 12, 13, 14, 15] as $host) {
        for ($i = 0; $i < 4; $i++) {
            $r = $l->record_login_failure('203.0.113.' . $host, 5);
            if ($r['locked']) {
                $hit = $r;
            }
        }
    }
    $same('subnet', $hit['scope'] ?? null, 'network locked at 4x the limit');
    $same('203.0.113.0/24', $hit['key'] ?? null, 'the /24');
    $lock = $l->login_lock('203.0.113.200');
    $true($lock['locked'] && $lock['scope'] === 'subnet', 'an untouched neighbour is locked out too');
    $same(false, $l->login_lock('203.0.114.1')['locked'], 'the next network is not');

    // Two addresses are not enough, however many failures.
    $h = new WdLockoutHarness();
    $l = $h->ledger();
    for ($round = 0; $round < 6; $round++) {
        foreach ([21, 22] as $host) {
            for ($i = 0; $i < 4; $i++) {
                $l->record_login_failure('203.0.113.' . $host, 5);
            }
            $l->clear_login_failures('203.0.113.' . $host);
        }
    }
    $same(false, $l->login_lock('203.0.113.99')['locked'], 'two addresses never lock a network');
});

echo "\nLockouts: automatic blocks\n";

$t('repeat offenders are blocked longer, capped, and the ladder decays', function () use ($same) {
    $same(1, WebDecoy_Lockouts::escalated_hours(1, 1), 'first block: configured duration');
    $same(6, WebDecoy_Lockouts::escalated_hours(1, 2), 'second: 6x');
    $same(24, WebDecoy_Lockouts::escalated_hours(1, 3), 'third: 24x');
    $same(24, WebDecoy_Lockouts::escalated_hours(1, 9), 'later: still 24x');
    $same(720, WebDecoy_Lockouts::escalated_hours(48, 3), 'capped at 30 days');
    $same(1000, WebDecoy_Lockouts::escalated_hours(1000, 3), 'a configured duration over the cap is kept, never shortened');
    $same(null, WebDecoy_Lockouts::escalated_hours(null, 3), 'permanent stays permanent');

    $h = new WdLockoutHarness();
    $l = $h->ledger();
    $same([1, 6, 24], [$l->escalate_block('203.0.113.7', 1), $l->escalate_block('203.0.113.7', 1), $l->escalate_block('203.0.113.7', 1)], 'ledger escalates');
    $same(1, $l->escalate_block('198.51.100.7', 1), 'another address starts fresh');
    $h->now += 8 * 86400;
    $same(1, $l->escalate_block('203.0.113.7', 1), 'after a quiet week, back to the configured duration');

    $h = new WdLockoutHarness();
    $l = $h->ledger();
    $l->escalate_block('192.0.2.7', 48);
    $l->escalate_block('192.0.2.7', 48);
    $same(720, $l->escalate_block('192.0.2.7', 48), 'a 30-day block');
    $h->now += 720 * 3600 + 3600;
    $same(720, $l->escalate_block('192.0.2.7', 48), 'blocked again an hour after a 30-day block ends: still the top of the ladder');
});

$t('three blocked addresses in a network within a day name the network', function () use ($same) {
    $h = new WdLockoutHarness();
    $l = $h->ledger();
    $same('', $l->note_block_for_subnet('203.0.113.1'), 'one');
    $same('', $l->note_block_for_subnet('203.0.113.1'), 'the same address again does not count twice');
    $same('', $l->note_block_for_subnet('203.0.113.2'), 'two');
    $same('203.0.113.0/24', $l->note_block_for_subnet('203.0.113.3'), 'three: block the network');
    $same('', $l->note_block_for_subnet('203.0.113.4'), 'the count starts again after the network is named');
    $same('', $l->note_block_for_subnet('203.0.113.0/24'), 'a range is never aggregated further');

    $h = new WdLockoutHarness();
    $l = $h->ledger();
    $l->note_block_for_subnet('198.51.100.1');
    $l->note_block_for_subnet('198.51.100.2');
    $h->now += 86400 + 60;
    $same('', $l->note_block_for_subnet('198.51.100.3'), 'blocks more than a day apart do not add up');
});

$t('wiring', function () use ($true) {
    $root = dirname(__DIR__);
    $main = (string) file_get_contents($root . '/webdecoy.php');
    $blocker = (string) file_get_contents($root . '/includes/class-webdecoy-blocker.php');
    $true(strpos($main, "add_filter('authenticate', [\$this, 'enforce_login_lockout'], 99, 3);") !== false, 'lockout runs after the password check');
    $true(strpos($main, "in_array(\$error->get_error_code(), ['webdecoy_locked_out', 'webdecoy_blocked'], true)") !== false, 'our own refusals are not counted');
    $enforce = substr($main, strpos($main, 'public function enforce_login_lockout'), 1200);
    $true(strpos($enforce, 'is_allowlisted') !== false && strpos($enforce, 'suppression_reason') !== false, 'allowlist and monitor mode apply');
    $true(strpos($main, "'login_lockout' => false,") !== false && strpos((string) file_get_contents($root . '/includes/class-webdecoy-activator.php'), "'login_lockout' => true,") !== false, 'off for upgrades, on for new installs');
    $true(strpos($blocker, "if (!\$force && !empty(\$options['escalate_blocks'])) {") !== false, 'a block a human typed is never escalated');
    $true(strpos($blocker, "!\$force && !empty(\$options['subnet_blocks']) && strpos(\$ip, '/') === false") !== false, 'network blocks are automatic-only and opt-in');
});
