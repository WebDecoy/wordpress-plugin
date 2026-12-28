<?php

declare(strict_types=1);

/**
 * Block page Reference IDs (#220) and contact link (#221).
 *
 * The behaviour tests run in their own process (tests/block-reference/
 * block-reference.php): they stand in for WordPress functions and $wpdb, and
 * those stubs must not meet the other tests' versions of the same functions.
 *
 * Run: php tests/run.php
 */

echo "\nBlock page Reference ID and contact link\n";

TestRunner::test('Reference ID and contact link behaviour (separate process)', function () {
    $output = [];
    $status = 0;
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__DIR__ . '/block-reference/block-reference.php') . ' 2>&1', $output, $status);
    foreach ($output as $line) {
        if ($line !== '' && strpos($line, ' passed, ') === false) {
            echo '  ' . $line . "\n";
        }
    }
    TestRunner::assertSame(0, $status, implode("\n", $output));
});
