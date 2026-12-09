<?php
/**
 * tests/run-all.sh runs the tests in parallel and reports them in name order.
 *
 *   tests/run-all-runner.test.php
 *
 * Builds a throwaway tree with a copy of the real runner and four tests:
 *
 *   a-sleep-1.test.php, a-sleep-2.test.php   sleep(2), then pass
 *   b-pass.test.php                          pass at once
 *   c-fail.test.php                          echo marker-c, exit(3)
 *
 * and runs the copy with FOG_TEST_JOBS=4. It asserts:
 *
 *   - the totals `3 passed, 1 failed` and exit status 1;
 *   - `FAIL  c-fail.test.php (exit 3)` followed by `      marker-c`;
 *   - the result lines in name order: a-sleep-1, a-sleep-2, b-pass, c-fail.
 *     The sleepers sort first but finish last, so a runner that prints in
 *     completion order fails here;
 *   - a total under 3.5 s. Run one at a time, the two sleepers alone take
 *     4 s, so a serial runner fails here.
 *
 * The copy finds its tests next to itself, so it runs only the throwaway
 * tree's four tests and never this file again.
 *
 * Usage: php tests/run-all-runner.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$runner = __DIR__ . '/run-all.sh';

// A unique, private directory: tempnam() reserves the name, then it becomes
// a directory, so parallel runs of this test never share a tree.
$tmp = tempnam(sys_get_temp_dir(), 'fog-run-all-');
if (false === $tmp || !unlink($tmp) || !mkdir($tmp, 0700)) {
    fwrite(STDERR, "FAIL: cannot create a temporary directory\n");
    exit(1);
}
register_shutdown_function(function () use ($tmp) {
    // Two levels deep at most: $tmp/tests/<file> and $tmp/<file>. Quiet,
    // because a cleanup warning would only add noise to a failure report.
    foreach ((array) glob($tmp . '/tests/*') as $f) {
        @unlink($f);
    }
    @rmdir($tmp . '/tests');
    foreach ((array) glob($tmp . '/*') as $f) {
        @unlink($f);
    }
    @rmdir($tmp);
});

$dir = $tmp . '/tests';
if (!mkdir($dir) || !copy($runner, $dir . '/run-all.sh')) {
    fwrite(STDERR, "FAIL: cannot copy tests/run-all.sh into $dir\n");
    exit(1);
}

$tests = [
    'a-sleep-1.test.php' => "<?php\nsleep(2);\nexit(0);\n",
    'a-sleep-2.test.php' => "<?php\nsleep(2);\nexit(0);\n",
    'b-pass.test.php'    => "<?php\nexit(0);\n",
    'c-fail.test.php'    => "<?php\necho \"marker-c\\n\";\nexit(3);\n",
];
foreach ($tests as $name => $src) {
    if (false === file_put_contents($dir . '/' . $name, $src)) {
        fwrite(STDERR, "FAIL: cannot write $dir/$name\n");
        exit(1);
    }
}

$stderr = $tmp . '/stderr';
$cmd = 'FOG_TEST_JOBS=4 sh ' . escapeshellarg($dir . '/run-all.sh')
    . ' 2>' . escapeshellarg($stderr);

$start = microtime(true);
exec($cmd, $lines, $rc);
$elapsed = microtime(true) - $start;

$fail = [];

if (1 !== $rc) {
    $fail[] = "exit status $rc, expected 1";
}

if (!in_array('3 passed, 1 failed', $lines, true)) {
    $fail[] = "no line '3 passed, 1 failed'";
}

$at = array_search('FAIL  c-fail.test.php (exit 3)', $lines, true);
if (false === $at) {
    $fail[] = "no line 'FAIL  c-fail.test.php (exit 3)'";
} elseif (!isset($lines[$at + 1]) || '      marker-c' !== $lines[$at + 1]) {
    $fail[] = "the FAIL line is not followed by '      marker-c'";
}

$results = [];
foreach ($lines as $line) {
    if (preg_match('/^(?:ok|FAIL)  +(\S+)/', $line, $m)) {
        $results[] = $m[1];
    }
}
$order = [
    'a-sleep-1.test.php',
    'a-sleep-2.test.php',
    'b-pass.test.php',
    'c-fail.test.php',
];
if ($results !== $order) {
    $fail[] = 'result order ' . implode(', ', $results)
        . ', expected ' . implode(', ', $order);
}

if ($elapsed >= 3.5) {
    $fail[] = sprintf(
        'took %.2f s, expected under 3.5 s -- the tests did not run in parallel',
        $elapsed
    );
}

if ($fail !== []) {
    fwrite(STDERR, "FAIL: tests/run-all.sh\n");
    foreach ($fail as $f) {
        fwrite(STDERR, "  $f\n");
    }
    fwrite(STDERR, "  runner output:\n");
    foreach ($lines as $line) {
        fwrite(STDERR, "    $line\n");
    }
    fwrite(STDERR, '    stderr: ' . trim((string) @file_get_contents($stderr)) . "\n");
    exit(1);
}

printf("ok: 4 tests in name order, 3 passed, 1 failed, %.2f s\n", $elapsed);
exit(0);
