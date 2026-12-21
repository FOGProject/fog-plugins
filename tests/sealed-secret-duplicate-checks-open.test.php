<?php
/**
 * The duplicate checks on a sealed field compare opened values.
 *
 * Core stores windowsKeys.wkKey, pushbullet.pToken and slack.sToken sealed
 * (fogproject #3156). A sealed value carries a random IV, so the same plain
 * value is stored differently each time and FOGManagerController::exists(),
 * which compares in SQL, never matches it. Each page therefore lists the
 * stored values, opens each one, and compares with hash_equals().
 *
 * Static source check: no FOG checkout and no database. It pins, per page:
 *
 *   - no exists() call names the sealed field ('key' or 'token');
 *   - the page calls \FOG\Util\StoredSecret::open() behind a class_exists()
 *     guard (an older core stores the value plain and has no such class);
 *   - the compare uses hash_equals().
 *
 * Usage: php tests/sealed-secret-duplicate-checks-open.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$root = dirname(__DIR__);
$failures = [];
$checks = 0;

// File => the sealed field's friendly name. The check lives in the Item (its
// save() runs for the page and the REST create); the page only calls it.
$pages = [
    'windowskey/src/Items/WindowsKey.php' => 'key',
    'pushbullet/src/Items/Pushbullet.php' => 'token',
    'slack/src/Items/Slack.php' => 'token',
    'windowskey/src/Pages/WindowsKeyManagement.php' => 'key',
    'pushbullet/src/Pages/PushbulletManagement.php' => 'token',
    'slack/src/Pages/SlackManagement.php' => 'token',
];
$itemFiles = ['windowskey/src/Items/WindowsKey.php', 'pushbullet/src/Items/Pushbullet.php',
    'slack/src/Items/Slack.php'];

foreach ($pages as $file => $field) {
    $src = @file_get_contents($root . '/' . $file);
    if (false === $src) {
        $failures[] = "$file cannot be read";
        continue;
    }
    if (!in_array($file, $itemFiles, true)) {
        // A page: no exists() on the sealed field; the compare is the Item's.
        $checks++;
        if (preg_match('/->exists\([^;]*[\'"]' . $field . '[\'"]\s*\)/s', $src)) {
            $failures[] = "$file still calls exists() on the sealed '$field' field";
        }
        continue;
    }
    $checks++;
    if (preg_match('/->exists\([^;]*[\'"]' . $field . '[\'"]\s*\)/s', $src)) {
        $failures[] = "$file still calls exists() on the sealed '$field' field";
    }
    $checks++;
    if (false === strpos($src, "class_exists('\\FOG\\Util\\StoredSecret')")) {
        $failures[] = "$file does not guard on class_exists('\\FOG\\Util\\StoredSecret')";
    }
    $checks++;
    if (false === strpos($src, '\\FOG\\Util\\StoredSecret::open(')) {
        $failures[] = "$file does not open the stored value before it compares";
    }
    $checks++;
    if (false === strpos($src, 'hash_equals(')) {
        $failures[] = "$file does not compare with hash_equals()";
    }
}

if ($failures) {
    fwrite(STDERR, "FAIL: " . count($failures) . " of $checks checks\n");
    foreach ($failures as $failure) {
        fwrite(STDERR, "  - $failure\n");
    }
    exit(1);
}
echo "PASS: $checks checks\n";
exit(0);
