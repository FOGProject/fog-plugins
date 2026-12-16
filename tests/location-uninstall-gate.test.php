<?php
/**
 * Location's uninstall keeps the data the helper has not moved (#2962).
 *
 * On FOG 1.8 the drop of locationAssoc loses the site of every host still in
 * a location. Pinned here:
 *  - LocationManager::uninstallBlock(), the pure decision: on 1.8 a count
 *    above zero gives the links message, a failed count (null) gives the
 *    count-failure message, zero gives ''; before 1.8, or with no
 *    NetworkScopes class, it is always '';
 *  - uninstall() driven through the stubs on 1.8: with a link, a query
 *    error, a throw or a failed fetch it throws that message and deletes and
 *    drops nothing; with zero links it does today's work, in today's order;
 *  - the count is the raw unscoped SQL count of locationAssoc;
 *  - in the source, uninstall() asks uninstallBlock() before any delete or
 *    drop;
 *  - on FOG 1.6 (a child process) uninstall() runs no count and does
 *    today's work.
 *
 * Usage: php tests/location-uninstall-gate.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$v16 = 'v16' === ($argv[1] ?? '');
define('FOG_VERSION', $v16 ? '1.6.0' : '1.8.0-beta.202');
$root = dirname(__DIR__);
require $root . '/tests/stubs/fog-stubs.php';
require $root . '/tests/stubs/scope-stubs.php';
require $root . '/location/src/Util/ScopeMigration.php';
require $root . '/location/src/Managers/LocationAssociationManager.php';
require $root . '/location/src/Managers/LocationManager.php';

use FOG\Base\FOGManagerController;
use FOG\Plugins\Location\Managers\LocationManager;
use FOG\Router\Route;

// A failed count is logged. Capture the log, so a check can read the cause
// and the test output stays clean.
$log = tempnam(sys_get_temp_dir(), 'loc');
ini_set('error_log', $log);
// Every exit path, the 1.6 child's included, removes it.
register_shutdown_function(
    function () use ($log) {
        @unlink($log);
    }
);
// Answers what was logged since the last call, then empties the log.
$logged = function () use ($log) {
    $text = (string)@file_get_contents($log);
    file_put_contents($log, '');
    return $text;
};

/**
 * Enough of PDODB for linkCount(): query() records the SQL and can fail,
 * fetch() hands itself back, get() answers the rows.
 */
class UninstallGateDB
{
    public $error = false;
    public $rows = [['n' => '0']];
    public $throw = null;
    public $sql = [];
    public function query($sql, $data = [], $params = [])
    {
        $this->sql[] = $sql;
        if (null !== $this->throw) {
            throw $this->throw;
        }
        return $this;
    }
    public function fetch(...$args)
    {
        return $this;
    }
    public function get($field = '')
    {
        return $this->rows;
    }
}

$fails = [];
$check = function ($label, $ok) use (&$fails) {
    echo ($ok ? 'ok   ' : 'FAIL ') . $label . "\n";
    if (!$ok) {
        $fails[] = $label;
    }
};

// Today's work, in today's order: the setting, then locationAssoc, then
// location.
$todays = function () {
    return [['setting', ['name' => 'FOG_SNAPIN_LOCATION_SEND_ENABLED']]] === Route::$deleted
        && ['locationAssoc', 'location'] === FOGManagerController::$uninstalled;
};
// Runs uninstall() once; answers [returned, exception message or null].
$uninstall = function (UninstallGateDB $db) {
    Route::$deleted = [];
    FOGManagerController::$uninstalled = [];
    FOGManagerController::$DB = $db;
    try {
        return [(new LocationManager())->uninstall(), null];
    } catch (\Exception $ex) {
        return [null, $ex->getMessage()];
    }
};

$again = 'Activate Location again to run the helper.';
$links = 'Location still links 1 host(s). Run Move from Location to scopes, or remove the hosts from their locations, then uninstall. ' . $again;
$failed = 'Location could not count its host links, so nothing was removed. ' . $again;

if ($v16) {
    // FOG 1.6: no count query, and today's work.
    $db = new UninstallGateDB();
    $db->rows = [['n' => '5']];
    list($returned, $message) = $uninstall($db);
    $ok = true === $returned && null === $message && [] === $db->sql && $todays();
    echo ($ok ? 'ok' : 'FAIL') . " 1.6\n";
    exit($ok ? 0 : 1);
}

// uninstall() on 1.8, driven. First, so that on code without the gate
// these checks fail on what uninstall() did, not on a missing function.
$db = new UninstallGateDB();
$db->rows = [['n' => '1']];
list($returned, $message) = $uninstall($db);
$check('with a link uninstall() throws the links message', $links === $message);
$check('with a link nothing is deleted or dropped', [] === Route::$deleted && [] === FOGManagerController::$uninstalled);
$check(
    'the count is the raw count of every locationAssoc row',
    ['SELECT COUNT(*) AS `n` FROM `locationAssoc`'] === $db->sql
);

$db = new UninstallGateDB();
$db->error = 'Table missing';
list($returned, $message) = $uninstall($db);
$check(
    'with a count query error uninstall() throws the count-failure message and removes nothing',
    $failed === $message && [] === Route::$deleted && [] === FOGManagerController::$uninstalled
);
// The admin's message has no cause in it, so the log must.
$check(
    'a count query error is logged with its cause',
    false !== strpos($logged(), 'counting locationAssoc for uninstall failed: Table missing')
);

$db = new UninstallGateDB();
$db->throw = new \PDOException('gone away');
list($returned, $message) = $uninstall($db);
$check(
    'with a count query that throws uninstall() refuses and removes nothing',
    $failed === $message && [] === Route::$deleted && [] === FOGManagerController::$uninstalled
);
$check(
    'a count query that throws is logged with its cause',
    false !== strpos($logged(), 'counting locationAssoc for uninstall failed: gone away')
);

$db = new UninstallGateDB();
$db->rows = false;
list($returned, $message) = $uninstall($db);
$check(
    'with a failed fetch uninstall() refuses and removes nothing',
    $failed === $message && [] === Route::$deleted && [] === FOGManagerController::$uninstalled
);
$check(
    'a failed fetch is logged',
    false !== strpos($logged(), 'counting locationAssoc for uninstall failed: no row returned')
);

$db = new UninstallGateDB();
list($returned, $message) = $uninstall($db);
$check('with no links uninstall() goes ahead', true === $returned && null === $message);
$check('with no links uninstall() does today\'s work in today\'s order', $todays());

// The source: the decision comes before any delete or drop.
$src = file_get_contents($root . '/location/src/Managers/LocationManager.php');
$start = strpos($src, 'public function uninstall()');
$body = false === $start ? '' : substr($src, $start);
$gate = strpos($body, 'self::uninstallBlock(');
$check('uninstall() calls uninstallBlock()', false !== $gate);
foreach (['deletemass(', '->uninstall()', 'parent::uninstall()'] as $write) {
    $at = strpos($body, $write);
    $check(
        'uninstall() asks uninstallBlock() before ' . $write,
        false !== $gate && false !== $at && $gate < $at
    );
}

// The pure decision. A missing function is one failure, not a fatal error
// that hides the checks after it.
if (!method_exists(LocationManager::class, 'uninstallBlock')) {
    $check('LocationManager::uninstallBlock() exists', false);
} else {
    $check('on 1.8 a count of 1 gives the links message', $links === LocationManager::uninstallBlock('1.8.0-beta.202', true, 1));
    $check(
        'on 1.8 the links message carries the count',
        0 === strpos(LocationManager::uninstallBlock('1.8.0', true, 37), 'Location still links 37 host(s).')
    );
    $check('on 1.8 a failed count gives the count-failure message', $failed === LocationManager::uninstallBlock('1.8.0-beta.202', true, null));
    $check('on 1.8 a count of 0 goes ahead', '' === LocationManager::uninstallBlock('1.8.0-beta.202', true, 0));
    foreach (['1.6.0', '1.6.2', '1.7.3'] as $version) {
        $check(
            'on ' . $version . ' the decision is always to go ahead',
            '' === LocationManager::uninstallBlock($version, true, 1)
            && '' === LocationManager::uninstallBlock($version, true, null)
            && '' === LocationManager::uninstallBlock($version, false, 1)
        );
    }
    $check(
        'on 1.8 code with no NetworkScopes class the decision is to go ahead',
        '' === LocationManager::uninstallBlock('1.8.0-beta.202', false, 1)
    );
}

// FOG 1.6, in a child process: FOG_VERSION is a constant.
$out = [];
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' v16 2>&1', $out, $rc);
$check('on FOG 1.6 uninstall() runs no count and does today\'s work (' . implode(' ', $out) . ')', 0 === $rc);

if ($fails) {
    echo 'FAIL (' . count($fails) . ")\n";
    exit(1);
}
echo "ok\n";
exit(0);
