<?php
/**
 * The Location -> scope writer keeps core's gate (#2892 phase 4).
 *
 * ScopeMigration::create() is a new write endpoint. Pinned here:
 *  - without settings.edit, the permission core checks to create a scope, it
 *    answers 403 and stores and audits nothing;
 *  - the site nodes of a stored scope come from the server's own proposal
 *    for the location, never from the request;
 *  - a scope is stored disabled, with the audit row core writes for a new
 *    scope;
 *  - a row is validated against the scopes created earlier in the same call;
 *  - a location that does not exist stores nothing.
 *
 * Usage: php tests/location-migrate-gate.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$root = dirname(__DIR__);

define('FOG_VERSION', '1.8.0-beta.202');
require $root . '/tests/stubs/fog-stubs.php';
require $root . '/tests/stubs/scope-stubs.php';
require $root . '/location/src/Util/ScopeMigration.php';

use FOG\Plugins\Location\Util\ScopeMigration;

$fails = [];
$check = function ($label, $ok) use (&$fails) {
    echo ($ok ? 'ok   ' : 'FAIL ') . $label . "\n";
    if (!$ok) {
        $fails[] = $label;
    }
};

$data = [
    'locations' => [
        ['id' => 1, 'name' => 'Annex', 'storagenodeID' => 5, 'nodeIDs' => [4]],
        ['id' => 2, 'name' => 'Branch', 'storagenodeID' => 0, 'nodeIDs' => [6, 4]],
    ],
    'hosts' => [],
    'scopes' => [],
    'nodeIDs' => [4, 5, 6],
    'nodeNames' => []
];
$row = function ($lid, $name, $network, $extra = []) {
    return $extra + [
        'locationID' => (string)$lid,
        'name' => $name,
        'network' => $network,
        'prefix' => '24',
        'family' => 'v4'
    ];
};

// Refused: no settings.edit.
\FOG\Auth\Authorization::$allow = false;
$answer = ScopeMigration::create([$row(1, 'Annex 10.1.1.0/24', '10.1.1.0')], 7, $data);
$check('without settings.edit the answer is 403', 403 === $answer['code']);
$check('without settings.edit nothing is stored', [] === \FOG\Managers\NetworkScopeManager::$added);
$check('without settings.edit nothing is audited', [] === \FOG\Audit\Audit::$rows);
$check(
    'the gate asked for settings.edit',
    ['settings.edit'] === array_unique(\FOG\Auth\Authorization::$asked)
);

// Allowed.
\FOG\Auth\Authorization::$allow = true;
$answer = ScopeMigration::create(
    [
        // The request tries to name its own nodes. They are not read.
        $row(1, 'Annex 10.1.1.0/24', '10.1.1.0', ['storageNodeIDs' => ['6'], 'enabled' => '1']),
        $row(2, 'Branch 10.2.2.0/24', '10.2.2.0'),
        // Overlaps the first row, which this call just created.
        $row(2, 'Branch again', '10.1.1.0'),
        // A location that does not exist.
        $row(9, 'Ghost 10.9.9.0/24', '10.9.9.0'),
    ],
    7,
    $data
);
$added = \FOG\Managers\NetworkScopeManager::$added;
$check('two rows are stored', 2 === count($added));
$check(
    'the node of a location with its own node is that node, not the request',
    [5] === $added[0][0]['storageNodeIDs']
);
$check(
    'a location with only a group gets the group nodes from the server',
    [4, 6] === $added[1][0]['storageNodeIDs']
);
$check(
    'a site-only scope is stored disabled, even if the request says enabled',
    false === $added[0][0]['enabled'] && false === $added[1][0]['enabled']
);
$check('the acting user is passed', 7 === $added[0][1]);
$check(
    'each stored scope is audited as core audits a new scope',
    2 === count(\FOG\Audit\Audit::$rows)
    && 'netscope.added' === \FOG\Audit\Audit::$rows[0]['type']
    && 'settings.edit' === \FOG\Audit\Audit::$rows[0]['permission']
    && 'Annex 10.1.1.0/24 10.1.1.0/24 boot files off' === \FOG\Audit\Audit::$rows[0]['text']
);
$results = $answer['body']['results'];
$check(
    'the answer says which rows were created',
    101 === $results[0]['id'] && 102 === $results[1]['id']
);
$check(
    'a row that overlaps one created earlier in the call is refused',
    0 === $results[2]['id'] && '' !== $results[2]['error']
);
$check(
    'a location that does not exist is refused',
    0 === $results[3]['id'] && '' !== $results[3]['error']
);
$check('some created is a 200', 200 === $answer['code']);

// All refused: 422 and nothing more stored.
$answer = ScopeMigration::create([$row(9, 'Ghost', '10.9.9.0')], 7, $data);
$check(
    'nothing created is a 422',
    422 === $answer['code'] && 2 === count(\FOG\Managers\NetworkScopeManager::$added)
);

if ($fails) {
    echo 'FAIL (' . count($fails) . ")\n";
    exit(1);
}
echo "ok\n";
exit(0);
