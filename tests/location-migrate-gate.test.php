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
 *  - a location that does not exist stores nothing;
 *  - core's hard block (no network settings, not the master node) refuses
 *    the write with core's texts;
 *  - a duplicate on add (two saves at once) returns the error and moves no
 *    host;
 *  - a host the moves leave behind is pinned and leaves the location
 *    (#2962; location-migrate-pins.test.php pins each case).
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
        ['id' => 1, 'name' => 'Annex', 'storagenodeID' => 5, 'nodeIDs' => [4], 'tftp' => true],
        ['id' => 2, 'name' => 'Branch', 'storagenodeID' => 0, 'nodeIDs' => [6, 4], 'tftp' => false],
    ],
    'hosts' => [
        // Annex: two hosts in 10.1.1.0/24, one roaming at another site.
        ['locationID' => 1, 'hostID' => 11, 'ip' => '10.1.1.20'],
        ['locationID' => 1, 'hostID' => 12, 'ip' => '10.1.1.21'],
        ['locationID' => 1, 'hostID' => 13, 'ip' => '10.7.7.7'],
        // Branch: one host in 10.2.2.0/24; host 11 is also in Branch.
        ['locationID' => 2, 'hostID' => 21, 'ip' => '10.2.2.5'],
        ['locationID' => 2, 'hostID' => 11, 'ip' => '10.1.1.20'],
    ],
    'scopes' => [],
    'nodeIDs' => [4, 5, 6],
    'nodeNames' => [],
    // Seam: network settings exist and this is the master node.
    'writeBlockArgs' => [['NET_interface' => 'eth0'], true],
    // Seam: record each removal instead of saving a Location.
    'removeHosts' => function ($lid, array $ids) use (&$removed) {
        $removed[] = [$lid, $ids];
        return true;
    },
    // Seam: record each pin instead of writing hosts (#2962).
    'pinHosts' => function ($sid, array $ids) use (&$pins) {
        $pins[] = [$sid, $ids];
        return true;
    }
];
$removed = [];
$pins = [];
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
$check('without settings.edit no host leaves a location', [] === $removed);
$check(
    'the gate asked for settings.edit',
    ['settings.edit'] === array_unique(\FOG\Auth\Authorization::$asked)
);

// Core's hard block: no network settings, or not the master node. The same
// two refusals, in the same order, with core's texts.
\FOG\Auth\Authorization::$allow = true;
foreach ([
    'no network settings' => [[[], true], 'FOG has no network settings for this server. Re-run the installer.'],
    'not the master node' => [[['NET_interface' => 'eth0'], false], 'This is not the master node. Change the network settings on the master node.'],
    // No settings is reported before the master check, as core does.
    'no settings and not master' => [[[], false], 'FOG has no network settings for this server. Re-run the installer.'],
] as $label => $case) {
    $blocked = $data;
    $blocked['writeBlockArgs'] = $case[0];
    $answer = ScopeMigration::create(
        [$row(1, 'Annex 10.1.1.0/24', '10.1.1.0')],
        7,
        $blocked
    );
    $check(
        'with ' . $label . ' the answer is 422 with core\'s text',
        422 === $answer['code'] && $case[1] === $answer['body']['error']
        && $case[1] === ScopeMigration::writeBlock($case[0][0], $case[0][1])
    );
    $check(
        'with ' . $label . ' nothing is stored, audited or moved',
        [] === \FOG\Managers\NetworkScopeManager::$added
        && [] === \FOG\Audit\Audit::$rows
        && [] === $removed
    );
}
$check(
    'settings and the master node give no block',
    '' === ScopeMigration::writeBlock(['NET_interface' => 'eth0'], true)
);

// Allowed.
\FOG\Auth\Authorization::$allow = true;
$answer = ScopeMigration::create(
    [
        // The request tries to name its own nodes. They are not read.
        $row(1, 'Annex 10.1.1.0/24', '10.1.1.0', ['storageNodeIDs' => ['6'], 'enabled' => '1']),
        // Move hosts cleared: Branch keeps its hosts.
        $row(2, 'Branch 10.2.2.0/24', '10.2.2.0', ['bootFiles' => '1', 'moveHosts' => '0']),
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
// Location wins over a scope, so a stored scope only takes effect for the
// hosts that leave the location.
// Then the pin pass (#2962): Annex's host outside the new scope (13) is
// pinned to that scope and leaves Annex too. Branch has only an opted-out
// row stored, so it pins nothing.
$check(
    'the hosts of the location inside the new scope leave that location only',
    [[1, [11, 12]], [1, [13]]] === $removed
);
$check(
    'the host left behind is pinned to the location\'s scope',
    [[101, [13]]] === $pins
    && 1 === $answer['body']['pinned']
    && 0 === $answer['body']['notPinned']
    && 0 === $answer['body']['notMoved']
);
$check(
    'the result counts the hosts moved; an opted-out row moves none',
    2 === $answer['body']['results'][0]['moved']
    && 0 === $answer['body']['results'][1]['moved']
);
$check(
    'coveredHosts follows an edited prefix (/8 takes the roaming host too)',
    [11, 12, 13] === ScopeMigration::coveredHosts($data['hosts'], 1, 'v4', '10.0.0.0', 8)
);
$check(
    'coveredHosts matches IPv6 by /64 and never an IPv4 host',
    [31] === ScopeMigration::coveredHosts(
        [
            ['locationID' => 3, 'hostID' => 31, 'ip' => '2001:db8:1:2::50'],
            ['locationID' => 3, 'hostID' => 32, 'ip' => '2001:db8:1:3::50'],
            ['locationID' => 3, 'hostID' => 33, 'ip' => '10.1.1.1'],
        ],
        3,
        'v6',
        '2001:db8:1:2::',
        64
    )
);
$check(
    'a host outside the network is not moved by the row',
    !in_array(13, $removed[0][1] ?? [], true)
);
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
// Kernels/Inits from location carries over as "Serve boot files from site
// nodes", read from the server's location row, never the request.
$check(
    'a location with Kernels/Inits on gets boot files on',
    true === $added[0][0]['bootFiles']
);
$check(
    'a location with it off gets boot files off, even if the request says on',
    false === $added[1][0]['bootFiles']
);
$check(
    'each stored scope is audited as core audits a new scope',
    2 === count(\FOG\Audit\Audit::$rows)
    && 'netscope.added' === \FOG\Audit\Audit::$rows[0]['type']
    && 'settings.edit' === \FOG\Audit\Audit::$rows[0]['permission']
    && 'Annex 10.1.1.0/24 10.1.1.0/24 boot files on site group none' === \FOG\Audit\Audit::$rows[0]['text']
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

// A duplicate on add (two saves at once): the unique key refuses the second.
// The row returns the error and moves no host of that location.
\FOG\Managers\NetworkScopeManager::$throwOnAdd = new \RuntimeException('Duplicate entry for key nsName');
\FOG\Managers\NetworkScopeManager::$duplicateField = 'name';
$addedBefore = count(\FOG\Managers\NetworkScopeManager::$added);
$auditBefore = count(\FOG\Audit\Audit::$rows);
$removedBefore = count($removed);
$answer = ScopeMigration::create([$row(1, 'Annex raced', '10.1.1.0')], 7, $data);
\FOG\Managers\NetworkScopeManager::$duplicateField = '';
$check(
    'a duplicate on add returns the error',
    422 === $answer['code']
    && 0 === $answer['body']['results'][0]['id']
    && 'A scope with this name already exists.' === $answer['body']['results'][0]['error']
);
$check(
    'a duplicate on add stores, audits and moves nothing',
    $addedBefore === count(\FOG\Managers\NetworkScopeManager::$added)
    && $auditBefore === count(\FOG\Audit\Audit::$rows)
    && $removedBefore === count($removed)
);

// A core with group sources: a location with only a group stores the group
// id from the server's row and no nodes, whatever the request names.
$addedBefore = count(\FOG\Managers\NetworkScopeManager::$added);
$auditBefore = count(\FOG\Audit\Audit::$rows);
$grouped = $data;
$grouped['locations'] = [
    ['id' => 3, 'name' => 'Depot', 'storagenodeID' => 0, 'storagegroupID' => 8, 'nodeIDs' => [4, 6], 'tftp' => false],
];
$grouped['hosts'] = [];
$grouped['scopes'] = [];
$grouped['groupIDs'] = [8];
$grouped['groupSource'] = true;
$answer = ScopeMigration::create(
    [$row(3, 'Depot 10.3.3.0/24', '10.3.3.0', ['storageGroupID' => '9', 'storageNodeIDs' => ['5']])],
    7,
    $grouped
);
$stored = \FOG\Managers\NetworkScopeManager::$added[$addedBefore][0] ?? [];
$check('a group-only location is created', 200 === $answer['code']);
$check(
    'a group-only location stores the group from the server and no nodes',
    8 === ($stored['storageGroupID'] ?? null) && [] === ($stored['storageNodeIDs'] ?? null)
);
$check(
    'the audit row names the site group',
    ($auditBefore + 1) === count(\FOG\Audit\Audit::$rows)
    && 'Depot 10.3.3.0/24 10.3.3.0/24 boot files off site group 8'
    === \FOG\Audit\Audit::$rows[$auditBefore]['text']
);

if ($fails) {
    echo 'FAIL (' . count($fails) . ")\n";
    exit(1);
}
echo "ok\n";
exit(0);
