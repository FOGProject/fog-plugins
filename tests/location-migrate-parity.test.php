<?php
/**
 * The Location -> scope helper matches core where it speaks for core (#2892).
 *
 * Pinned here:
 *  - errorText() says what core's NetworkManagement::_netScopeError() says
 *    for the same code;
 *  - an overlap row's status says no host of the location moves to that
 *    scope, and the overlap is a refusal that moves no host;
 *  - load() leaves out a host that Route::getList() did not return (scoped
 *    away from this user) instead of counting it as "no address";
 *  - the validateSite() fake keeps core's codes: a duplicate name differs
 *    in case only, a name over the limit is "invalid", a misaligned network
 *    is "notnetwork".
 *
 * Usage: php tests/location-migrate-parity.test.php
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

// errorText(): core's wording, code by code.
foreach ([
    'missing' => 'This value is required.',
    'invalid' => 'This value is not valid.',
    'too_long' => 'This value is too long.',
    'duplicate' => 'A scope with this name already exists.',
    'notnetwork' => 'This is not the network address for this prefix.',
    'overlaps' => 'This network overlaps another scope.',
    'too_many' => 'The most scopes are already defined.',
    'prefix64' => 'An IPv6 scope must be a /64.',
    'notglobal' => 'An IPv6 scope needs a global address (2000::/3) or a unique local address (fc00::/7). The unspecified, link-local, and multicast networks are not allowed.',
] as $code => $text) {
    $check('errorText ' . $code . ' is core\'s text', $text === ScopeMigration::errorText($code));
}

// The status of an overlap row.
// Not "the hosts stay": a stored move row of the location can pin them
// (#2962).
$check(
    'an overlap with a named scope says no host moves to that scope',
    'This network overlaps the scope Main 10.1.0.0/16. No host of this location moves to that scope.'
    === ScopeMigration::statusText(['error' => 'overlaps', 'conflict' => 'Main 10.1.0.0/16'])
);
$check('a valid row is Ready', 'Ready' === ScopeMigration::statusText(['error' => '', 'conflict' => '']));
$check(
    'another refusal keeps core\'s plain text',
    'A scope with this name already exists.'
    === ScopeMigration::statusText(['error' => 'duplicate', 'conflict' => 'x'])
);

// An overlap row is refused by create() and moves no host of any location.
$moved = [];
$answer = ScopeMigration::create(
    [['locationID' => '1', 'name' => 'Annex shared', 'network' => '10.1.1.0', 'prefix' => '24', 'family' => 'v4']],
    7,
    [
        'locations' => [['id' => 1, 'name' => 'Annex', 'storagenodeID' => 0, 'nodeIDs' => [], 'tftp' => false]],
        'hosts' => [['locationID' => 1, 'hostID' => 11, 'ip' => '10.1.1.20']],
        'scopes' => [['name' => 'Main', 'family' => 'v4', 'network' => '10.1.0.0', 'prefix' => 16]],
        'nodeIDs' => [],
        'writeBlockArgs' => [['NET_interface' => 'eth0'], true],
        'removeHosts' => function ($lid, array $ids) use (&$moved) {
            $moved[] = [$lid, $ids];
            return true;
        },
        'pinHosts' => function ($sid, array $ids) use (&$moved) {
            $moved[] = ['pin', $sid, $ids];
            return true;
        }
    ]
);
$check(
    'an overlapping network is refused and no host moves',
    422 === $answer['code'] && [] === $moved
    && 'This network overlaps another scope.' === $answer['body']['results'][0]['error']
);

// load(): a host that getList() did not return is left out.
\FOG\Router\Route::$lists = [
    'storagenode' => [],
    'storagegroup' => [(object)['id' => 3, 'name' => 'Depot group']],
    'location' => [(object)['id' => 2, 'name' => 'Branch', 'storagenodeID' => 0, 'storagegroupID' => 3, 'tftp' => 0]],
    'locationassociation' => [
        (object)['hostID' => 1, 'locationID' => 2],
        // Host 2 is site-scoped away from this user: getList() omits it.
        (object)['hostID' => 2, 'locationID' => 2],
        // Host 3 is visible and has no address.
        (object)['hostID' => 3, 'locationID' => 2],
    ],
    'host' => [
        (object)['id' => 1, 'ip' => '10.2.2.5'],
        (object)['id' => 3, 'ip' => ''],
    ],
];
$loaded = ScopeMigration::load();
$check(
    'load() returns the group ids, names and the group source',
    [3] === $loaded['groupIDs'] && [3 => 'Depot group'] === $loaded['groupNames']
    && true === $loaded['groupSource']
    && 3 === $loaded['locations'][0]['storagegroupID']
);
$ids = array_column($loaded['hosts'], 'hostID');
sort($ids);
$check('a host getList() did not return is not loaded', [1, 3] === $ids);
$proposal = ScopeMigration::propose(
    $loaded['locations'],
    $loaded['hosts'],
    [],
    []
);
$check(
    'only a visible host with no address counts as "no address"',
    [2 => 1] === $proposal['noAddress']
);

// The fake keeps core's validateSite() codes.
$site = function ($input, $others = []) {
    return \FOG\Net\NetworkScopes::validateSite(
        $input + ['name' => 'N', 'network' => '10.1.1.0', 'prefix' => '24', 'family' => 'v4'],
        $others
    );
};
$check(
    'a name that differs from another in case is a duplicate',
    'duplicate' === ($site(['name' => 'annex'], [['name' => 'ANNEX']])['errors']['name'] ?? '')
);
$check(
    'a multibyte name differs in case is a duplicate',
    'duplicate' === ($site(['name' => 'ÄBC'], [['name' => 'äbc']])['errors']['name'] ?? '')
);
$check(
    'a name of 64 characters (not bytes) passes',
    [] === $site(['name' => str_repeat('é', 64)])['errors']
);
$check(
    'a name over 64 characters is invalid, as core says',
    'invalid' === ($site(['name' => str_repeat('é', 65)])['errors']['name'] ?? '')
);
$check(
    'a misaligned network is notnetwork',
    'notnetwork' === ($site(['network' => '10.1.1.5'])['errors']['network'] ?? '')
);
$check(
    'the values carry every key core returns',
    ['name', 'description', 'vlan', 'kind', 'interface', 'network', 'prefix',
        'rangeStart', 'rangeEnd', 'router', 'dns', 'leaseTime', 'family']
    === array_keys($site([])['values'])
);
$threw = false;
try {
    (new \FOG\Managers\NetworkScopeManager())->add(['name' => 'x'], 1);
} catch (\LogicException $ex) {
    $threw = true;
}
$check('the manager fake fails when a key core binds is missing', $threw);

if ($fails) {
    echo 'FAIL (' . count($fails) . ")\n";
    exit(1);
}
echo "ok\n";
exit(0);
