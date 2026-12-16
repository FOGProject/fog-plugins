<?php
/**
 * The Location -> scope proposals (#2892 phase 4).
 *
 * ScopeMigration::propose() turns locations, their hosts and the existing
 * scopes into one proposed site scope per (location, network). Pinned here:
 *  - hosts group by /24 (IPv4) and /64 (IPv6), and the row counts them;
 *  - a host with no valid address is counted per location and proposes
 *    nothing;
 *  - the site nodes: the location's own node, else its group's enabled
 *    nodes, else none;
 *  - a row that overlaps an existing scope, or an earlier proposal, carries
 *    the error and names the scope;
 *  - a long location name is cut so the whole name fits the scope limit;
 *  - rows sort by location name, then network.
 *
 * Usage: php tests/location-migrate-proposals.test.php
 * Exit status 0 = pass, 1 = fail.
 */

$root = dirname(__DIR__);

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

$validNodes = [4, 5, 6];
$locations = [
    ['id' => 2, 'name' => 'Branch', 'storagenodeID' => 5, 'nodeIDs' => [4, 6]],
    ['id' => 1, 'name' => 'Annex', 'storagenodeID' => 99, 'nodeIDs' => [6, 4]],
    ['id' => 3, 'name' => 'Closet', 'storagenodeID' => 0, 'nodeIDs' => []],
];
$hosts = [
    ['locationID' => 2, 'ip' => '10.2.3.5'],
    ['locationID' => 2, 'ip' => '10.2.3.200'],
    ['locationID' => 2, 'ip' => '10.2.9.1'],
    ['locationID' => 2, 'ip' => '2001:db8:1:2::5'],
    ['locationID' => 2, 'ip' => ''],
    ['locationID' => 2, 'ip' => 'not an address'],
    ['locationID' => 2, 'ip' => '0.0.0.0'],
    ['locationID' => 1, 'ip' => '192.168.7.7'],
    ['locationID' => 3, 'ip' => '172.16.0.9'],
    ['locationID' => 8, 'ip' => '10.9.9.9'],
];
$out = ScopeMigration::propose($locations, $hosts, [], $validNodes);
$rows = $out['rows'];
$byKey = [];
foreach ($rows as $r) {
    $byKey[$r['key']] = $r;
}

$check('one row per location and network', 5 === count($rows));
$check(
    'an IPv4 host groups into its /24 and the row counts the hosts',
    isset($byKey['2|10.2.3.0/24'])
    && 2 === $byKey['2|10.2.3.0/24']['hosts']
    && 24 === $byKey['2|10.2.3.0/24']['prefix']
    && 'v4' === $byKey['2|10.2.3.0/24']['family']
);
$check('another /24 is its own row', isset($byKey['2|10.2.9.0/24']));
$check(
    'an IPv6 host groups into its /64',
    isset($byKey['2|2001:db8:1:2::/64'])
    && 'v6' === $byKey['2|2001:db8:1:2::/64']['family']
    && 64 === $byKey['2|2001:db8:1:2::/64']['prefix']
);
$check(
    'hosts with no valid address are counted and propose nothing',
    3 === ($out['noAddress'][2] ?? 0)
);
$check('a host of an unknown location is ignored', !isset($out['noAddress'][8]));
$check(
    'the location node is the site node when it exists',
    [5] === $byKey['2|10.2.3.0/24']['nodeIDs']
);
$check(
    'a node that does not exist falls back to the group nodes, ascending',
    [4, 6] === $byKey['1|192.168.7.0/24']['nodeIDs']
);
$check(
    'no node and an empty group gives no site nodes',
    [] === $byKey['3|172.16.0.0/24']['nodeIDs']
);
$check(
    'the rows sort by location name, then network',
    // Annex (1), Branch (2), Closet (3); inside Branch, v4 by address, then v6.
    ['1|192.168.7.0/24', '2|10.2.3.0/24', '2|10.2.9.0/24',
     '2|2001:db8:1:2::/64', '3|172.16.0.0/24'] === array_column($rows, 'key')
);
$check(
    'the proposed name is "<location> <network>/<prefix>"',
    'Branch 10.2.3.0/24' === $byKey['2|10.2.3.0/24']['name']
);
$check('a clean row has no error', '' === $byKey['2|10.2.3.0/24']['error']);

// An existing scope that overlaps: the row is refused and names it.
$existing = [
    ['name' => 'HQ', 'family' => 'v4', 'network' => '10.2.2.0', 'prefix' => 23],
];
$out = ScopeMigration::propose($locations, $hosts, $existing, $validNodes);
$byKey = [];
foreach ($out['rows'] as $r) {
    $byKey[$r['key']] = $r;
}
$check(
    'a row that overlaps an existing scope is refused and names it',
    'overlaps' === $byKey['2|10.2.3.0/24']['error']
    && 'HQ' === $byKey['2|10.2.3.0/24']['conflict']
);
$check(
    'a row that does not overlap is still proposed',
    '' === $byKey['2|10.2.9.0/24']['error']
);

// Two locations on one network: the second row overlaps the first proposal.
$twoLoc = [
    ['id' => 1, 'name' => 'Alpha', 'storagenodeID' => 4, 'nodeIDs' => []],
    ['id' => 2, 'name' => 'Beta', 'storagenodeID' => 5, 'nodeIDs' => []],
];
$twoHosts = [
    ['locationID' => 1, 'ip' => '10.5.5.1'],
    ['locationID' => 2, 'ip' => '10.5.5.2'],
];
$out = ScopeMigration::propose($twoLoc, $twoHosts, [], $validNodes);
$check(
    'the first of two locations on one network is proposed',
    '' === $out['rows'][0]['error']
);
$check(
    'the second overlaps the first proposal and names it',
    'overlaps' === $out['rows'][1]['error']
    && 'Alpha 10.5.5.0/24' === $out['rows'][1]['conflict']
);

// A long location name is cut, and the network stays whole.
$long = str_repeat('Long ', 30);
$out = ScopeMigration::propose(
    [['id' => 1, 'name' => $long, 'storagenodeID' => 4, 'nodeIDs' => []]],
    [['locationID' => 1, 'ip' => '10.6.6.6']],
    [],
    $validNodes
);
$name = $out['rows'][0]['name'];
$check('a long name is cut to the scope limit', strlen($name) <= 64);
$check(
    'the cut name still ends in the network and prefix',
    ' 10.6.6.0/24' === substr($name, -12)
);
$check('the cut name is accepted', '' === $out['rows'][0]['error']);

// The site source: a group, kept as a group, when core can store one.
$src = function (array $loc, $groupSource) use ($validNodes) {
    return ScopeMigration::sourceFor($loc, $validNodes, [8], $groupSource);
};
$groupOnly = ['id' => 1, 'storagenodeID' => 0, 'storagegroupID' => 8, 'nodeIDs' => [6, 4]];
$check(
    'a group-only location with a group source gives the group and no nodes',
    [[], 8] === $src($groupOnly, true)
);
$check(
    'without a group source the group nodes are copied',
    [[4, 6], null] === $src($groupOnly, false)
);
$check(
    'a location with its own node gives that node and no group',
    [[5], null] === $src(['storagenodeID' => 5] + $groupOnly, true)
);
$check(
    'an empty group still gives the group',
    [[], 8] === $src(['nodeIDs' => []] + $groupOnly, true)
);
$check(
    'a group that does not exist falls back to the node copy',
    [[4, 6], null] === $src(['storagegroupID' => 77] + $groupOnly, true)
);
$out = ScopeMigration::propose(
    [['id' => 1, 'name' => 'Depot'] + $groupOnly],
    [['locationID' => 1, 'ip' => '10.8.8.8']],
    [],
    $validNodes,
    [8],
    true
);
$check(
    'propose carries the group and no nodes on the row',
    8 === $out['rows'][0]['storageGroupID'] && [] === $out['rows'][0]['nodeIDs']
);
$out = ScopeMigration::propose(
    [['id' => 1, 'name' => 'Depot'] + $groupOnly],
    [['locationID' => 1, 'ip' => '10.8.8.8']],
    [],
    $validNodes
);
$check(
    'propose without the group arguments copies the nodes',
    null === $out['rows'][0]['storageGroupID'] && [4, 6] === $out['rows'][0]['nodeIDs']
);
$check('the stub core can store a group source', ScopeMigration::groupSource());

if ($fails) {
    echo 'FAIL (' . count($fails) . ")\n";
    exit(1);
}
echo "ok\n";
exit(0);
