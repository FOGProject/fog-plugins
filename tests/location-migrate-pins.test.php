<?php
/**
 * The Location -> scope helper pins what its moves leave behind (#2962).
 *
 * ScopeMigration::create() stores each row as a scope and moves the
 * location's hosts inside it. Then, for each location with a move row stored
 * in the request, it pins the location's other hosts to the lowest of those
 * scope ids and takes them out of the location. Pinned here, through
 * create() with its seams:
 *  - the issue's example: one move row, a host outside it and a host with no
 *    address are pinned to the id add() returned;
 *  - a location whose stored rows all opt out pins nothing;
 *  - the pin target is the lowest id, not the first or the last row's;
 *  - an opted-out row keeps its network's hosts, and is never the target;
 *  - an opted-out row of another location keeps nothing of this one;
 *  - a refused move row starts no pin pass;
 *  - a move whose removal fails counts in notMoved and is not pinned;
 *  - a failed pin write skips the removal and counts in notPinned;
 *  - a failed removal after the pin counts in notPinned;
 *  - the default seams write the pin column alone and answer a bool;
 *  - on FOG 1.6 (a child process) create() refuses and nothing is written.
 *
 * Usage: php tests/location-migrate-pins.test.php
 * Exit status 0 = pass, 1 = fail.
 */

// The default pin writer's manager: records update() and answers $answer.
namespace FOG\Managers {
    class HostManager
    {
        public static $calls = [];
        public static $answer = true;
        public function update($findWhere = [], $whereOperator = 'AND', $insertData = [])
        {
            self::$calls[] = [$findWhere, $whereOperator, $insertData];
            if (self::$answer instanceof \Throwable) {
                throw self::$answer;
            }
            return self::$answer;
        }
    }
}

// The default removal's model: records removeHost() and can fail.
namespace FOG\Plugins\Location\Items {
    class Location
    {
        public static $valid = true;
        public static $throw = null;
        public static $removed = [];
        private $_id;
        public function __construct($id)
        {
            $this->_id = $id;
        }
        public function isValid()
        {
            return self::$valid;
        }
        public function removeHost($ids)
        {
            self::$removed[] = [$this->_id, $ids];
            return $this;
        }
        public function save()
        {
            if (null !== self::$throw) {
                throw self::$throw;
            }
            return $this;
        }
    }
}

namespace {
    $v16 = 'v16' === ($argv[1] ?? '');
    define('FOG_VERSION', $v16 ? '1.6.0' : '1.8.0-beta.202');
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/tests/stubs/scope-stubs.php';
    require $root . '/location/src/Util/ScopeMigration.php';

    use FOG\Plugins\Location\Util\ScopeMigration;

    // The failures go to the log; keep them out of the test output.
    ini_set('error_log', '/dev/null');

    $fails = [];
    $check = function ($label, $ok) use (&$fails) {
        echo ($ok ? 'ok   ' : 'FAIL ') . $label . "\n";
        if (!$ok) {
            $fails[] = $label;
        }
    };

    // The issue's example. Branch (node 3): A 10.1.0.5, B 192.168.9.9, C
    // with no address. Depot (node 3) is a second location.
    $hosts = [
        ['locationID' => 2, 'hostID' => 31, 'ip' => '10.1.0.5'],
        ['locationID' => 2, 'hostID' => 32, 'ip' => '192.168.9.9'],
        ['locationID' => 2, 'hostID' => 33, 'ip' => ''],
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
    // create() with seams. $removeAnswer decides each removal (default
    // true); $pinAnswer is what every pin write answers.
    $run = function (array $rows, array $hosts, $ids = [], $removeAnswer = null, $pinAnswer = true) {
        $calls = ['remove' => [], 'pin' => []];
        \FOG\Managers\NetworkScopeManager::$nextIds = $ids;
        $data = [
            'locations' => [
                ['id' => 2, 'name' => 'Branch', 'storagenodeID' => 3, 'nodeIDs' => [], 'tftp' => false],
                ['id' => 4, 'name' => 'Depot', 'storagenodeID' => 3, 'nodeIDs' => [], 'tftp' => false],
            ],
            'hosts' => $hosts,
            'scopes' => [],
            'nodeIDs' => [3],
            'nodeNames' => [],
            'writeBlockArgs' => [['NET_interface' => 'eth0'], true],
            'removeHosts' => function ($lid, array $ids) use (&$calls, $removeAnswer) {
                $calls['remove'][] = [$lid, $ids];
                return null === $removeAnswer ? true : $removeAnswer($lid, $ids);
            },
            'pinHosts' => function ($sid, array $ids) use (&$calls, $pinAnswer) {
                $calls['pin'][] = [$sid, $ids];
                return $pinAnswer;
            }
        ];
        $answer = ScopeMigration::create($rows, 7, $data);
        return [$answer, $calls];
    };

    if ($v16) {
        // FOG 1.6: no scopes, so create() refuses before any write, and the
        // notice is empty, as on origin/main.
        $before = count(\FOG\Managers\NetworkScopeManager::$added);
        list($answer, $calls) = $run([$row(2, 'Branch 10.1.0.0/24', '10.1.0.0')], $hosts);
        $ok = 422 === $answer['code']
            && 'This version of FOG has no network scopes.' === $answer['body']['error']
            && !isset($answer['body']['pinned'])
            && [] === $calls['remove'] && [] === $calls['pin']
            && $before === count(\FOG\Managers\NetworkScopeManager::$added)
            && false === ScopeMigration::enabled()
            && '' === ScopeMigration::notice(true, 'x', FOG_VERSION, true);
        echo ($ok ? 'ok' : 'FAIL') . " 1.6\n";
        exit($ok ? 0 : 1);
    }

    // The example: row "Branch 10.1.0.0/24", move on, add() returns 12.
    list($answer, $calls) = $run([$row(2, 'Branch 10.1.0.0/24', '10.1.0.0')], $hosts, [12]);
    $body = $answer['body'];
    $check('the example stores the row as scope 12', 200 === $answer['code'] && 12 === $body['results'][0]['id']);
    $check('the example moves A (row moved 1)', 1 === $body['results'][0]['moved']);
    $check(
        'the example pins B and C to scope 12',
        [[12, [32, 33]]] === $calls['pin']
    );
    $check(
        'the example takes A out by the move, then B and C after the pin',
        [[2, [31]], [2, [32, 33]]] === $calls['remove']
    );
    $check(
        'the example counts pinned 2, notPinned 0, notMoved 0',
        2 === $body['pinned'] && 0 === $body['notPinned'] && 0 === $body['notMoved']
    );
    $check(
        'the message says how many hosts were pinned, and no failure',
        false !== strpos($body['msg'], '2 host(s) outside the new scopes were pinned to their site.')
        && false !== strpos($body['msg'], '1 host(s) were taken out of their location')
        && false === strpos($body['msg'], 'could not leave')
    );

    // Every stored row of the location opts out: no pin pass.
    list($answer, $calls) = $run(
        [$row(2, 'Branch 10.1.0.0/24', '10.1.0.0', ['moveHosts' => '0'])],
        $hosts
    );
    $check(
        'a location whose rows all opt out pins and moves nothing',
        200 === $answer['code'] && [] === $calls['pin'] && [] === $calls['remove']
        && 0 === $answer['body']['pinned'] && 0 === $answer['body']['results'][0]['moved']
    );

    // Three move rows; add() returns 20, 15, 18: the target is 15, which is
    // neither the first row's id nor the last.
    $three = array_merge($hosts, [['locationID' => 2, 'hostID' => 34, 'ip' => '10.5.5.5']]);
    list($answer, $calls) = $run(
        [
            $row(2, 'Branch 10.1.0.0/24', '10.1.0.0'),
            $row(2, 'Branch 192.168.9.0/24', '192.168.9.0'),
            $row(2, 'Branch 10.5.5.0/24', '10.5.5.0'),
        ],
        $three,
        [20, 15, 18]
    );
    $check(
        'with several move rows the pin goes to the lowest returned id',
        [[15, [33]]] === $calls['pin'] && 1 === $answer['body']['pinned']
    );

    // One move row and one opted-out row; the opted-out row gets the lower
    // id, and is still not the target.
    list($answer, $calls) = $run(
        [
            $row(2, 'Branch 10.1.0.0/24', '10.1.0.0'),
            $row(2, 'Branch 192.168.9.0/24', '192.168.9.0', ['moveHosts' => '0']),
        ],
        $hosts,
        [30, 25]
    );
    $check(
        'a host in an opted-out network stays linked and unpinned; the target is the move row',
        [[30, [33]]] === $calls['pin']
        && [[2, [31]], [2, [33]]] === $calls['remove']
        && 1 === $answer['body']['pinned']
    );

    // An opted-out row of Depot keeps Depot's host, not Branch's B on the
    // same network. Depot's move row is refused (it overlaps Branch's
    // scope), so Depot has no pin pass.
    $two = array_merge($hosts, [
        ['locationID' => 4, 'hostID' => 41, 'ip' => '192.168.9.20'],
        ['locationID' => 4, 'hostID' => 42, 'ip' => '172.16.0.9'],
    ]);
    list($answer, $calls) = $run(
        [
            $row(2, 'Branch 10.1.0.0/24', '10.1.0.0'),
            $row(4, 'Depot 192.168.9.0/24', '192.168.9.0', ['moveHosts' => '0']),
            $row(4, 'Depot 10.1.0.0/24', '10.1.0.0'),
        ],
        $two,
        [50, 51]
    );
    $check('the overlapping Depot move row is refused', 0 === $answer['body']['results'][2]['id']);
    $check(
        'only Branch is pinned, B included; Depot keeps both its hosts',
        [[50, [32, 33]]] === $calls['pin']
        && [[2, [31]], [2, [32, 33]]] === $calls['remove']
    );

    // The move's removal fails: A is not moved and not pinned.
    list($answer, $calls) = $run(
        [$row(2, 'Branch 10.1.0.0/24', '10.1.0.0')],
        $hosts,
        [12],
        function ($lid, array $ids) {
            return [31] !== $ids;
        }
    );
    $body = $answer['body'];
    $check(
        'a failed move gives the row moved 0 and counts its hosts in notMoved',
        0 === $body['results'][0]['moved'] && 1 === $body['notMoved']
    );
    $check(
        'a host whose move failed is not pinned',
        [[12, [32, 33]]] === $calls['pin'] && 2 === $body['pinned']
    );
    $check(
        'the message says a host stays in its location',
        false !== strpos($body['msg'], '1 host(s) could not leave their location, so Location still decides for them.')
    );

    // The pin write fails: no removal for those hosts.
    list($answer, $calls) = $run(
        [$row(2, 'Branch 10.1.0.0/24', '10.1.0.0')],
        $hosts,
        [12],
        null,
        false
    );
    $check(
        'a failed pin write skips the removal and counts in notPinned',
        [[2, [31]]] === $calls['remove']
        && 0 === $answer['body']['pinned'] && 2 === $answer['body']['notPinned']
    );

    // The removal after the pin fails.
    list($answer, $calls) = $run(
        [$row(2, 'Branch 10.1.0.0/24', '10.1.0.0')],
        $hosts,
        [12],
        function ($lid, array $ids) {
            return [31] === $ids;
        }
    );
    $check(
        'a failed removal after the pin counts in notPinned',
        [[12, [32, 33]]] === $calls['pin']
        && [[2, [31]], [2, [32, 33]]] === $calls['remove']
        && 0 === $answer['body']['pinned'] && 2 === $answer['body']['notPinned']
        && 0 === $answer['body']['notMoved']
    );

    // The default seams.
    $check('pinHosts() answers true when the write succeeds', true === ScopeMigration::pinHosts(12, [32, 33]));
    $check(
        'pinHosts() writes the pin column alone, by host id',
        [[['id' => [32, 33]], '', ['siteScopeID' => 12]]] === \FOG\Managers\HostManager::$calls
    );
    \FOG\Managers\HostManager::$answer = false;
    $check('pinHosts() answers false when the write fails', false === ScopeMigration::pinHosts(12, [32]));
    \FOG\Managers\HostManager::$answer = new \RuntimeException('down');
    $check('pinHosts() answers false when the write throws', false === ScopeMigration::pinHosts(12, [32]));
    \FOG\Managers\HostManager::$answer = true;

    $check('removeHosts() answers true when the save succeeds', true === ScopeMigration::removeHosts(2, [32, 33]));
    $check(
        'removeHosts() takes the hosts out of that location',
        [[2, [32, 33]]] === \FOG\Plugins\Location\Items\Location::$removed
    );
    \FOG\Plugins\Location\Items\Location::$throw = new \RuntimeException('down');
    $check('removeHosts() answers false when the save throws', false === ScopeMigration::removeHosts(2, [32]));
    \FOG\Plugins\Location\Items\Location::$throw = null;
    \FOG\Plugins\Location\Items\Location::$valid = false;
    $check('removeHosts() answers false for a location that is gone', false === ScopeMigration::removeHosts(2, [32]));
    \FOG\Plugins\Location\Items\Location::$valid = true;

    // FOG 1.6, in a child process: FOG_VERSION is a constant.
    $out = [];
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' v16 2>&1', $out, $rc);
    $check('on FOG 1.6 create() refuses and writes nothing (' . implode(' ', $out) . ')', 0 === $rc);

    if ($fails) {
        echo 'FAIL (' . count($fails) . ")\n";
        exit(1);
    }
    echo "ok\n";
    exit(0);
}
