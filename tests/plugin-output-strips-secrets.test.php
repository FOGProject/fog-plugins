<?php
/**
 * What a plugin hands out holds no secret (fogproject#3612).
 *
 * Core's emitter strips the secrets of a nested record only when core's own
 * embed() noted the class of that record. A plugin cannot call embed(), and a
 * report sends listem() rows with no emitter at all. So a plugin must strip:
 *
 *   - the node and the host that the location getter and the location
 *     association getter embed, also through host?expand=location;
 *   - the rows of the LDAP report, in the grid and in the CSV.
 *
 * The test also reads the source of each plugin, so that a new embed of a
 * record with secrets does not ship without a strip.
 *
 * With FOG_CORE set to a fogproject checkout, the same reads run through core's
 * own getter, with canary values in a fake database.
 *
 * Usage: php tests/plugin-output-strips-secrets.test.php
 *        FOG_CORE=/path/to/fogproject php tests/plugin-output-strips-secrets.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    $root = dirname(__DIR__);

    /**
     * Each secret value in the test has this word.
     */
    const CANARY = 'CANARY';

    /**
     * The reads through core's own getter and emitter rules.
     *
     * @param string $root the plugin tree
     *
     * @return array what each read hands out, by name
     */
    function coreReads($root)
    {
        require getenv('FOG_CORE') . '/tests/lib/fog-test-harness.php';
        FogTestHarness::boot('plugin-output-strips-secrets');
        $db = FogTestHarness::fakeDb();
        $node = [
            'ngmID' => 2, 'ngmMemberName' => 'node', 'ngmGroupID' => 1, 'ngmIsEnabled' => 1,
            'ngmHostname' => '10.0.0.1', 'ngmRootPath' => '/images', 'ngmFTPPath' => '/images',
            'ngmUser' => 'fog', 'ngmPass' => CANARY . '-node-pass', 'ngmKey' => CANARY . '-node-key'
        ];
        $group = ['ngID' => 1, 'ngName' => 'default'];
        $host = [
            'hostID' => 5, 'hostName' => 'pc', 'hostADPass' => CANARY . '-ad',
            'hostProductKey' => CANARY . '-key', 'hostPubKey' => CANARY . '-pub',
            'hostSecToken' => CANARY . '-sec', 'hostPrevSecToken' => CANARY . '-prev',
            'hostInfoKey' => CANARY . '-token', 'hmMAC' => '00:11:22:33:44:55', 'hmPrimary' => 1
        ];
        // A load joins the related records, so their columns are in the row.
        $location = ['lID' => 3, 'lName' => 'site', 'lStorageGroupID' => 1, 'lStorageNodeID' => 2]
            + $group + $node;
        $rows = [
            'location' => $location,
            'locationAssoc' => ['laID' => 4, 'laLocationID' => 3, 'laHostID' => 5] + $host + $location,
            'nfsGroupMembers' => $node,
            'nfsGroups' => $group,
            'hosts' => $host
        ];
        $db->responder = static function ($sql, $params) use ($rows) {
            if (!preg_match('/FROM\s+`(\w+)`/', $sql, $from) || !isset($rows[$from[1]])) {
                return null;
            }
            // A list of ids selects one column and reads many rows. A record
            // load reads one row.
            return preg_match('/^\s*SELECT\s+`(?:\w+`\.`)?\w+`\s+FROM/i', $sql)
                ? [$rows[$from[1]]]
                : $rows[$from[1]];
        };
        FogTestHarness::markVerdict();

        // A node asks its server if it is online, and a host with no MAC
        // writes to the debug log. Neither is here.
        foreach (['FOGURLRequests', 'FOGCore'] as $name) {
            $static = new \ReflectionProperty(\FOG\Base\FOGBase::class, $name);
            if (PHP_VERSION_ID < 80100) {
                $static->setAccessible(true);
            }
            $static->setValue(null, new class {
                public function __call($method, $arguments)
                {
                    return [];
                }
            });
        }

        require $root . '/location/src/Items/Location.php';
        require $root . '/location/src/Items/LocationAssociation.php';
        require $root . '/location/src/Hooks/AddLocationAPI.php';
        class_alias('FOG\Plugins\Location\Items\Location', 'Location');
        class_alias('FOG\Plugins\Location\Items\LocationAssociation', 'LocationAssociation');
        $hook = (new \ReflectionClass('FOG\Plugins\Location\Hooks\AddLocationAPI'))
            ->newInstanceWithoutConstructor();
        $hook->node = 'location';
        $manager = new \ReflectionProperty(\FOG\Base\FOGBase::class, 'HookManager');
        if (PHP_VERSION_ID < 80100) {
            $manager->setAccessible(true);
        }
        $manager->getValue()->register('API_GETTER', [$hook, 'adjustGetter']);
        $manager->getValue()->register('API_PLUGIN_ITEMS', [$hook, 'addPluginItems']);

        $location = new \FOG\Plugins\Location\Items\Location(3);
        $association = new \FOG\Plugins\Location\Items\LocationAssociation(4);
        $get = static function ($class, $object) {
            return \FOG\Router\Route::getter($class, $object);
        };
        // The host route with ?expand=location. The emitter's own strip runs
        // on it, as for a response.
        $_GET['expand'] = 'location';
        $_SERVER['QUERY_STRING'] = 'expand=location';
        \FOG\Router\Route::indiv('host', 5);
        $host = json_decode(\FOG\Router\Route::getData(), true);

        // The LDAP report, with the plugin's own declaration of its secret.
        require $root . '/ldap/src/Items/LDAP.php';
        require $root . '/ldap/src/Managers/LDAPManager.php';
        require $root . '/ldap/src/Hooks/AddLDAPAPI.php';
        require $root . '/ldap/src/Reports/LDAP_Report.php';
        class_alias('FOG\Plugins\LDAP\Items\LDAP', 'LDAP');
        class_alias('FOG\Plugins\LDAP\Managers\LDAPManager', 'LDAPManager');
        $ldapHook = (new \ReflectionClass('FOG\Plugins\LDAP\Hooks\AddLDAPAPI'))->newInstanceWithoutConstructor();
        $ldapHook->node = 'ldap';
        $manager->getValue()->register('API_SENSITIVE_FIELDS', [$ldapHook, 'declareSensitiveFields']);
        $report = (new \ReflectionClass('FOG\Plugins\LDAP\Reports\LDAP_Report'))->newInstanceWithoutConstructor();
        $method = new \ReflectionMethod($report, 'reportRows');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $rows = $method->invoke($report);
        // The CSV takes the columns that the request names and the rows have.
        $csv = \FOG\Pages\ReportManagement::pickExportColumns(
            array_keys((array)($rows['data'][0] ?? [])),
            ['name', 'bindDN', 'bindPwd'],
            []
        );

        // The control. The fake database fills each column of a list row with
        // the column name, so lsBindPwd stands for the password here.
        \FOG\Router\Route::listem('ldap');
        $listed = \FOG\Router\Route::getData();

        return [
            'raw-report' => $listed,
            'report' => $rows,
            'csv' => $csv[0],
            'location' => $get('location', $location),
            'association' => $get('locationassociation', $association),
            'expand' => \FOG\Router\Route::stripSensitivePayload($host),
            // What core itself gives at the top level of GET by id.
            'top-storagenode' => \FOG\Router\Route::stripSensitive(
                'storagenode',
                $get('storagenode', new \FOG\Items\StorageNode(2)),
                true
            ),
            'top-host' => \FOG\Router\Route::stripSensitive(
                'host',
                $get('host', new \FOG\Items\Host(5)),
                true
            ),
            // The control: the fake database does hold the secrets.
            'raw-storagenode' => $get('storagenode', new \FOG\Items\StorageNode(2)),
            'raw-host' => $get('host', new \FOG\Items\Host(5))
        ];
    }

    if ('core-reads' === ($argv[1] ?? '')) {
        echo "\n", json_encode(coreReads($root)), "\n";
        exit(0);
    }
}

namespace FOG\Router {
    if ('' === (string)getenv('FOG_CORE') || 'core-reads' !== ($GLOBALS['argv'][1] ?? '')) {
        /**
         * Core's router, as far as the plugin code calls it.
         */
        class Route
        {
            const SECRETS = [
                'storagenode' => ['pass', 'key'],
                'host' => ['ADPass', 'productKey', 'token', 'pub_key', 'sec_tok', 'prev_sec_tok'],
                'ldap' => ['bindPwd']
            ];
            public static $records = [];
            public static $hook;
            private static $_data;

            public static function getter($classname, $class)
            {
                $data = self::$records[$classname];
                if (self::$hook) {
                    $arguments = ['data' => &$data, 'classname' => &$classname, 'class' => &$class];
                    self::$hook->adjustGetter($arguments);
                }
                return $data;
            }

            public static function stripSensitive($classname, $data, $alwaysOnly = false)
            {
                if (is_array($data)) {
                    foreach (self::SECRETS[$classname] ?? [] as $field) {
                        unset($data[$field]);
                    }
                }
                return $data;
            }

            public static function stripSensitivePayload($data)
            {
                foreach ($data['data'] as $i => $row) {
                    $data['data'][$i] = self::stripSensitive($data['_lang'], $row);
                }
                return $data;
            }

            public static function listem($class)
            {
                self::$_data = [
                    '_lang' => $class,
                    'data' => [['id' => 1, 'name' => 'dc', 'bindDN' => 'cn=svc', 'bindPwd' => CANARY . '-bind']]
                ];
            }

            public static function getData()
            {
                return json_encode(self::$_data);
            }

            public static function getIds($class, $find = [], $field = 'id')
            {
                return [3];
            }

            public static function wantsExpand($token)
            {
                return 'location' === $token;
            }
        }
    }
}

namespace FOG\Base {
    if ('core-reads' !== ($GLOBALS['argv'][1] ?? '')) {
        class Hook
        {
            public function __construct()
            {
            }
            protected function registerInstalled(array $registrations)
            {
            }
        }
        class FOGCore
        {
            public static function fastmerge(array $first, array ...$more)
            {
                return array_merge($first, ...$more);
            }
        }
    }
}

namespace FOG\Pages {
    if ('core-reads' !== ($GLOBALS['argv'][1] ?? '')) {
        class ReportManagement
        {
        }
    }
}

namespace FOG\Plugins\Location\Items {
    if ('core-reads' !== ($GLOBALS['argv'][1] ?? '')) {
        class Location
        {
            public function __construct($id = 0)
            {
            }
            public function isValid()
            {
                return true;
            }
            public function get($key = '')
            {
                if ('' === $key) {
                    return ['id' => 3, 'name' => 'site'];
                }
                return 'name' === $key ? 'site' : null;
            }
        }
    }
}

namespace {
    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    $clean = static function ($data) {
        return is_array($data) && false === strpos(json_encode($data), CANARY);
    };

    require $root . '/location/src/Hooks/AddLocationAPI.php';
    require $root . '/ldap/src/Reports/LDAP_Report.php';
    $route = 'FOG\Router\Route';
    $route::$records = [
        'storagenode' => ['id' => 2, 'name' => 'node', 'user' => 'fog', 'pass' => CANARY . '-pass', 'key' => CANARY . '-key'],
        'storagegroup' => ['id' => 1, 'name' => 'default'],
        'host' => ['id' => 5, 'name' => 'pc', 'ADPass' => CANARY . '-ad', 'productKey' => CANARY . '-pk', 'token' => CANARY . '-t'],
        'location' => [],
        'locationassociation' => []
    ];
    $hook = new \FOG\Plugins\Location\Hooks\AddLocationAPI();
    $route::$hook = $hook;
    // An object of the plugin model, or of a record that it holds.
    $object = new class {
        public function get($key = '')
        {
            return 'id' === $key ? 5 : ('' === $key ? ['id' => 5] : $this);
        }
    };

    $data = $route::getter('location', $object);
    $check('the location getter embeds the node', 'node' === ($data['storagenode']['name'] ?? null));
    $check('the location getter holds no node secret', $clean($data));

    $data = $route::getter('locationassociation', $object);
    $check('the association getter embeds the host', 'pc' === ($data['host']['name'] ?? null));
    $check('the association getter holds no host secret', $clean($data));

    $items = [];
    $classname = 'host';
    $arguments = ['classname' => &$classname, 'class' => &$object, 'pluginItems' => &$items];
    $hook->addPluginItems($arguments);
    $check('host?expand=location embeds the node', 'node' === ($items['location']['storagenode']['name'] ?? null));
    $check('host?expand=location holds no node secret', $clean($items));

    $report = (new \ReflectionClass('FOG\Plugins\LDAP\Reports\LDAP_Report'))->newInstanceWithoutConstructor();
    $method = new \ReflectionMethod($report, 'reportRows');
    if (PHP_VERSION_ID < 80100) {
        $method->setAccessible(true);
    }
    $payload = $method->invoke($report);
    $check('the LDAP report has its columns', 'cn=svc' === ($payload['data'][0]['bindDN'] ?? null));
    $check('the LDAP report rows hold no bind password', $clean($payload) && !array_key_exists('bindPwd', $payload['data'][0]));

    // Each report that lists a class with a declared secret strips it. The
    // Windows key report shows the key on purpose, and a key is all it has.
    $secretClasses = [];
    foreach (glob("$root/*/src/Hooks/*API.php") as $file) {
        // 'always' is the secret tier. 'fields' also names server-owned fields.
        preg_match_all("/\['always'\]\[(\\\$this->node|'\w+')\]/", file_get_contents($file), $found);
        foreach ($found[1] as $name) {
            $secretClasses[] = '$this->node' === $name ? basename(dirname($file, 3)) : trim($name, "'");
        }
    }
    foreach (glob("$root/*/src/Reports/*.php") as $file) {
        $source = file_get_contents($file);
        preg_match_all("/Route::listem\('(\w+)'/", $source, $listed);
        foreach (array_intersect($listed[1], $secretClasses) as $class) {
            $check(
                basename($file) . " strips the $class rows",
                'windowskey' === $class || false !== strpos($source, 'stripSensitivePayload(')
            );
        }
    }
    $check('the scan finds the classes with secrets', in_array('ldap', $secretClasses, true) && in_array('directorydomain', $secretClasses, true));

    // Each embed of a core record with secrets is inside a strip of the same
    // class, or is stripped on the next lines.
    $seen = 0;
    foreach (glob("$root/*/src/*/*.php") as $file) {
        $source = file_get_contents($file);
        preg_match_all("/Route::(?:getter|indiv)\(\s*'(host|storagenode|user|task)'/", $source, $found, PREG_OFFSET_CAPTURE);
        foreach ($found[0] as $i => list($text, $at)) {
            $class = $found[1][$i][0];
            // LocationManagement::getStoragenode() answers one field only, see
            // tests/location-storage-lookup.test.php.
            if ('LocationManagement.php' === basename($file)
                && false !== strpos($source, "echo json_encode(['storagegroupID' => \$node['storagegroupID'] ?? '']);")
            ) {
                continue;
            }
            $seen++;
            $near = substr($source, max(0, $at - 120), 360);
            $check(
                basename($file) . " strips the $class that it embeds",
                1 === preg_match("/stripSensitive\(\s*'$class'/", $near)
            );
        }
    }
    $check('the scan finds the embeds', $seen >= 3);

    if ('' === (string)getenv('FOG_CORE')) {
        echo "skip: FOG_CORE is not set, so core's own getter is not used\n";
    } else {
        $out = [];
        $errors = tempnam(sys_get_temp_dir(), 'corereads');
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' core-reads 2>' . escapeshellarg($errors), $out, $status);
        $reads = json_decode((string)end($out), true);
        $check('core renders the reads', 0 === $status && is_array($reads));
        if (0 !== $status || !is_array($reads)) {
            echo "child exit $status, stderr:\n", file_get_contents($errors);
        }
        unlink($errors);
        $reads = (array)$reads;
        $check('the fake database holds the node password', false !== strpos(json_encode($reads['raw-storagenode'] ?? null), CANARY . '-node-pass'));
        $check('the fake database holds the host secrets', false !== strpos(json_encode($reads['raw-host'] ?? null), CANARY . '-ad'));
        $check('listem() on core does give the bind password', false !== strpos($reads['raw-report'] ?? '', 'lsBindPwd-1'));
        $check('the LDAP report on core has its rows', 'lsBindDN-1' === ($reads['report']['data'][0]['bindDN'] ?? null));
        $check('the LDAP report on core gives no bind password', false === strpos(json_encode($reads['report'] ?? null), 'lsBindPwd'));
        $check('the CSV on core takes no bind password column', ['name', 'bindDN'] === ($reads['csv'] ?? null));
        foreach (['report', 'location', 'association', 'expand'] as $name) {
            $check("$name on core holds no secret", $clean($reads[$name] ?? null));
        }
        // A nested record holds no field that GET by id does not give.
        $nested = [
            'location' => [$reads['location']['storagenode'] ?? null, 'top-storagenode'],
            'association' => [$reads['association']['host'] ?? null, 'top-host'],
            'expand' => [$reads['expand']['pluginItems']['location']['storagenode'] ?? null, 'top-storagenode']
        ];
        foreach ($nested as $name => list($record, $top)) {
            $more = array_diff_key((array)$record, (array)($reads[$top] ?? []));
            $check(
                "$name on core: the record is there",
                'fog' === ($record['user'] ?? null) || 'pc' === ($record['name'] ?? null)
            );
            $check("$name on core: no more than GET by id " . implode(',', array_keys($more)), [] === $more);
        }
    }

    printf("%d checks, %d failed\n", $n, $fails);
    exit($fails ? 1 : 0);
}
