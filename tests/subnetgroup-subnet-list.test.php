<?php
/**
 * A subnet group takes a valid CIDR list and no other.
 *
 * The add page had a broken regex, so no list passed. The check-in hook threw
 * on a mask such as /33, and an entry with no mask matched every host.
 *
 * This runs the real pages, Item and hook. Core is a stub.
 *
 * Usage: php tests/subnetgroup-subnet-list.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    class FOGController
    {
        public static $saved = [];
        private $_data = [];
        public function set($key, $value)
        {
            $this->_data[$key] = $value;
            return $this;
        }
        public function get($key)
        {
            return $this->_data[$key] ?? '';
        }
        public function save()
        {
            self::$saved[] = $this->_data;
            return $this;
        }
    }

    class FOGPage
    {
        public $obj;
        public static function checkAuthAndCSRF()
        {
        }
        // Core catches what the callback throws and shows its message.
        protected function handleAddPost($class, $event, $msg, $ok, $fail, $create)
        {
            $fault = false;
            $create($fault);
        }
    }

    class Hook
    {
        public static function resolveHostname($name)
        {
            return $name;
        }
    }
}

namespace FOG\Items {
    class Group
    {
        private $_id;
        public function __construct($id)
        {
            $this->_id = $id;
        }
        public function get()
        {
            return ['id' => $this->_id];
        }
    }
}

namespace FOG\Router {
    class Route
    {
        public static $rows = [];
        public static function getList($class)
        {
            return self::$rows;
        }
    }
}

namespace FOG\Plugins\SubnetGroup\Managers {
    class SubnetGroupManager
    {
        public function exists(...$args)
        {
            return false;
        }
    }
}

namespace FOG\Plugins\SubnetGroup\Pages {
    // The page reads the POST through this name. The CLI has no POST.
    function filter_input($type, $name)
    {
        return $GLOBALS['post'][$name] ?? null;
    }
}

namespace {
    use FOG\Base\FOGController;
    use FOG\Router\Route;

    $root = dirname(__DIR__) . '/subnetgroup/src';
    require $root . '/Items/SubnetGroup.php';
    require $root . '/Pages/SubnetGroupManagement.php';
    require $root . '/Hooks/AddSubnetGroupHost.php';

    $failures = [];
    $checks = 0;
    $check = function ($name, $ok) use (&$failures, &$checks) {
        $checks++;
        if (!$ok) {
            $failures[] = $name;
        }
    };
    $good = [
        '192.168.1.0/24',
        '192.168.1.0/24, 10.1.0.0/16',
        "10.0.0.0/8 ,  172.16.0.0/12,0.0.0.0/0",
        '255.255.255.255/32',
    ];
    $bad = [
        '', '10.0.0.0', '10.0.0.0/33', '10.0.0.0/255.255.255.0', '256.0.0.0/8',
        '10.0.0.0/8,', '10.0.0.0/8, 10.1.0.0', 'x 10.0.0.0/8', '10.0.0/8',
        '010.0.0.0/8', '10.01.0.0/16', '10.0.0.001/32',
    ];

    $page = (new \ReflectionClass('\FOG\Plugins\SubnetGroup\Pages\SubnetGroupManagement'))
        ->newInstanceWithoutConstructor();
    $submit = function ($subnets, $method) use ($page) {
        $GLOBALS['post'] = [
            'subnetgroup' => 'lab', 'description' => '', 'group' => '3',
            'subnets' => $subnets,
        ];
        FOGController::$saved = [];
        $page->obj = new \FOG\Plugins\SubnetGroup\Items\SubnetGroup();
        try {
            $page->{$method}();
        } catch (\Throwable $e) {
            return $e->getMessage();
        }
        return '';
    };
    foreach ($good as $list) {
        $stored = str_replace(',', ', ', preg_replace('/\s+/', '', $list));
        $check("add accepts '$list'", '' === $submit($list, 'addPost'));
        $check("add stores '$list'", $stored === (FOGController::$saved[0]['subnets'] ?? null));
        $check("edit accepts '$list'", '' === $submit($list, 'subnetgroupGeneralPost'));
    }
    foreach ($bad as $list) {
        $check("add refuses '$list'", '' !== $submit($list, 'addPost'));
        $check("edit refuses '$list'", '' !== $submit($list, 'subnetgroupGeneralPost'));
        // Every other writer (API, import) ends in save().
        FOGController::$saved = [];
        $message = '';
        try {
            (new \FOG\Plugins\SubnetGroup\Items\SubnetGroup())
                ->set('subnets', $list)
                ->save();
        } catch (\Exception $e) {
            $message = $e->getMessage();
        }
        $check("save() refuses '$list' with a message", false !== strpos($message, 'CIDR'));
        $check("save() stores nothing for '$list'", [] === FOGController::$saved);
    }
    $check('save() takes a valid list', (bool)(new \FOG\Plugins\SubnetGroup\Items\SubnetGroup())
        ->set('subnets', '10.0.0.0/8')->save());

    // A stored row with bad entries: the hook skips them and goes on.
    $hook = (new \ReflectionClass('\FOG\Plugins\SubnetGroup\Hooks\AddSubnetGroupHost'))
        ->newInstanceWithoutConstructor();
    $run = function ($subnets) use ($hook) {
        Route::$rows = [(object)['groupID' => 3, 'subnets' => $subnets]];
        $Host = new class {
            public $added = [];
            public function get($key)
            {
                return ['mac' => 'm', 'name' => 'pc', 'ip' => '10.1.2.3', 'groups' => []][$key];
            }
            public function addGroup($id)
            {
                $this->added[] = $id;
                return $this;
            }
            public function save()
            {
                return $this;
            }
        };
        try {
            $hook->addSubnetGroupHost(['Host' => $Host]);
        } catch (\Throwable $e) {
            return get_class($e);
        }
        return $Host->added;
    };
    // ip2long() does not read 010.0.0.0, so /1 would match each low address.
    foreach (['10.0.0.0/33', '10.0.0.0/255.255.255.0', '192.168.0.0', '', '010.0.0.0/1'] as $entry) {
        $got = $run($entry);
        $check("hook skips '$entry': " . json_encode($got), [] === $got);
        $got = $run("$entry, 10.1.0.0/16");
        $check("hook goes on after '$entry': " . json_encode($got), [3] === $got);
    }
    $check('hook does not match another subnet', [] === $run('192.168.0.0/16'));

    foreach ($failures as $failure) {
        fwrite(STDERR, "FAIL: $failure\n");
    }
    /*
     * The reply to a create. Only load() fills the 'group' relationship, so
     * the new item has none, and the hook must find the group by its id.
     */
    require $root . '/Hooks/AddSubnetGroupAPI.php';
    $class = new \ReflectionClass(\FOG\Plugins\SubnetGroup\Hooks\AddSubnetGroupAPI::class);
    $new = (new \FOG\Plugins\SubnetGroup\Items\SubnetGroup())->set('groupID', 7);
    $data = ['id' => 1];
    try {
        $class->newInstanceWithoutConstructor()->adjustGetter(
            ['classname' => 'subnetgroup', 'class' => $new, 'data' => &$data]
        );
    } catch (\Throwable $e) {
        $data = $e->getMessage();
    }
    $check('the reply to a create holds the group', ['id' => 1, 'group' => ['id' => 7]] === $data);

    echo $checks . ' checks, ' . count($failures) . " failed\n";
    exit($failures ? 1 : 0);
}
