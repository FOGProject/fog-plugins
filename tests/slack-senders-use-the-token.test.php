<?php
/**
 * The five Slack senders post with the token of each account.
 *
 * AddSlackAPI::customizeDT() is for the grid, but getList('slack') returns the
 * same columns: the id of a row is the Slack team name. A sender that loads an
 * account from that id gets no token. So the senders load by getIds().
 *
 * The fake getList() here applies the real customizeDT() columns, as listem()
 * does. The handler is a stub that records each request.
 *
 * Usage: php tests/slack-senders-use-the-token.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    class Hook
    {
        public static $HookManager;
        public function __construct()
        {
        }
        public static function registerInstalled()
        {
        }
    }

    class Event
    {
        public static $EventManager;
        public function __construct()
        {
        }
    }

    class FOGController
    {
        public static $table = [];
        private $_data = [];
        public function __construct($id = 0)
        {
            $this->_data = self::$table[$id] ?? [];
        }
        public function get($key)
        {
            return $this->_data[$key] ?? '';
        }
        public function isValid()
        {
            return '' !== (string)$this->get('token')
                && '' !== (string)$this->get('name');
        }
    }

    class FOGManagerController
    {
    }
}

namespace FOG\Plugins\Slack\Util {
    class SlackHandler
    {
        public static $requests = [];
        private $_token;
        public function __construct($token)
        {
            $this->_token = $token;
        }
        public function call($method, $args = [])
        {
            // Only the post fails, so that the grid columns still render.
            if ('tok-broken' === $this->_token && 'chat.postMessage' === $method) {
                throw new \Error('this account fails');
            }
            self::$requests[] = [$method, $this->_token, $args];
            return ['ok' => true, 'team' => 'Team', 'user' => 'fogbot'];
        }
    }
}

namespace FOG\Plugins\Slack\Managers {
    class SlackManager
    {
        public function getColumns()
        {
            return ['id' => 'sID', 'token' => 'sToken', 'name' => 'sUsername'];
        }
    }
}

namespace FOG\Router {
    class Route
    {
        public static $hook;

        public static function getIds($class)
        {
            return array_keys(\FOG\Base\FOGController::$table);
        }

        public static function getList($class)
        {
            $columns = [];
            self::$hook->customizeDT(['classname' => $class, 'columns' => &$columns]);
            $rows = [];
            foreach (\FOG\Base\FOGController::$table as $id => $item) {
                $row = [
                    'sID' => $id,
                    'sToken' => $item['token'],
                    'sUsername' => $item['name']
                ];
                $out = [];
                foreach ($columns as $column) {
                    $value = $row[$column['db']];
                    $out[$column['dt']] = isset($column['formatter'])
                        ? $column['formatter']($value, $row)
                        : $value;
                }
                $rows[] = (object)$out;
            }
            return $rows;
        }
    }
}

namespace {
    $root = dirname(__DIR__) . '/slack/src';
    require $root . '/Items/Slack.php';
    require $root . '/Hooks/AddSlackAPI.php';

    $log = tempnam(sys_get_temp_dir(), 'slacklog');
    ini_set('error_log', $log);

    $failures = [];
    $check = function ($name, $ok) use (&$failures) {
        if (!$ok) {
            $failures[] = $name;
        }
    };

    $manager = new class {
        public function register($event, $listener)
        {
            return $this;
        }
    };
    \FOG\Base\Event::$EventManager = $manager;
    \FOG\Base\Hook::$HookManager = $manager;

    $hook = (new \ReflectionClass('\FOG\Plugins\Slack\Hooks\AddSlackAPI'))
        ->newInstanceWithoutConstructor();
    $hook->node = 'slack';
    \FOG\Router\Route::$hook = $hook;

    // Account 2 throws. Account 3 has no token, so it is not valid.
    \FOG\Base\FOGController::$table = [
        1 => ['id' => 1, 'token' => 'tok-one', 'name' => '#one'],
        2 => ['id' => 2, 'token' => 'tok-broken', 'name' => '#two'],
        3 => ['id' => 3, 'token' => '', 'name' => '#three'],
        4 => ['id' => 4, 'token' => 'tok-four', 'name' => '@four'],
    ];

    $named = function ($name) {
        return new class ($name) {
            private $_name;
            public function __construct($name)
            {
                $this->_name = $name;
            }
            public function get($key)
            {
                return 'return' === $key ? 0 : $this->_name;
            }
        };
    };

    $senders = [
        'ImageComplete_Slack' => [
            'HOST_IMAGE_COMPLETE',
            ['HostName' => 'pc1', 'ImageName' => 'win'],
            'Host pc1 finished deploying image win.'
        ],
        'ImageFail_Slack' => [
            'HOST_IMAGE_FAIL',
            ['HostName' => 'pc1', 'ImageName' => 'win', 'Reason' => 'disk'],
            'Host pc1 failed imaging win: disk'
        ],
        'LoginFailure_Slack' => [
            'LoginFail',
            ['Failure' => 'bob'],
            'bob failed to login. Remote address attempting to login .'
        ],
        'SnapinComplete_Slack' => [
            'HOST_SNAPIN_COMPLETE',
            ['Host' => $named('pc1')],
            'pc1 has completed snapin tasking.'
        ],
        'SnapinTaskComplete_Slack' => [
            'HOST_SNAPINTASK_COMPLETE',
            [
                'Host' => $named('pc1'),
                'Snapin' => $named('vlc'),
                'SnapinTask' => $named('')
            ],
            'Snapin: vlc has completed on Host: pc1 with status code: 0'
        ],
    ];

    foreach ($senders as $class => [$event, $data, $text]) {
        require $root . '/Events/' . $class . '.php';
        $fqcn = '\FOG\Plugins\Slack\Events\\' . $class;
        \FOG\Plugins\Slack\Util\SlackHandler::$requests = [];
        try {
            (new $fqcn())->onEvent($event, $data);
        } catch (\Throwable $e) {
            $check("$class throws: " . $e->getMessage(), false);
        }
        $posts = [];
        foreach (\FOG\Plugins\Slack\Util\SlackHandler::$requests as $request) {
            list($method, $token, $args) = $request;
            if ('chat.postMessage' === $method) {
                $posts[] = [$token, $args['channel'] ?? null, $args['text'] ?? null];
            }
        }
        $want = [['tok-one', '#one', $text], ['tok-four', '@four', $text]];
        $check(
            "$class posts the text with each token, got " . json_encode($posts),
            $posts === $want
        );
    }

    $check(
        'the account that throws is logged',
        false !== strpos((string)file_get_contents($log), 'account 2 failed')
    );
    unlink($log);

    // The grid keeps its id column, with the team name, and its row id.
    \FOG\Base\FOGController::$table = [1 => \FOG\Base\FOGController::$table[1]];
    $row = \FOG\Router\Route::getList('slack')[0];
    $check('the grid keeps the id column', 'Team' === ($row->id ?? null));
    $check('the grid keeps the row id', 1 === ($row->DT_RowId ?? null));

    if ($failures) {
        foreach ($failures as $failure) {
            echo "FAIL: $failure\n";
        }
        exit(1);
    }
    echo "PASS: the Slack senders post with the token of each account\n";
    exit(0);
}
