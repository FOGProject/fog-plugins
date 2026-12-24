<?php
/**
 * A Pushbullet message that fails stops nothing else.
 *
 * The add page called pushNote() on the user record, which is a plain object,
 * so a saved account ended on an error page. One account that threw stopped
 * the other accounts and the event.
 *
 * This runs the real addPost() and event loop. The handler is a stub.
 *
 * Usage: php tests/pushbullet-send-failures.test.php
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
        public function save()
        {
            self::$saved[] = $this->_data;
            return $this;
        }
    }

    class FOGPage
    {
        // Core catches an Exception and shows its message. An Error is fatal.
        protected function handleAddPost($class, $event, $msg, $ok, $fail, $create)
        {
            $fault = false;
            $create($fault);
        }
    }

    class Event
    {
        public function __construct()
        {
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

namespace FOG\Plugins\Pushbullet\Items {
    class Pushbullet extends \FOG\Base\FOGController
    {
        public static function tokenInUse($token)
        {
            return false;
        }
    }
}

namespace FOG\Plugins\Pushbullet\Util {
    class PushbulletHandler
    {
        public static $sent = [];
        /** By token: what pushNote() throws or returns. */
        public static $answers = [];
        private $_token;
        public function __construct($token)
        {
            $this->_token = $token;
        }
        /** What getUserInformation() answers, when not the user. */
        public static $user = false;
        public function getUserInformation()
        {
            return false !== self::$user
                ? self::$user
                : (object)['name' => 'Kim', 'email' => 'kim@example.com'];
        }
        public function pushNote($recipient, $title, $body)
        {
            self::$sent[] = $this->_token;
            $answer = self::$answers[$this->_token] ?? (object)['iden' => 'x'];
            if ($answer instanceof \Throwable) {
                throw $answer;
            }
            return $answer;
        }
    }
    function error_log($line)
    {
        $GLOBALS['log'][] = $line;
    }
}

namespace FOG\Plugins\Pushbullet\Pages {
    function filter_input($type, $name)
    {
        return 'SECRET-new';
    }
    function error_log($line)
    {
        $GLOBALS['log'][] = $line;
    }
}

namespace {
    use FOG\Base\FOGController;
    use FOG\Plugins\Pushbullet\Util\PushbulletHandler;
    use FOG\Router\Route;

    $root = dirname(__DIR__) . '/pushbullet/src';
    require $root . '/Pages/PushbulletManagement.php';
    require $root . '/Util/PushbulletExtends.php';

    $failures = [];
    $checks = 0;
    $check = function ($name, $ok) use (&$failures, &$checks) {
        $checks++;
        if (!$ok) {
            $failures[] = $name;
        }
    };

    $page = (new \ReflectionClass('\FOG\Plugins\Pushbullet\Pages\PushbulletManagement'))
        ->newInstanceWithoutConstructor();
    foreach (['accepts' => null, 'fails' => new \RuntimeException('down')] as $case => $answer) {
        PushbulletHandler::$answers = ['SECRET-new' => $answer];
        PushbulletHandler::$sent = [];
        FOGController::$saved = [];
        $error = '';
        try {
            $page->addPost();
        } catch (\Throwable $e) {
            $error = $e->getMessage();
        }
        $check("add, the message $case: no error page ($error)", '' === $error);
        $check("add, the message $case: saved once", 1 === count(FOGController::$saved));
        $check("add, the message $case: one message", ['SECRET-new'] === PushbulletHandler::$sent);
    }

    // A token that Pushbullet does not accept saves nothing.
    $refused = (object)['error' => (object)['message' => 'Access token is invalid']];
    foreach (['Access token is invalid' => $refused, 'no answer' => null] as $why => $user) {
        PushbulletHandler::$user = $user;
        PushbulletHandler::$sent = [];
        FOGController::$saved = [];
        $error = '';
        try {
            $page->addPost();
        } catch (\Throwable $e) {
            $error = $e->getMessage();
        }
        $want = null === $user ? 'Pushbullet did not answer' : "Pushbullet did not accept the token: $why";
        $check("bad token, $why: $error", $want === $error);
        $check("bad token, $why: nothing saved", [] === FOGController::$saved);
        $check("bad token, $why: no message", [] === PushbulletHandler::$sent);
    }

    $event = new class extends \FOG\Plugins\Pushbullet\Util\PushbulletExtends {
    };
    Route::$rows = [];
    foreach (['throws', 'errors', 'refused', 'down', 'works'] as $name) {
        Route::$rows[] = (object)['name' => $name, 'token' => "SECRET-$name"];
    }
    PushbulletHandler::$answers = [
        'SECRET-throws' => new \RuntimeException('curl broke'),
        'SECRET-errors' => new \TypeError('bad type'),
        'SECRET-refused' => (object)['error' => (object)['message' => 'Access token is invalid']],
        'SECRET-down' => false,
    ];
    PushbulletHandler::$sent = [];
    $GLOBALS['log'] = [];
    $error = '';
    try {
        $event->onEvent('EVENT', ['HostName' => 'pc']);
    } catch (\Throwable $e) {
        $error = $e->getMessage();
    }
    $log = implode("\n", $GLOBALS['log']);
    $check("the event does not throw ($error)", '' === $error);
    $check('every account is asked', 5 === count(PushbulletHandler::$sent));
    foreach (['throws' => 'curl broke', 'errors' => 'bad type', 'refused' => 'Access token is invalid', 'down' => 'no response'] as $name => $why) {
        $check("the failure of '$name' is logged", 1 === preg_match("/push to $name failed: $why/", $log));
    }
    $check('a message that works logs nothing', false === strpos($log, 'push to works'));
    $check('no token is logged', false === strpos($log, 'SECRET-'));

    foreach ($failures as $failure) {
        fwrite(STDERR, "FAIL: $failure\n");
    }
    echo $checks . ' checks, ' . count($failures) . " failed\n";
    exit($failures ? 1 : 0);
}
