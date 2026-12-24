<?php
/**
 * The Slack add page links a user or a channel that Slack accepts.
 *
 * The page called a getChannels() that no class has, so each # account ended
 * in a fatal error. Its user check never ran. Now the page sends the welcome
 * message first, and the answer of Slack decides if the account is saved.
 *
 * This runs the real addPost() and Item. The Slack handler is a stub.
 *
 * Usage: php tests/slack-add-account.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    class FOGController
    {
        public static $saved = [];
        public static $DB;
        protected $databaseTable = 'slack';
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
        public static function getSetting($name)
        {
            return 'fog.example';
        }
        // Core catches what the callback throws and shows its message.
        protected function handleAddPost($class, $event, $msg, $ok, $fail, $create)
        {
            $fault = false;
            $create($fault);
        }
    }
}

namespace FOG\Plugins\Slack\Util {
    class SlackHandler
    {
        public static $posts = [];
        public static $answer = ['ok' => true];
        public function __construct($token)
        {
        }
        public function call($method, $args = [])
        {
            if ('auth.test' === $method) {
                return ['ok' => true, 'user' => 'fogbot'];
            }
            self::$posts[] = [$method, $args];
            return self::$answer;
        }
    }
}

namespace FOG\Plugins\Slack\Pages {
    // The page reads the POST through this name. The CLI has no POST.
    function filter_input($type, $name)
    {
        return $GLOBALS['post'][$name] ?? null;
    }
}

namespace {
    use FOG\Base\FOGController;
    use FOG\Plugins\Slack\Util\SlackHandler;

    $root = dirname(__DIR__) . '/slack/src';
    require $root . '/Items/Slack.php';
    require $root . '/Pages/SlackManagement.php';

    // tokenInUse() reads the stored rows: none here.
    FOGController::$DB = new class {
        public function query($sql)
        {
            return $this;
        }
        public function fetch(...$args)
        {
            return $this;
        }
        public function get()
        {
            return [];
        }
    };

    $failures = [];
    $checks = 0;
    $check = function ($name, $ok) use (&$failures, &$checks) {
        $checks++;
        if (!$ok) {
            $failures[] = $name;
        }
    };
    $add = function ($user, $answer) {
        $GLOBALS['post'] = ['apiToken' => 'tok', 'user' => $user];
        FOGController::$saved = [];
        SlackHandler::$posts = [];
        SlackHandler::$answer = $answer;
        $page = (new \ReflectionClass('\FOG\Plugins\Slack\Pages\SlackManagement'))
            ->newInstanceWithoutConstructor();
        try {
            $page->addPost();
        } catch (\Throwable $e) {
            return $e->getMessage();
        }
        return '';
    };

    // #fogbot is a channel with the name of the token's own user.
    foreach (['#general', '#fogbot', '@alice', '@fogbot'] as $user) {
        $error = $add($user, ['ok' => true]);
        $check("$user is linked ($error)", '' === $error);
        $check("$user is saved once", 1 === count(FOGController::$saved));
        $check("$user is saved by its full name", $user === (FOGController::$saved[0]['name'] ?? ''));
        $check("$user gets one welcome message", 1 === count(SlackHandler::$posts));
        $check("$user is the target", $user === (SlackHandler::$posts[0][1]['channel'] ?? ''));
        $check(
            "$user: only a message to the token's own user is not sent as that user",
            ('@fogbot' !== $user) === isset(SlackHandler::$posts[0][1]['as_user'])
        );
    }

    foreach (['#nowhere', '@nobody'] as $user) {
        $error = $add($user, ['ok' => false, 'error' => 'channel_not_found']);
        $check("$user: the answer of Slack is shown", false !== strpos($error, 'channel_not_found'));
        $check("$user is not saved", [] === FOGController::$saved);
    }
    $check('no answer from Slack is an error', '' !== $add('#general', null));
    $check('no answer from Slack saves nothing', [] === FOGController::$saved);
    $check('a name with no @ or # is refused', '' !== $add('general', ['ok' => true]));
    $check('a name with no @ or # is not saved', [] === FOGController::$saved);

    foreach ($failures as $failure) {
        fwrite(STDERR, "FAIL: $failure\n");
    }
    echo $checks . ' checks, ' . count($failures) . " failed\n";
    exit($failures ? 1 : 0);
}
