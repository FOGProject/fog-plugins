<?php
/**
 * A notification service that does not answer must not hold the event.
 *
 * Core waits a day for an answer by default. The event that sends the
 * message waits too: a sign-in, a FOS request or a service. So each sender
 * gives its own timeout to FOGURLRequests::process(), as argument 8.
 *
 * This runs the real handlers. Only the request object is a stub.
 *
 * Usage: php tests/notification-senders-have-a-timeout.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    class FOGController
    {
        public static $FOGURLRequests;
    }
}

namespace {
    use FOG\Base\FOGController;
    use FOG\Plugins\Ntfy\Util\NtfyHandler;
    use FOG\Plugins\Pushbullet\Util\PushbulletHandler;
    use FOG\Plugins\Slack\Util\SlackHandler;

    $root = dirname(__DIR__);
    foreach (['Ntfy', 'Pushbullet', 'Slack'] as $name) {
        $src = $root . '/' . strtolower($name) . '/src';
        require $src . "/Items/$name.php";
        require $src . "/Util/{$name}Handler.php";
    }
    $stub = new class {
        public $calls = [];
        public function process(...$args)
        {
            $this->calls[] = $args;
            return ['{"ok":true}'];
        }
    };
    FOGController::$FOGURLRequests = $stub;

    $send = [
        'ntfy' => function () {
            (new NtfyHandler('https://ntfy.example', 'topic'))->pushNote('t', 'b');
        },
        'pushbullet' => function () {
            (new PushbulletHandler('dummy'))->pushNote('a@example.com', 't', 'b');
        },
        'slack' => function () {
            (new SlackHandler('dummy'))->call('auth.test');
        },
    ];
    $bad = 0;
    foreach ($send as $name => $run) {
        $stub->calls = [];
        $run();
        $limit = $stub->calls[0][7] ?? false;
        $ok = is_int($limit) && $limit > 0 && $limit <= 60;
        $bad += $ok ? 0 : 1;
        echo $ok ? 'ok   ' : 'FAIL ', $name, ' waits ', json_encode($limit), " seconds\n";
    }
    exit($bad ? 1 : 0);
}
