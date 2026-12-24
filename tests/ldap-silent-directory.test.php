<?php
/**
 * A directory that does not answer must not hang a sign-in, and an unbind
 * that throws must not log a password.
 *
 * Sign-in connections wait 10 seconds to connect and 60 for an answer. 60 is
 * for an LDAP proxy that waits for a phone. The chain probe waits 10.
 *
 * The first part runs the real class with stub ldap_* calls. The second runs
 * the probe against a real socket that never answers. It needs ext-ldap.
 *
 * Usage: php tests/ldap-silent-directory.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    class FOGController
    {
        public function __construct()
        {
        }
        public function get($key)
        {
            return [
                'displayNameOn' => 1, 'displayNameAttr' => 'cn', 'port' => 389,
                'address' => 'dir', 'bindDN' => 'cn=fog', 'bindPwd' => 'pw',
                'searchDN' => 'dc=x', 'userNamAttr' => 'uid',
            ][$key] ?? '';
        }
        public static function getSetting($key)
        {
            return '389';
        }
    }
}

namespace FOG\Items {
    class User
    {
        const PATTERN = '/./';
    }
}

namespace FOG\Agent {
    class DirectoryPlacement
    {
        public static function decodeStored($value)
        {
            return $value;
        }
    }
}

namespace {
    $source = dirname(__DIR__) . '/ldap/src/Items/LDAP.php';
}

namespace FOG\Plugins\LDAP\Items {
    // The constants, for a PHP that has no ldap.
    foreach (['LDAP_OPT_PROTOCOL_VERSION' => 17, 'LDAP_OPT_REFERRALS' => 8, 'LDAP_OPT_NETWORK_TIMEOUT' => 20485, 'LDAP_OPT_TIMEOUT' => 20482] as $name => $value) {
        defined($name) || define($name, $value);
    }
    function pfsockopen($address, int $port, ...$args)
    {
        return fopen('php://memory', 'r');
    }
    function ldap_connect($server)
    {
        return 'connection';
    }
    // The arguments of the caller are in the trace of what this throws.
    function ldap_unbind($connection)
    {
        if (!empty($GLOBALS['unbindThrows'])) {
            throw new \RuntimeException('unbind broke');
        }
        return true;
    }
    function error_log($line)
    {
        $GLOBALS['log'][] = $line;
    }
}

namespace {
    ini_set('zend.exception_ignore_args', '0');
    require $source;

    class RecordingLDAP extends \FOG\Plugins\LDAP\Items\LDAP
    {
        public $calls = [];
        public function __call($function, $args)
        {
            $this->calls[] = array_merge([$function], 'set_option' === $function ? $args : []);
            // A bind that timed out answers false.
            return 'set_option' === $function;
        }
    }

    $failures = [];
    $checks = 0;
    $check = function ($name, $ok) use (&$failures, &$checks) {
        $checks++;
        if (!$ok) {
            $failures[] = $name;
        }
    };
    // Both limits are set, with these values, before the first bind.
    $limits = function ($label, array $calls) use ($check) {
        $bind = array_search(['bind'], $calls, true);
        $before = array_slice($calls, 0, false === $bind ? null : $bind);
        $check("$label: 10 seconds to connect", in_array(['set_option', LDAP_OPT_NETWORK_TIMEOUT, 10], $before, true));
        $check("$label: 60 seconds for an answer", in_array(['set_option', LDAP_OPT_TIMEOUT, 60], $before, true));
    };

    $LDAP = new RecordingLDAP();
    $open = new \ReflectionMethod('\FOG\Plugins\LDAP\Items\LDAP', '_openConnection');
    $open->setAccessible(true);
    $open->invoke($LDAP, 'ldap://dir:389');
    $limits('sign-in connection', $LDAP->calls);

    $LDAP = new RecordingLDAP();
    $name = $LDAP->getDisplayName('kim', 'secret');
    $check('the display name bind was tried', in_array(['bind'], $LDAP->calls, true));
    $limits('display name', $LDAP->calls);
    $check('a failed bind gives no display name', false === $name);

    // unbind() logs the message of what it catches, and no password.
    $GLOBALS['unbindThrows'] = true;
    $GLOBALS['log'] = [];
    $signIn = function ($password) {
        (new RecordingLDAP())->unbind();
    };
    $signIn('SECRET-password');
    $log = implode("\n", $GLOBALS['log']);
    $check('the unbind error is logged', false !== strpos($log, 'unbind broke'));
    $check('the log holds no password', false === strpos($log, 'SECRET-password'));
    $GLOBALS['unbindThrows'] = false;

    if (!extension_loaded('ldap')) {
        echo "skip: no ext-ldap, the silent directory probe did not run\n";
    } else {
        // Never accepted: the connection completes, and nothing answers.
        $listener = stream_socket_server('tcp://127.0.0.1:0');
        $port = (int)substr(strrchr(stream_socket_get_name($listener, false), ':'), 1);
        // A child, so that a probe that hangs can be stopped. It has the real
        // ldap_* functions, not the stubs of this file.
        $probe = 'namespace FOG\Base { class FOGController {} }'
            . ' namespace { require $argv[1];'
            . ' var_export(\FOG\Plugins\LDAP\Items\LDAP::supportsChain("127.0.0.1", (int)$argv[2], false)); }';
        $child = proc_open(
            [PHP_BINARY, '-r', $probe, '--', $source, (string)$port],
            [1 => ['pipe', 'w']],
            $pipes
        );
        $start = microtime(true);
        do {
            usleep(100000);
            $status = proc_get_status($child);
        } while ($status['running'] && microtime(true) - $start < 60);
        if ($status['running']) {
            proc_terminate($child, 9);
        }
        $out = $status['running'] ? '' : stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        proc_close($child);
        $check('the probe ends when the directory is silent', !$status['running']);
        $check("a silent directory is undeterminable ($out)", 'NULL' === $out);
    }

    foreach ($failures as $failure) {
        fwrite(STDERR, "FAIL: $failure\n");
    }
    echo $checks . ' checks, ' . count($failures) . " failed\n";
    exit($failures ? 1 : 0);
}
