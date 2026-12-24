<?php
/**
 * A server that does not answer gets one bind, not one per name format.
 *
 * Without a bind account a sign-in tries three formats of the name. Each one
 * waits for the timeout. A wrong password still tries all of them.
 *
 * This runs the real class with stub ldap_* calls.
 *
 * Usage: php tests/ldap-no-answer-one-bind.test.php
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
                'address' => 'dir', 'searchDN' => 'ou=people,dc=x',
                'userNamAttr' => 'uid',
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
    function ldap_unbind($connection)
    {
        return true;
    }
    function error_log($line)
    {
    }
}

namespace {
    require dirname(__DIR__) . '/ldap/src/Items/LDAP.php';

    class CountingLDAP extends \FOG\Plugins\LDAP\Items\LDAP
    {
        /** The LDAP error of each bind in turn. The last one repeats. */
        public $errors = [];
        public $names = [];
        private $_errno = 0;
        public function __call($function, $args)
        {
            switch ($function) {
                case 'bind':
                    $this->names[] = $args[0];
                    $this->_errno = count($this->errors) > 1
                        ? array_shift($this->errors)
                        : $this->errors[0];
                    return 0 === $this->_errno;
                case 'errno':
                    return $this->_errno;
                case 'explode_dn':
                    return ['count' => 3, 'ou=people', 'dc=x'];
                default:
                    return true;
            }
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
    $three = ['uid=kim,ou=people,dc=x', 'kim@x', 'x\kim'];
    $cases = [
        'timeout' => [[-5], array_slice($three, 0, 1)],
        'cannot contact' => [[-1], array_slice($three, 0, 1)],
        'wrong password' => [[49], $three],
        'another error' => [[34, 49, 49], $three],
        'wrong, then timeout' => [[49, -5], array_slice($three, 0, 2)],
    ];
    foreach (['authLDAP', 'getDisplayName'] as $method) {
        foreach ($cases as $case => [$errors, $tried]) {
            $LDAP = new CountingLDAP();
            $LDAP->errors = $errors;
            $got = $LDAP->{$method}('kim', 'secret');
            $check("$method, $case: refused", false === $got);
            // A wrong password moves on: the third name is tried last.
            $names = array_values(array_unique($LDAP->names));
            $check("$method, $case: tried " . implode(', ', $names), $tried === $names);
            if (in_array($errors[count($errors) - 1], [-1, -5], true)) {
                $check("$method, $case: " . count($LDAP->names) . ' binds', count($errors) === count($LDAP->names));
            }
        }
    }

    foreach ($failures as $failure) {
        fwrite(STDERR, "FAIL: $failure\n");
    }
    echo $checks . ' checks, ' . count($failures) . " failed\n";
    exit($failures ? 1 : 0);
}
