<?php
/**
 * A first directory sign-in never writes to a FOG account that exists.
 *
 * Runs the real LDAPPluginHook against stand-ins for core, for the directory
 * and for the users table, which cuts a name that does not fit and has a
 * unique name, like MySQL without a strict sql_mode:
 *
 *   - an account that takes the name while the directory answers stays what
 *     it is, and the sign-in is refused;
 *   - a name that the column would cut gets no account;
 *   - a name that differs in more than case is a different account;
 *   - each refusal logs one line with the reason;
 *   - the first and the later sign-ins of a directory user still work;
 *   - FOG 1.6, which has no plainInsert(), behaves the same.
 *
 * Usage: php tests/ldap-new-account-never-replaces-one.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    /** Stand-in for core's hook, with what the plugin reads. */
    class Hook
    {
        public static $DB;
        public static function getToken($length)
        {
            return 'random';
        }
        public static function getSetting($key)
        {
            return '';
        }
    }
}

namespace FOG\Exception {
    class DuplicateKey extends \Exception
    {
    }
}

namespace FOG\Router {
    class Route
    {
        public static function getList($class)
        {
            return [(object)['id' => 1]];
        }
    }
}

namespace FOG\Auth {
    class SiteScope
    {
        public static $joined = [];
        public static function sitesInUse()
        {
            return false;
        }
        public static function joinCatchAll($id)
        {
            self::$joined[] = $id;
        }
    }
}

namespace FOG\Plugins\LDAP\Items {
    /** One server that accepts everybody. */
    class LDAP
    {
        public function __construct($id)
        {
        }
        public function get($key)
        {
            return 'id' === $key ? 1 : '0';
        }
    }
    class LDAPUserGrant
    {
        const TARGET_ROLE = 'role';
        const TARGET_USERGROUP = 'usergroup';
    }
}

namespace FOG\Plugins\LDAP\Hooks {
    function error_log($line)
    {
        $GLOBALS['errorLog'][] = $line;
    }
}

namespace {
    if (!function_exists('_')) {
        function _($text)
        {
            return $text;
        }
    }
    // One process holds one core, so the old one runs in a child.
    $old = 'old-core' === ($argv[1] ?? '');

    /** The users table and core's User on top of it. */
    class TableUser
    {
        public static $rows = [];
        protected $data = [];
        protected $plain = false;
        public function __construct($id = 0)
        {
            $this->data = self::$rows[$id] ?? [];
        }
        public function get($key)
        {
            return $this->data[$key] ?? '';
        }
        public function set($key, $value)
        {
            $this->data[$key] = $value;
            return $this;
        }
        public function isValid()
        {
            return (int)$this->get('id') > 0;
        }
        /** The collation of the column: no case and no accents. */
        public static function same($one, $two)
        {
            $plain = static function ($text) {
                return strtr(mb_strtolower($text, 'UTF-8'), ["\u{E9}" => 'e']);
            };
            return $plain($one) === $plain($two);
        }
        public function load($key)
        {
            foreach (self::$rows as $row) {
                if (self::same($row[$key], $this->data[$key])) {
                    $this->data = $row;
                }
            }
            return $this;
        }
        public function save()
        {
            if (!empty($GLOBALS['broken'])) {
                return false;
            }
            if (!$this->isValid()) {
                $this->data['id'] = self::insert($this->data, $this->plain);
            }
            self::$rows[$this->data['id']] = ['name' => self::cut($this->data['name'])] + $this->data;
            return $this;
        }
        public static function cut($name)
        {
            return mb_substr(preg_replace('/[\x{10000}-\x{10FFFF}].*$/su', '', $name), 0, 255);
        }
        public static function insert(array $data, $plain)
        {
            foreach (self::$rows as $id => $row) {
                if (self::same($row['name'], self::cut($data['name']))) {
                    if ($plain) {
                        throw new \FOG\Exception\DuplicateKey();
                    }
                    return $id;
                }
            }
            $id = 10 + count(self::$rows);
            self::$rows[$id] = ['id' => $id, 'name' => self::cut($data['name'])] + $data;
            return $id;
        }
    }
    /** The current core can also insert only. */
    class TableNewUser extends TableUser
    {
        public function plainInsert($on = true)
        {
            $this->plain = $on;
            return $this;
        }
    }
    class_alias($old ? 'TableUser' : 'TableNewUser', 'FOG\Items\User');

    /** Answers the raw insert of FOG 1.6, and nothing else. */
    class TableDb
    {
        public $error = false;
        public $errorCode = 0;
        private $_id = 0;
        public function query($sql, $data = [], $bind = [])
        {
            $this->error = false;
            if (!empty($GLOBALS['broken'])) {
                $this->error = 'gone away';
                $this->errorCode = 2006;
            } elseif (0 === strpos($sql, 'INSERT INTO `users`')) {
                try {
                    $this->_id = TableUser::insert(
                        ['name' => $bind['name'], 'password' => $bind['pass'], 'authsource' => $bind['source']],
                        true
                    );
                } catch (\FOG\Exception\DuplicateKey $e) {
                    $this->error = 'duplicate';
                    $this->errorCode = 1062;
                }
            }
            return $this;
        }
        public function insertId()
        {
            return $this->_id;
        }
        public function fetch($type = '', $how = '')
        {
            return $this;
        }
        public function get()
        {
            return [];
        }
    }
    \FOG\Base\Hook::$DB = new TableDb();
    require dirname(__DIR__) . '/ldap/src/Hooks/LDAPPluginHook.php';

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    $local = ['id' => 3, 'name' => 'anna', 'password' => 'theirs', 'authsource' => '', 'display' => 'Anna'];
    // Signs in with the directory. $meanwhile runs while a server answers.
    $asked = 0;
    $foreign = false;
    $signIn = static function ($name, ?callable $meanwhile = null) use (&$asked, &$foreign) {
        $asked = 0;
        $GLOBALS['errorLog'] = [];
        return \FOG\Plugins\LDAP\Hooks\LDAPPluginHook::provisionFromDirectory(
            $name,
            static function () use ($meanwhile, &$asked) {
                $asked++;
                if ($meanwhile) {
                    $meanwhile();
                }
                return ['matched' => ['group'], 'display' => 'From the directory'];
            },
            $foreign
        );
    };
    // Whether the last sign-in logged one line, with this reason.
    $logged = static function ($reason) {
        return ['FOG LDAP: a directory user was refused: ' . $reason] === $GLOBALS['errorLog'];
    };

    TableUser::$rows = [3 => $local];
    $check('a name that a local account has is left alone', null === $signIn('anna') && [3 => $local] === TableUser::$rows);

    TableUser::$rows = [];
    $check(
        'an account that takes the name meanwhile is not touched',
        null === $signIn('Anna', static function () use ($local) {
            TableUser::$rows = [3 => $local];
        }) && [3 => $local] === TableUser::$rows
    );
    $check('and the log says why', $logged('another account took the name'));

    TableUser::$rows = [];
    $GLOBALS['broken'] = true;
    $check('a database error makes no account', null === $signIn('ben') && [] === TableUser::$rows);
    $check('and the log says so', $logged('database error'));
    $GLOBALS['broken'] = false;

    // The column cannot tell these two names apart.
    TableUser::$rows = $before = [3 => ['name' => "Ren\u{E9}", 'authsource' => 'ldap'] + $local];
    $check('a name without the accent is a different account', null === $signIn('rene') && $foreign && 0 === $asked && $before === TableUser::$rows);
    $check('and the log says that', $logged('a different account has a name that the database cannot tell apart'));
    $same = $signIn("REN\u{C9}");
    $check('a name in other case is the same account', null !== $same && 3 === $same->get('id') && !$foreign && [] === $GLOBALS['errorLog']);

    $long = str_repeat('a', 255);
    foreach (["anna\u{1F600}" => 'anna', $long . 'x' => $long, 'anna ' => 'other'] as $name => $existing) {
        TableUser::$rows = $before = [3 => ['name' => $existing] + $local];
        $check('a name that the column would change gets no account', null === $signIn($name) && $before === TableUser::$rows);
        $check('and no server is asked', 0 === $asked);
        $check('and the log says that the name does not fit', $logged('the database cannot store the name'));
    }

    TableUser::$rows = [3 => $local];
    $first = $signIn('ben');
    $check('a first sign-in makes an account', null !== $first && 2 === count(TableUser::$rows));
    $row = end(TableUser::$rows);
    $check('of the directory', ['ben', 'ldap', 'From the directory', 'random'] === [$row['name'], $row['authsource'], $row['display'], $row['password']]);
    $check('in the catch-all site', !$old || [$row['id']] === \FOG\Auth\SiteScope::$joined);
    $again = $signIn('ben');
    $check('the next one uses it', null !== $again && $again->get('id') === $first->get('id') && 2 === count(TableUser::$rows));

    if (!$old) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
        $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);
    }
    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
