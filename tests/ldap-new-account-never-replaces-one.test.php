<?php
/**
 * A first directory sign-in never writes to a FOG account that exists.
 *
 * Runs the real LDAPPluginHook and LDAP against stand-ins for core, for the
 * ldap_* functions and for the users table, which cuts a name that does not fit and has a
 * unique name, like MySQL without a strict sql_mode:
 *
 *   - an account that takes the name while the directory answers stays what
 *     it is, and the sign-in is refused;
 *   - a name that the column would cut gets no account;
 *   - a name that differs in more than case is the same account only when
 *     the directory has both names on the entry that signed in;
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
        public static $pluginsinstalled = [];
        public function __construct()
        {
        }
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

namespace FOG\Base {
    /** The server rows and the settings that LDAP reads. */
    class FOGController
    {
        private $_row;
        public function __construct($id = 0)
        {
            $this->_row = ['id' => $id] + ($GLOBALS['servers'][$id]['row'] ?? []);
        }
        public function get($key)
        {
            return $this->_row[$key] ?? '';
        }
        public function set($key, $value)
        {
            $this->_row[$key] = $value;
            return $this;
        }
        public static function getSetting($key)
        {
            return 'FOG_PLUGIN_LDAP_PORTS' === $key ? '389' : '';
        }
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

namespace FOG\Router {
    class Route
    {
        public static function getList($class)
        {
            return array_map(static function ($id) {
                return (object)['id' => $id];
            }, array_keys($GLOBALS['servers']));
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
    // The ldap_* constants, for a PHP that has no ldap.
    foreach (['LDAP_OPT_PROTOCOL_VERSION' => 17, 'LDAP_OPT_REFERRALS' => 8, 'LDAP_ESCAPE_FILTER' => 1] as $name => $value) {
        defined($name) || define($name, $value);
    }
    function pfsockopen(...$args)
    {
        return fopen('php://memory', 'r');
    }
    function ldap_connect($server)
    {
        return 'connection';
    }
    function ldap_unbind($connection)
    {
        $GLOBALS['boundAs'] = null;
        return true;
    }
    function ldap_get_option(...$args)
    {
        return true;
    }
    function ldap_set_option(...$args)
    {
        return true;
    }
    function error_log($line)
    {
    }
    // The real class under another name, so that LDAP below can answer its
    // ldap_* calls. They all go through __call().
    eval('?>' . preg_replace(
        '/^class LDAP extends/m',
        'class RealLDAP extends',
        file_get_contents(dirname(__DIR__) . '/ldap/src/Items/LDAP.php'),
        1
    ));
    /** The directory in $GLOBALS['servers'][id]. */
    class LDAP extends RealLDAP
    {
        public function __call($function, $args)
        {
            $server = $GLOBALS['servers'][$this->get('id')];
            switch ($function) {
                case 'set_option':
                    return true;
                case 'bind':
                    // A bind without a password is anonymous, and works.
                    $works = '' === $args[1] || $args[1] === ($server['passwords'][$args[0]] ?? null);
                    $GLOBALS['boundAs'] = $works ? $args[0] : null;
                    $GLOBALS['binds'][] = $args[0];
                    return $works;
                case 'search':
                    $name = preg_replace('/^.*\(uid=(.*)\)\)$/', '$1', $args[1]);
                    $GLOBALS['searched'][] = [$this->get('id'), $name, $GLOBALS['boundAs']];
                    $dns = $server['names'][$name] ?? [];
                    return false === $dns ? false : new \ArrayObject($dns);
                case 'errno':
                    return $server['errno'] ?? 0;
                case 'count_entries':
                    return count($args[0]);
                case 'get_entries':
                    return ['count' => count($args[0])] + array_map(static function ($dn) {
                        return ['dn' => $dn];
                    }, $args[0]->getArrayCopy());
                case 'escape':
                    return str_replace(['\\', '*', '(', ')'], ['\5c', '\2a', '\28', '\29'], $args[0]);
                case 'explode_dn':
                    return explode(',', $args[0]);
            }
            throw new \Exception('not in the stand-in: ' . $function);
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
        /** Core's own pattern refuses a typed name that is not ASCII. */
        const PATTERN = '/./';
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
                return strtr(mb_strtolower($text, 'UTF-8'), ["\u{E9}" => 'e', "\u{301}" => '', "\u{307}" => '']);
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

    // One server that has nobody. A case adds what it needs.
    $server = [
        'row' => [
            'address' => 'dc1', 'port' => '389', 'searchDN' => 'dc=x', 'searchScope' => '2',
            'userNamAttr' => 'uid', 'useGroupMatch' => '0', 'displayNameOn' => '0', 'allowapi' => '0'
        ],
        'passwords' => [],
        'names' => []
    ];
    $servers = [1 => $server];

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

    // Case only: the same account, and the directory gets no question.
    TableUser::$rows = [3 => ['name' => "Ren\u{E9}", 'authsource' => 'ldap'] + $local];
    $searched = [];
    $same = $signIn("REN\u{C9}");
    $check('a name in other case is the same account', null !== $same && 3 === $same->get('id') && !$foreign && [] === $GLOBALS['errorLog'] && [] === $searched);
    $check('no answer about the other name is a refusal', null === $signIn('rene') && $foreign && $logged('no answer about the name of the FOG account'));

    /*
     * The column cannot tell the stored name from the typed one. The
     * directory decides, through the same hook that core calls. The person
     * signs in as themselves, or the bind account searches.
     */
    $typed = static function ($name, $pass = 'secret') use (&$searched) {
        $GLOBALS['errorLog'] = $searched = [];
        $user = $authenticated = null;
        (new \FOG\Plugins\LDAP\Hooks\LDAPPluginHook())->checkAddUser(
            ['username' => $name, 'password' => $pass, 'user' => &$user, 'authenticated' => &$authenticated]
        );
        return $authenticated ? $user : null;
    };
    // The same decision after a Kerberos sign-in, which has no password.
    $kerberos = static function ($name) use (&$foreign, &$searched) {
        $GLOBALS['errorLog'] = $searched = [];
        return \FOG\Plugins\LDAP\Hooks\LDAPPluginHook::provisionFromDirectory(
            $name,
            static function ($LDAP, $first, $otherName) use ($name) {
                $matched = $LDAP->kerberosLookup($name);
                return [
                    'matched' => $matched,
                    'display' => '',
                    'refusal' => false !== $matched && '' !== $otherName ? $LDAP->otherNameRefusal($otherName) : ''
                ];
            },
            $foreign
        );
    };
    $service = ['bindDN' => 'cn=svc', 'bindPwd' => 'svc'];
    // A server that lets $name in, and has these DNs for the stored name.
    $has = static function ($name, $storedName, array $dns, array $row = []) use ($server) {
        $of = $server;
        $of['row'] = $row + $of['row'];
        $of['passwords'] = ["uid=$name,dc=x" => 'secret', 'uid=p1,dc=x' => 'secret', 'cn=svc' => 'svc'];
        $of['names'] = [$storedName => $dns, $name => ['uid=p1,dc=x']];
        return $of;
    };
    $stored = static function ($name, $source = 'ldap') use ($local) {
        return TableUser::$rows = [3 => ['name' => $name, 'authsource' => $source] + $local];
    };
    $none = 'the directory has no entry for the name of the FOG account';
    $differs = 'the FOG account belongs to a different entry in the directory';
    $failed = 'the directory could not look up the name of the FOG account';
    foreach (
        [
            'an accent' => ['renee', "ren\u{E9}e"],
            'an accent that was typed' => ["ren\u{E9}e", 'renee'],
            'a dotted I' => ['ibrahim', "\u{130}brahim"],
            'two Unicode forms' => ["ren\u{E9}e", "rene\u{301}e"]
        ] as $label => list($name, $old3)
    ) {
        foreach (['as the person' => [], 'with the bind account' => $service, 'with Kerberos' => $service] as $how => $row) {
            $in = 'with Kerberos' === $how ? $kerberos : $typed;
            $label2 = "$label, $how";
            $stored($old3);
            $servers = [1 => $has($name, $old3, ['uid=p1,dc=x'], $row)];
            $user = $in($name);
            $check("$label2: the same entry signs in", null !== $user && 3 === $user->get('id') && [] === $GLOBALS['errorLog']);
            $check("$label2: and the name is stored as typed", $name === TableUser::$rows[3]['name'] && 1 === count(TableUser::$rows));
            $check("$label2: one more search, as the sign-in does it", [1, $old3, $row ? 'cn=svc' : 'uid=p1,dc=x'] === end($searched) && 2 === count($searched));
            foreach ([$differs => ['uid=p2,dc=x'], $none => [], $failed => false, 'the directory has more than one entry for the name of the FOG account' => ['uid=p1,dc=x', 'uid=p2,dc=x']] as $reason => $dns) {
                $before = $stored($old3);
                $servers = [1 => $has($name, $old3, (array)$dns, $row)];
                if (false === $dns) {
                    $servers[1]['errno'] = 4;
                    $servers[1]['names'][$old3] = ['uid=p1,dc=x'];
                }
                $check("$label2: refused, $reason", null === $in($name) && $before === TableUser::$rows && $logged($reason));
            }
        }
    }

    // Some naming attributes are case-sensitive, so this is another entry.
    $before = $stored("ren\u{E9}e");
    $servers = [1 => $has('renee', "ren\u{E9}e", ['uid=P1,dc=x'])];
    $check('a DN in other case is another entry', null === $typed('renee') && $before === TableUser::$rows && $logged($differs));

    // The search after the sign-in cannot bind any more, or finds two people.
    $before = $stored("ren\u{E9}e");
    $servers = [1 => $has('renee', "ren\u{E9}e", ['uid=p1,dc=x'])];
    $later = new \FOG\Plugins\LDAP\Items\LDAP(1);
    $later->authLDAP('renee', 'secret');
    unset($servers[1]['passwords']['uid=p1,dc=x']);
    $check('a failed bind is refused', $failed === $later->otherNameRefusal("ren\u{E9}e", 'secret'));
    $servers = [1 => $has('renee', "ren\u{E9}e", ['uid=p1,dc=x'])];
    $servers[1]['names']["ren\u{E9}e"] = false;
    $check('so is a search that the server rejects', null === $typed('renee') && $before === TableUser::$rows && $logged($failed));
    $servers = [1 => $has('renee', "ren\u{E9}e", ['uid=p1,dc=x'])];
    $servers[1]['names']['renee'][] = 'uid=p2,dc=x';
    $check('two entries for the typed name are refused', null === $typed('renee') && $before === TableUser::$rows && $logged('the directory has more than one entry for the name'));
    $check('a wrong password asks nothing about the other name', null === $typed('renee', 'wrong') && [] === $searched && [] === $GLOBALS['errorLog']);
    // The stored name goes into the filter as text.
    $before = $stored("ren\u{E9}(*)");
    TableUser::$rows[3]['name'] = "ren\u{E9}(*)";
    $servers = [1 => $has('rene(*)', "ren\u{E9}\\28\\2a\\29", ['uid=p1,dc=x'], $service)];
    $servers[1]['names']['rene\\28\\2a\\29'] = ['uid=p1,dc=x'];
    $servers[1]['passwords']['uid=rene(*),dc=x'] = 'secret';
    $check('the other name is escaped', null !== $typed('rene(*)') && "ren\u{E9}\\28\\2a\\29" === end($searched)[1]);

    // An empty password would be an anonymous bind, and that works.
    $servers = [1 => $has('renee', "ren\u{E9}e", ['uid=p1,dc=x'])];
    $direct = new \FOG\Plugins\LDAP\Items\LDAP(1);
    $direct->authLDAP('renee', 'secret');
    $check('without a password it does not search', $failed === $direct->otherNameRefusal("ren\u{E9}e"));

    // Two servers. Each one that accepts the person decides.
    $yes = $has('renee', "ren\u{E9}e", ['uid=p1,dc=x']);
    $no = $has('renee', "ren\u{E9}e", ['uid=p2,dc=x']);
    $stored("ren\u{E9}e");
    $servers = [1 => $server, 2 => $yes];
    $check('a server that does not know the person has no say', null !== $typed('renee') && [2] === array_values(array_unique(array_column($searched, 0))));
    $before = $stored("ren\u{E9}e");
    $servers = [1 => $server, 2 => $no];
    $check('the one that accepts the person refuses', null === $typed('renee') && $before === TableUser::$rows && $logged($differs));
    foreach ([[1 => $yes, 2 => $no], [1 => $no, 2 => $yes]] as $servers) {
        $check('two that accept the person must agree', null === $typed('renee') && $before === TableUser::$rows && $logged($differs));
    }

    $servers = [1 => $yes];
    $before = $stored("ren\u{E9}e", '');
    $check('a local account is never asked about', null === $typed('renee') && [] === $searched && $before === TableUser::$rows);
    $before = $stored('renee');
    $servers[1]['passwords']['uid=renee,dc=x'] = 'secret';
    $check('an ordinary sign-in searches once', null !== $typed('renee') && 1 === count($searched));
    $servers = [1 => $server];

    /*
     * A server that takes name@domain and not the DN that the plugin builds.
     * The password must also be the one of the entry that the search finds.
     */
    foreach (['no bind account' => [], 'a bind account' => $service] as $label => $row) {
        $one = $has('kim', 'none', [], $row);
        unset($one['passwords']['uid=kim,dc=x']);
        foreach (['kim@', 'kim@x', '\\kim'] as $form) {
            $one['passwords'][$form] = 'secret';
        }
        TableUser::$rows = [];
        $servers = [1 => $one];
        $check("$label, name@domain: the person signs in", null !== $typed('kim') && 1 === count(TableUser::$rows));
        $servers[1]['passwords']['uid=p1,dc=x'] = 'other';
        TableUser::$rows = [];
        $check("$label, name@domain: another entry is refused", null === $typed('kim') && [] === TableUser::$rows);
        $servers[1]['passwords']['uid=kim,dc=x'] = 'secret';
        $check("$label, its own DN: another entry is refused", null === $typed('kim') && [] === TableUser::$rows);
        // The bind account is bound again before the groups are read.
        $LDAP = new \FOG\Plugins\LDAP\Items\LDAP(1);
        $servers = [1 => $one];
        $binds = [];
        $check("$label: the server accepts the person", [] === $LDAP->authLDAP('kim', 'secret'));
        $want = $row ? ['uid=p1,dc=x', 'cn=svc'] : ['uid=p1,dc=x'];
        $check("$label: bound last as the right account", $want === array_slice($binds, -count($want)));
    }
    $servers = [1 => $server];
    \FOG\Auth\SiteScope::$joined = [];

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
