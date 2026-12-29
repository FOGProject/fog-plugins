<?php
/**
 * Stand-ins for the LDAP sign-in tests: core, the ldap_* functions, the users
 * table and the ldapIdentity table. Loads the real LDAP, LDAPIdentity and
 * LDAPPluginHook on top of them.
 *
 * The users table cuts a name that does not fit and has a unique name, like
 * MySQL without a strict sql_mode. With the argument old-core it is FOG 1.6, and
 * with no-api-record a FOG that does not know who turned API access off.
 *
 * $GLOBALS['before'] holds what another request does before a query that
 * starts with the key.
 */

namespace FOG\Base {
    class FOGBase
    {
        public static $DB;
        public static $FOGUser;
    }
    /** Stand-in for core's hook, with what the plugin reads. */
    class Hook extends FOGBase
    {
        public static $pluginsinstalled = [];
        public function __construct()
        {
        }
        protected function registerInstalled(array $registrations)
        {
            foreach ($registrations as list($event, $method)) {
                $GLOBALS['listeners'][$event][] = [$this, $method];
            }
        }
        public static function checkAuthAndCSRF()
        {
        }
        public static function getToken($length)
        {
            return 'random';
        }
        public static function getSetting($key)
        {
            return $GLOBALS['settings'][$key] ?? '';
        }
    }
}

namespace FOG\Exception {
    class DuplicateKey extends \Exception
    {
    }
}

namespace FOG\Base {
    /**
     * The server rows and the settings that LDAP reads. Like core, it knows
     * only the fields that the model declares.
     */
    class FOGController extends FOGBase
    {
        protected $databaseFields = [];
        private $_row = [];
        public function __construct($id = 0)
        {
            $this->set('id', $id)->load();
        }
        public function load()
        {
            if ('ldapIdentity' === ($this->databaseTable ?? '')) {
                $rows = array_column(\TableDb::$links, null, 'id');
                $row = $rows[$this->get('id')] ?? ['id' => 0, 'server' => 0, 'external' => '', 'user' => 0, 'name' => ''];
                $row = ['id' => $row['id'], 'serverID' => $row['server'], 'externalID' => $row['external'], 'userID' => $row['user'], 'name' => $row['name']];
            } else {
                $row = $GLOBALS['servers'][$this->get('id')]['row'] ?? [];
            }
            foreach ($row as $key => $value) {
                $this->set($key, $value);
            }
            return $this;
        }
        public function isValid()
        {
            return (int)$this->get('id') > 0;
        }
        public function key($key)
        {
            return array_search($key, $this->databaseFields, true) ?: $key;
        }
        public function get($key)
        {
            return isset($this->databaseFields[$key]) ? $this->_row[$key] ?? '' : false;
        }
        public function set($key, $value)
        {
            if (isset($this->databaseFields[$key])) {
                $this->_row[$key] = $value;
            }
            return $this;
        }
        public function save()
        {
            $row = array_intersect_key($this->_row, $this->databaseFields);
            $GLOBALS['savedRows'][] = $row;
            if ('LDAPServers' === ($this->databaseTable ?? '')) {
                // A new row gets an id. A field that the model leaves out
                // keeps what the table has.
                $id = (int)$this->get('id') ?: 1 + max(array_merge([0], array_keys($GLOBALS['servers'])));
                $GLOBALS['servers'][$id]['row'] = ['id' => $id] + $row + ($GLOBALS['servers'][$id]['row'] ?? []);
                $this->set('id', $id);
            }
            return true;
        }
        /** Only a server is destroyed like this, on an older core. */
        public function destroy($key = 'id')
        {
            unset($GLOBALS['servers'][$this->get('id')]);
            return true;
        }
        public static function getSetting($key)
        {
            return 'FOG_PLUGIN_LDAP_PORTS' === $key ? $GLOBALS['ports'] ?? '389,636,3268,3269' : '';
        }
    }
}

namespace FOG\Audit {
    class Audit
    {
        const DENIED = 'denied';
        public static $rows = [];
        public static function record(array $row)
        {
            self::$rows[] = $row;
        }
    }
}

namespace FOG\Db {
    class PDODB
    {
        public static $throwOnQueryError = false;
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
        /** The ids of the rows that the filter names, for deletemass(). */
        public static function getIds($class, $where = [], $field = 'id')
        {
            $rows = ['ldapidentity' => \TableDb::$links, 'ldappastlink' => \TableDb::$pasts, 'user' => \TableUser::$rows][$class] ?? [];
            if ('ldap' === $class) {
                $rows = array_map(static function ($id) {
                    return ['id' => $id];
                }, array_keys($GLOBALS['servers']));
            }
            $key = key($where);
            $column = ['serverID' => 'server', 'userID' => 'user'][$key] ?? $key;
            return array_column(array_filter($rows, static function ($row) use ($column, $where, $key) {
                return in_array($row[$column], (array)$where[$key], false);
            }), 'id');
        }
        /**
         * Core's order: the listener, what it adds, in that order and through
         * here again, and the rows themselves last. The rows go by the filter,
         * also when core could not read the ids first. $GLOBALS['idsFail'] is
         * the class for which it could not.
         */
        public static function deletemass($class, $where = [])
        {
            $ids = $class === ($GLOBALS['idsFail'] ?? '') ? [] : self::getIds($class, $where);
            $items = [];
            $GLOBALS['deleting'][] = $class;
            $GLOBALS['deleteHook']->deletemassitems(['classname' => $class, 'itemIDs' => $ids, 'removeItems' => &$items]);
            foreach ($items as $child => $filter) {
                self::deletemass($child, $filter);
            }
            $ids = self::getIds($class, $where);
            $left = static function (array $rows) use ($ids) {
                return array_filter($rows, static function ($row) use ($ids) {
                    return !in_array($row['id'], $ids, false);
                });
            };
            if ('ldapidentity' === $class) {
                \TableDb::$links = array_values($left(\TableDb::$links));
            } elseif ('ldappastlink' === $class) {
                \TableDb::$pasts = array_values($left(\TableDb::$pasts));
            } elseif ('user' === $class) {
                \TableUser::$rows = $left(\TableUser::$rows);
            } elseif ('ldap' === $class) {
                $GLOBALS['servers'] = array_diff_key($GLOBALS['servers'], array_flip($ids));
            }
        }
    }
}

namespace FOG\Auth {
    /** The administrators are the account ids in $GLOBALS['admins']. */
    class Authorization
    {
        const ADMIN_GUARD_LOCK = "CONCAT('fog_admin_guard_', MD5(DATABASE()))";
        public static function adminExistsGiven(array $changes)
        {
            // $GLOBALS['adminUnread'] is the test that cannot be read: 'any'
            // or 'interactiveOnly'. In a transaction core throws then.
            if ((empty($changes['interactiveOnly']) ? 'any' : 'interactiveOnly') === ($GLOBALS['adminUnread'] ?? '')) {
                throw new \PDOException('gone away');
            }
            // With $GLOBALS['adminBy'] it is each account that works and has
            // one of these roles or user groups in the users table.
            if (isset($GLOBALS['adminBy'])) {
                foreach (\TableUser::$rows as $id => $row) {
                    if (in_array($id, $changes['excludeUsers'] ?? [], true)
                        || !empty($row['disabled'])
                        || (!empty($changes['interactiveOnly']) && !empty($row['apiOnly']))
                    ) {
                        continue;
                    }
                    if (array_intersect($GLOBALS['adminBy']['roles'], $changes['userRoles'][$id] ?? $row['roles'])
                        || array_intersect($GLOBALS['adminBy']['usergroups'], $changes['userGroups'][$id] ?? $row['usergroups'])
                    ) {
                        return true;
                    }
                }
                return false;
            }
            $admins = array_diff($GLOBALS['admins'] ?? [], $changes['excludeUsers'] ?? []);
            // With $GLOBALS['adminRole'] an account is one through that role.
            foreach (isset($GLOBALS['adminRole']) ? $changes['userRoles'] ?? [] : [] as $user => $roles) {
                $admins = array_diff($admins, in_array((string)$GLOBALS['adminRole'], array_map('strval', $roles), true) ? [] : [$user]);
            }
            return [] !== $admins;
        }
        /**
         * $GLOBALS['onLock'] is what another request did before the lock.
         * $GLOBALS['lockLog'] gets each lock, unlock and end of a transaction.
         */
        public static function lockAdminGuard()
        {
            isset($GLOBALS['onLock']) && $GLOBALS['onLock']();
            $GLOBALS['lockLog'][] = 'lock';
        }
        /** $GLOBALS['cannot'] is a list of permissions that the caller lacks. */
        public static function can($permission)
        {
            return empty($GLOBALS['notFull']) && !in_array($permission, $GLOBALS['cannot'] ?? [], true);
        }
        public static function unlockAdminGuard()
        {
            $GLOBALS['lockLog'][] = 'unlock';
        }
        /** With $GLOBALS['notFull'] the caller does not hold full access. */
        public static function assertPermission($permission, $refusal)
        {
            if (!empty($GLOBALS['notFull'])) {
                throw new \Exception($refusal, 403);
            }
        }
    }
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
    foreach (['LDAP_OPT_PROTOCOL_VERSION' => 17, 'LDAP_OPT_REFERRALS' => 8, 'LDAP_ESCAPE_FILTER' => 1, 'LDAP_OPT_NETWORK_TIMEOUT' => 20485, 'LDAP_OPT_TIMEOUT' => 20482, 'LDAP_OPT_DIAGNOSTIC_MESSAGE' => 50] as $name => $value) {
        defined($name) || define($name, $value);
    }
    function pfsockopen($address, int $port, ...$args)
    {
        // A list is no host name.
        return $port < 1 || false !== strpos($address, ',') || in_array($address, $GLOBALS['down'] ?? [], true)
            ? false
            : fopen('php://memory', 'r');
    }
    /** A new connection has no error, and no limit yet. */
    function ldap_connect($server)
    {
        $GLOBALS['connected'][] = $server;
        $GLOBALS['ldapError'] = 0;
        $GLOBALS['limits'] = [];
        return 'connection';
    }
    function ldap_unbind($connection)
    {
        $GLOBALS['boundAs'] = null;
        return true;
    }
    /** The message of the last call. The value false cannot be read. */
    function ldap_get_option($connection, $option, &$value = null)
    {
        if (LDAP_OPT_DIAGNOSTIC_MESSAGE === $option) {
            $value = $GLOBALS['diagnostic'] ?? '';
            if (false === $value) {
                throw new \Error('no message');
            }
        }
        return true;
    }
    function ldap_set_option(...$args)
    {
        return true;
    }
    function error_log($line)
    {
        $GLOBALS['serverLog'][] = $line;
    }
    // The real class under another name, so that LDAP below can answer its
    // ldap_* calls. They all go through __call().
    eval('?>' . preg_replace(
        '/^class LDAP extends/m',
        'class RealLDAP extends',
        file_get_contents(dirname(__DIR__, 2) . '/ldap/src/Items/LDAP.php'),
        1
    ));
    /**
     * The groups of a server that a search finds: 'groups' is DN => attributes.
     * 'groupCodes' holds the LDAP errors of the next group searches. A code of
     * 1, or no answer (-1 and -5), gives no result. With 'range' a member
     * list comes in parts.
     */
    function directoryGroups(array $server, $base, $filter, $attributes, $only = 0, $limit = 0)
    {
        $GLOBALS['groupFilters'][] = $filter;
        $GLOBALS['ldapError'] = (int)array_shift($GLOBALS['groupCodes']);
        $groups = $server['groups'] ?? [];
        $holds = static function (array $values, $wanted) {
            return in_array(mb_strtolower($wanted, 'UTF-8'), array_map(static function ($value) {
                return mb_strtolower($value, 'UTF-8');
            }, $values), true);
        };
        // The groups above a member, for the chain rule.
        $above = static function ($attribute, $member, array $seen = []) use (&$above, $groups, $holds) {
            foreach ($groups as $dn => $group) {
                if (!isset($seen[$dn]) && $holds($group[$attribute] ?? [], $member)) {
                    $seen = $above($attribute, $dn, $seen + [$dn => true]);
                }
            }
            return $seen;
        };
        $matches = static function ($filter, $dn, $group) use (&$matches, $holds, $above, $server) {
            if (preg_match('/^\(([&|])(.*)\)$/s', $filter, $part)) {
                preg_match_all('/\((?:[^()]|(?R))*\)/', $part[2], $inner);
                $yes = array_filter($inner[0], static function ($one) use ($matches, $dn, $group) {
                    return $matches($one, $dn, $group);
                });
                return '&' === $part[1] ? count($yes) === count($inner[0]) : [] !== $yes;
            }
            list($attribute, $value) = explode('=', substr($filter, 1, -1), 2);
            $attribute = strtolower($attribute);
            if ('*' === $value) {
                return !empty($group[$attribute]);
            }
            $value = preg_replace_callback('/\\\\([0-9a-f]{2})/i', static function ($hex) {
                return chr(hexdec($hex[1]));
            }, $value);
            if (':' === substr($attribute, -1)) {
                return empty($server['noChain']) && isset($above(strstr($attribute, ':', true), $value)[$dn]);
            }
            // OpenLDAP finds a cn by its supertype, and gives no "name".
            return $holds('name' === $attribute ? $group['cn'] ?? [] : $group[$attribute] ?? [], $value);
        };
        $found = [];
        foreach (1 === $GLOBALS['ldapError'] ? [] : $groups as $dn => $group) {
            if (!$matches($filter, $dn, $group) || ($limit && count($found) >= $limit)) {
                continue;
            }
            $entry = ['dn' => $dn];
            foreach (array_intersect_key($group, array_flip(array_map('strtolower', $attributes))) as $name => $values) {
                // Active Directory gives a large member list in parts.
                $name .= 'member' === $name && !empty($server['range']) ? ';range=0-1499' : '';
                $entry[$name] = ['count' => count($values)] + $values;
            }
            // Like get_entries(): the names by number, and how many there are.
            $names = array_slice(array_keys($entry), 1);
            $found[] = $entry + $names + ['count' => count($names)];
        }
        return in_array($GLOBALS['ldapError'], [1, -1, -5], true) ? false : new \ArrayObject($found);
    }
    /**
     * The directory in $GLOBALS['servers'][id]. 'at' holds what is different
     * at one address: address => keys. $GLOBALS['calls'] gets each call that
     * goes over the network: the address, what it is, the name and the
     * password of a bind, and the seconds that it waits for an answer.
     */
    class LDAP extends RealLDAP
    {
        public function __call($function, $args)
        {
            $server = $GLOBALS['servers'][$this->get('id')];
            $address = preg_replace('#^ldaps?://(.*):\d+$#', '$1', (string)end($GLOBALS['connected']));
            $server = ($server['at'][$address] ?? []) + $server;
            if (in_array($function, ['bind', 'read', 'search'], true)) {
                $what = 'read' === $function && '' === (string)$args[0] ? 'root' : $function;
                $GLOBALS['calls'][] = [$address, $what, 'bind' === $function ? $args : [], $GLOBALS['limits'][LDAP_OPT_TIMEOUT] ?? null];
            }
            // Each call to the server replaces the message of the one before.
            if (in_array($function, ['bind', 'read', 'search'], true)) {
                $GLOBALS['diagnostic'] = 'bind' === $function ? $server['diagnostics'][$args[0]] ?? '' : '';
            }
            switch ($function) {
                case 'set_option':
                    $GLOBALS['limits'][$args[0]] = $args[1];
                    return true;
                case 'bind':
                    if (false !== strpos($args[0] . $args[1], "\0")) {
                        throw new \TypeError('ldap_bind() takes no null bytes');
                    }
                    // A bind without a password is anonymous, and works.
                    $works = '' === $args[1] || $args[1] === ($server['passwords'][$args[0]] ?? null);
                    $GLOBALS['boundAs'] = $works ? $args[0] : null;
                    $GLOBALS['binds'][] = $args[0];
                    $GLOBALS['ldapError'] = $works ? 0 : $server['bindCodes'][$args[0]] ?? 49;
                    return $works;
                case 'read':
                    if ('' !== (string)$args[0]) {
                        $found = directoryGroups($server, ...$args);
                        return $found ? new \ArrayObject(array_values(array_filter($found->getArrayCopy(), static function ($entry) use ($args) {
                            return $entry['dn'] === $args[0];
                        }))) : false;
                    }
                    // The root entry, for everybody.
                    $GLOBALS['rootReads'][] = $this->get('id');
                    if (!empty($GLOBALS['rootFails'])) {
                        $GLOBALS['rootFails']--;
                        return false;
                    }
                    if (isset($server['rootError'])) {
                        $GLOBALS['ldapError'] = $server['rootError'];
                        return false;
                    }
                    return empty($server['root']) ? false : new \ArrayObject([$server['root']]);
                case 'search':
                    if (preg_match('/\(dNSHostName=(.*)\)\)$/', $args[1], $host)) {
                        $listed = $GLOBALS['boundAs'] && in_array($host[1], $server['controllers'] ?? [], true);
                        return new \ArrayObject($listed ? ['cn=dc'] : []);
                    }
                    if ('' === $GLOBALS['boundAs'] && isset($server['anonymous'])) {
                        $GLOBALS['ldapError'] = $server['anonymous'];
                        return false;
                    }
                    if (false === stripos($args[1], 'objectclass=person')) {
                        return directoryGroups($server, ...$args);
                    }
                    $name = preg_replace('/^.*\(\w+=(.*)\)\)$/', '$1', $args[1]);
                    $GLOBALS['searched'][] = [$this->get('id'), $name, $GLOBALS['boundAs']];
                    $dns = $server['names'][$name] ?? [];
                    $GLOBALS['ldapError'] = $server['codes'][$name] ?? 0;
                    // Only the attributes that the search names come back.
                    $GLOBALS['attributes'] = array_flip(array_map('strtolower', $args[2]));
                    return false === $dns ? false : new \ArrayObject($dns);
                case 'errno':
                    return $server['errno'] ?? $GLOBALS['ldapError'];
                case 'count_entries':
                    return count($args[0]);
                case 'get_entries':
                    return ['count' => count($args[0])] + array_map(static function ($dn) use ($server) {
                        return is_array($dn) ? $dn : ['dn' => $dn] + array_intersect_key(
                            $server['ids'][$dn] ?? [],
                            $GLOBALS['attributes']
                        );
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
    defined('FOG_STUB_PATTERN') || define('FOG_STUB_PATTERN', '/(?=^.{3,50}$)^(?!.*[_\s\-\.]{2,})[\w0-9][\w0-9\s\-\.@]*[\w0-9]$/i');
    // One process holds one core, so the old one runs in a child.
    $old = 'old-core' === ($argv[1] ?? '');

    /** The users table and core's User on top of it. */
    class TableUser
    {
        /** Core's own pattern. A test can define FOG_STUB_PATTERN first. */
        const PATTERN = FOG_STUB_PATTERN;
        public static $rows = [];
        protected $data = [];
        protected $plain = false;
        public function __construct($id = 0)
        {
            // Core swallows a failed read, and only the id is left.
            $this->data = $id && TableDb::isUnread('SELECT * FROM `users` WHERE `uId`') ? ['id' => $id] : self::$rows[$id] ?? [];
        }
        /** The two lists that core reads at the first use: list => query. */
        const LISTS = [
            'roles' => 'SELECT `ruaRoleID` FROM `roleUserAssoc`',
            'usergroups' => 'SELECT `ugmGroupID` FROM `userGroupMembers`'
        ];
        private $_read = [];
        /** Core marks a field that somebody set, also to the same value. */
        private $_dirty = [];
        public function get($key)
        {
            // Core gives an empty list for a failed read.
            if (isset(self::LISTS[$key], $this->data['id']) && !isset($this->_read[$key])) {
                $this->_read[$key] = true;
                if (TableDb::isUnread(self::LISTS[$key])) {
                    $this->data[$key] = [];
                }
            }
            return $this->data[$key] ?? '';
        }
        public function set($key, $value)
        {
            $this->_read[$key] = $this->_dirty[$key] = true;
            $this->data[$key] = $value;
            return $this;
        }
        public function isValid()
        {
            return (int)$this->get('id') > 0 && '' !== $this->get('name');
        }
        public function isAPIOnly()
        {
            return !empty($this->data['apiOnly']);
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
            $isUnread = TableDb::isUnread('SELECT * FROM `users` WHERE `uName`');
            foreach ($isUnread ? [] : self::$rows as $row) {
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
            // $GLOBALS['saveFails'] is the number of the save that fails.
            if (isset($GLOBALS['saveFails']) && 0 === --$GLOBALS['saveFails']) {
                return false;
            }
            // $GLOBALS['saveThrows'] is what each save throws.
            if (isset($GLOBALS['saveThrows'])) {
                throw $GLOBALS['saveThrows'];
            }
            // Core refuses a sign-in source when there are local
            // administrators and each of them is disabled.
            if (isset($GLOBALS['adminBy'], $this->_dirty['authsource']) && $this->isValid() && '' !== $this->data['authsource']) {
                $local = array_filter(self::$rows, static function ($row) {
                    return '' === $row['authsource'] && array_intersect($GLOBALS['adminBy']['roles'], $row['roles']);
                });
                if ($local && count($local) === count(array_filter(array_column($local, 'disabled')))) {
                    throw new \Exception('core: no local administrator would remain');
                }
            }
            $this->_dirty = [];
            if (!$this->isValid()) {
                $this->data['id'] = self::insert($this->data, $this->plain);
            }
            // Core deletes what goes before it inserts what comes, and refuses
            // the delete when no administrator is left at that moment.
            foreach (isset($GLOBALS['adminBy']) ? ['roles' => 'userRoles', 'usergroups' => 'userGroups'] : [] as $list => $change) {
                $row = &self::$rows[$this->data['id']];
                $stays = array_values(array_intersect($row[$list], $this->data[$list]));
                if (count($stays) < count($row[$list])
                    && !\FOG\Auth\Authorization::adminExistsGiven([$change => [$this->data['id'] => $stays]])
                ) {
                    throw new \Exception('core: no administrator would remain');
                }
                $row[$list] = $this->data[$list];
                unset($row);
            }
            // A column that nobody set keeps what the table has.
            self::$rows[$this->data['id']] = ['name' => self::cut($this->data['name'])] + $this->data
                + (self::$rows[$this->data['id']] ?? []);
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
            // The default of uAllowAPI is on.
            self::$rows[$id] = ['id' => $id, 'name' => self::cut($data['name'])] + $data + ['api' => '1'];
            return $id;
        }
    }
    /** The current core can also insert only. */
    class TableNewUser extends TableUser
    {
        const SIGN_IN_KEEPS_ACCOUNT = true;
        public function plainInsert($on = true)
        {
            $this->plain = $on;
            return $this;
        }
    }
    /** FOG 1.9 remembers who turned API access off. */
    require __DIR__ . '/api-off-by.php';
    class TableApiUser extends TableNewUser
    {
        use ApiOffBy;
        const SIGN_IN_KEEPS_API_OFF = true;
        protected static function apiUnread($sql)
        {
            return TableDb::isUnread($sql);
        }
    }
    /** An API token, an OAuth client: setEnabled(false) turns it off. */
    class TableCredential
    {
        const TABLE = '';
        private $_id;
        public function __construct($id)
        {
            $this->_id = $id;
        }
        public function setEnabled($enabled)
        {
            if (empty($GLOBALS['stuck'])) {
                unset(TableDb::$credentials[static::TABLE][$this->_id]);
            }
            return true;
        }
    }
    class TableToken extends TableCredential
    {
        const TABLE = 'apiTokens';
    }
    class TableClient extends TableCredential
    {
        const TABLE = 'oauthClients';
    }
    class_alias('TableToken', 'FOG\Items\APIToken');
    class_alias('TableClient', 'FOG\Items\OAuthClient');
    class_alias('TableCredential', 'FOG\Items\UserAuth');
    /** FOG 1.9: the Directory sign-in page has the list. For a test that defines FOG_STUB_LIST. */
    class TableListUser extends TableApiUser
    {
        const SIGN_IN_LOCAL = ':local';
    }
    class_alias(
        ['old-core' => 'TableUser', 'no-api-record' => 'TableNewUser'][$argv[1] ?? '']
            ?? (defined('FOG_STUB_LIST') ? 'TableListUser' : 'TableApiUser'),
        'FOG\Items\User'
    );

    /**
     * The users, ldapIdentity and ldapPastLink tables, and nothing else.
     *
     * With 'noPasts' the step that makes ldapPastLink did not run. With
     * 'pastsFail' it holds the first word of a query of it that fails, and with
     * 'grantsFail' that of a query of ldapUserGrant. With 'failsEmpty' the last
     * one gives no rows and not false. A query that matches the expression in
     * 'unread' fails and gives no rows, as core does it. So does the read after
     * the first 'failAfter' ones.
     */
    class TableDb
    {
        /** ldapIdentity: rows of id, server, external, user and name. */
        public static $links = [];
        /** ldapPastLink: rows of id, user, external, domain and name. */
        public static $pasts = [];
        /** ldapUserGrant: account => rows of type and id. */
        public static $grants = [];
        /** The credentials that work: table => id => account. */
        public static $credentials = [];
        public $error = false;
        public $errorCode = 0;
        private $_id = 0;
        private $_rows = [];
        private $_saved;
        /** Whether a query fails. TableUser asks it for the reads of core. */
        public static function isUnread($sql)
        {
            if (isset($GLOBALS['failAfter']) && 0 === strpos($sql, 'SELECT') && 0 === $GLOBALS['failAfter']--) {
                return true;
            }
            return !empty($GLOBALS['unread']) && preg_match($GLOBALS['unread'], $sql);
        }
        public function query($sql, $data = [], $bind = [])
        {
            foreach ($GLOBALS['before'] ?? [] as $start => $run) {
                if (0 === strpos($sql, $start)) {
                    unset($GLOBALS['before'][$start]);
                    // The other request has its own connection.
                    $saved = $this->_saved;
                    $run();
                    $this->_saved = self::_tables();
                    if (null === $saved) {
                        $this->_saved = null;
                    }
                }
            }
            $this->error = false;
            $this->errorCode = 0;
            $this->_rows = [];
            if (in_array($sql, ['COMMIT', 'ROLLBACK'], true)) {
                $GLOBALS['lockLog'][] = $sql;
            }
            if (!empty($GLOBALS['broken'])) {
                return $this->_fail('gone away', 2006);
            }
            if (self::isUnread($sql)) {
                $this->_fail('gone away', 2006);
                $this->_rows = [];
                return $this;
            }
            if (!empty($GLOBALS['deadlocks']) && 0 === strpos($sql, 'INSERT')) {
                $GLOBALS['deadlocks']--;
                return $this->_fail('deadlock', 1213);
            }
            if (false !== strpos($sql, '`ldapPastLink`')
                && (!empty($GLOBALS['noPasts']) || 0 === strpos($sql, $GLOBALS['pastsFail'] ?? 'none'))
            ) {
                return $this->_fail('gone away', 2006);
            }
            if (false !== strpos($sql, '`ldapUserGrant`') && 0 === strpos($sql, $GLOBALS['grantsFail'] ?? 'none')) {
                $this->_fail('gone away', 2006);
                // Core gives [] for a query that fails in execute().
                $this->_rows = empty($GLOBALS['failsEmpty']) ? false : [];
                return $this;
            }
            if ('START TRANSACTION' === $sql) {
                $this->_saved = self::_tables();
            } elseif ('ROLLBACK' === $sql) {
                list(TableUser::$rows, self::$links, self::$grants, self::$credentials, self::$pasts, $GLOBALS['servers']) = $this->_saved;
                $this->_saved = null;
            } elseif ('COMMIT' === $sql) {
                $this->_saved = null;
            } elseif (0 === strpos($sql, 'INSERT INTO `users`')) {
                try {
                    $this->_id = TableUser::insert(
                        ['name' => $bind['name'], 'password' => $bind['pass'], 'authsource' => $bind['source']]
                            + (isset($bind['api']) ? ['api' => $bind['api']] : []),
                        true
                    );
                } catch (\FOG\Exception\DuplicateKey $e) {
                    return $this->_fail('duplicate', 1062);
                }
            } elseif (0 === strpos($sql, 'INSERT INTO `ldapIdentity`')) {
                if (null === $this->_saved) {
                    throw new \Exception('a link outside a transaction');
                }
                foreach (self::$links as $row) {
                    if ($row['server'] === $bind['server']
                        && ($row['external'] === $bind['external'] || $row['user'] === $bind['user'])
                    ) {
                        return $this->_fail('duplicate', 1062);
                    }
                }
                self::link($bind['server'], $bind['external'], $bind['user'], $bind['name']);
            } elseif (0 === strpos($sql, 'DELETE FROM `ldapIdentity` WHERE `liID` = :id')) {
                self::$links = array_values(array_filter(self::$links, static function ($row) use ($bind) {
                    return $row['id'] !== $bind['id'];
                }));
            } elseif (false !== strpos($sql, 'FROM `ldapIdentity` LEFT JOIN `users`')) {
                if (!empty($GLOBALS['noTable'])) {
                    return $this->_fail('no such table', 1146);
                }
                foreach (self::$links as $row) {
                    if ($row['user'] === $bind['user'] || in_array($row['external'], array_slice($bind, 1), true)) {
                        $this->_rows[] = ['user' => isset(TableUser::$rows[$row['user']]) ? $row['user'] : null] + $row;
                    }
                }
            } elseif (false !== strpos($sql, 'SUBSTRING_INDEX(')) {
                foreach (self::$links as $row) {
                    $this->_rows[] = ['server' => $row['server'], 'kind' => strstr($row['external'], ':', true)];
                }
            } elseif (false !== strpos($sql, 'INNER JOIN `ldapIdentity` `b`')) {
                foreach (self::$links as $a) {
                    foreach (self::$links as $b) {
                        if ([$bind['one'], $bind['two'], $a['external'], $a['user']] === [$a['server'], $b['server'], $b['external'], $b['user']]) {
                            $this->_rows[] = ['liID' => $a['id']];
                        }
                    }
                }
            } elseif (preg_match('/^SELECT `liID` AS `id`, `liUserID` AS `user`, `liServerID` AS `server`, `(\w+)` IN \(([\d,]+)\) AS `goes` FROM `ldapIdentity`$/', $sql, $part)) {
                $key = ['liID' => 'id', 'liServerID' => 'server', 'liUserID' => 'user'][$part[1]];
                foreach (self::$links as $row) {
                    $goes = in_array((string)$row[$key], explode(',', $part[2]), true);
                    $this->_rows[] = ['id' => $row['id'], 'user' => $row['user'], 'server' => $row['server'], 'goes' => $goes ? '1' : '0'];
                }
            } elseif ('SELECT `liServerID` AS `server`, `liUserID` AS `user` FROM `ldapIdentity`' === $sql) {
                $this->_rows = self::$links;
            } elseif (0 === strpos($sql, 'SELECT `liID` AS `id`, `liServerID` AS `server`')) {
                if (!empty($GLOBALS['noTable'])) {
                    return $this->_fail('no such table', 1146);
                }
                $key = false !== strpos($sql, 'WHERE `liUserID` = :id FOR UPDATE') ? 'user' : 'server';
                $this->_rows = array_values(array_filter(self::$links, static function ($row) use ($bind, $key) {
                    return $row[$key] === $bind['id'];
                }));
            } elseif (preg_match('/^DELETE FROM `(ldapIdentity|ldapPastLink)` WHERE `(?:li|pl)ID` IN \(([\d,]+)\)$/', $sql, $part)) {
                $left = static function (array $rows) use ($part) {
                    return array_values(array_filter($rows, static function ($row) use ($part) {
                        return !in_array((string)$row['id'], explode(',', $part[2]), true);
                    }));
                };
                if ('ldapIdentity' === $part[1]) {
                    self::$links = $left(self::$links);
                } else {
                    self::$pasts = $left(self::$pasts);
                }
            } elseif (preg_match('/^SELECT `plID` AS `id`, `plUserID` AS `user`.* IN \(([\d,]+)\) FOR UPDATE$/', $sql, $part)) {
                foreach (self::$pasts as $row) {
                    if (in_array((string)$row['user'], explode(',', $part[1]), true)) {
                        $this->_rows[] = $row + ['createdTime' => '2026-12-24 10:00:00'];
                    }
                }
            } elseif (0 === strpos($sql, 'INSERT INTO `ldapPastLink`') && isset($bind['external'])) {
                self::past($bind['user'], $bind['external'], $bind['domain'], $bind['name']);
                self::$pasts[count(self::$pasts) - 1] += ['createdTime' => $bind['created'] ?? 'now'];
            } elseif (0 === strpos($sql, 'INSERT INTO `ldapPastLink`')) {
                preg_match('/ FROM `ldapIdentity` LEFT JOIN `LDAPServers` ON `lsID` = `liServerID` WHERE \(`liID` IN \(([\d,]+)\) OR `liServerID` IN \(([\d,]+)\)\)(?: AND `liUserID` NOT IN \(([\d,]+)\))?$/', $sql, $part);
                foreach (self::$links as $row) {
                    if ((in_array((string)$row['id'], explode(',', $part[1]), true)
                        || in_array((string)$row['server'], explode(',', $part[2]), true))
                        && !in_array((string)$row['user'], explode(',', $part[3] ?? ''), true)
                    ) {
                        $domain = strtolower(trim($GLOBALS['servers'][$row['server']]['row']['domain'] ?? ''));
                        self::past($row['user'], $row['external'], '' === $domain ? null : $domain, $row['name']);
                    }
                }
            } elseif (0 === strpos($sql, 'SELECT `plID` AS `id`')) {
                foreach (self::$pasts as $row) {
                    if ($row['user'] === $bind['user']
                        && (null !== $row['domain'] || false === strpos($sql, '`plDomain` IS NOT NULL'))
                    ) {
                        $this->_rows[] = $row + ['createdTime' => '2026-12-24 10:00:00'];
                    }
                }
            } elseif (0 === strpos($sql, 'SELECT `plUserID` AS `user` FROM `ldapPastLink`')) {
                foreach (self::$pasts as $row) {
                    if (null !== $row['domain'] || false === strpos($sql, '`plDomain` IS NOT NULL')) {
                        $this->_rows[] = ['user' => $row['user']];
                    }
                }
            } elseif (0 === strpos($sql, 'DELETE FROM `ldapPastLink` WHERE `plID` = :id')) {
                self::$pasts = array_values(array_filter(self::$pasts, static function ($row) use ($bind) {
                    return $row['id'] !== $bind['id'];
                }));
            } elseif (0 === strpos($sql, 'SELECT `liID` AS `id`, `lsID` AS `serverID`')) {
                foreach (self::$links as $row) {
                    if ($row['user'] === $bind['user'] && isset($GLOBALS['servers'][$row['server']])) {
                        $of = $GLOBALS['servers'][$row['server']]['row'];
                        $this->_rows[] = ['serverID' => $row['server'], 'server' => $of['name'], 'address' => $of['address'], 'createdTime' => '2026-12-01 09:00:00'] + $row;
                    }
                }
            } elseif (0 === strpos($sql, 'SELECT DISTINCT `plUserID` AS `user`')) {
                foreach (self::$pasts as $row) {
                    // A comparison with NULL is never true.
                    if (null !== $row['domain'] && [$bind['domain'], $bind['external']] === [$row['domain'], $row['external']]) {
                        $this->_rows[$row['user']] = ['user' => (string)$row['user']];
                    }
                }
            } elseif (0 === strpos($sql, 'DELETE FROM `ldapPastLink` WHERE `plUserID` = :user')) {
                self::$pasts = array_values(array_filter(self::$pasts, static function ($row) use ($bind) {
                    return $row['user'] !== $bind['user'];
                }));
            } elseif (false !== strpos($sql, "'ldappastlink'")) {
                $this->_rows = [['n' => empty($GLOBALS['noTable']) && empty($GLOBALS['noPasts']) ? 1 : 0]];
            } elseif ('SELECT `lsID` AS `id` FROM `LDAPServers`' === $sql) {
                foreach (array_keys($GLOBALS['servers']) as $id) {
                    $this->_rows[] = ['id' => $id];
                }
            } elseif ('SELECT `lsID` AS `id`, `lsName` AS `name`, `lsAllowAPI` AS `allowapi` FROM `LDAPServers` ORDER BY `lsID`' === $sql) {
                foreach ($GLOBALS['servers'] as $id => $one) {
                    $this->_rows[] = ['id' => (string)$id, 'name' => $one['row']['name'], 'allowapi' => $one['row']['allowapi']];
                }
            } elseif (0 === strpos($sql, 'SELECT `settingValue` AS `value` FROM `globalSettings`')) {
                $value = $GLOBALS['settings']['FOG_PLUGIN_LDAP_NOMATCH_ROLE'] ?? null;
                $this->_rows = null === $value ? [] : [['value' => $value]];
            } elseif (preg_match('/^SELECT `uName` FROM `users` WHERE `(uId|uName)` = :value$/', $sql, $part)) {
                foreach (TableUser::$rows as $row) {
                    if ('uId' === $part[1] ? (int)$row['id'] === $bind['value'] : TableUser::same($row['name'], $bind['value'])) {
                        $this->_rows[] = ['uName' => $row['name']];
                    }
                }
            } elseif ('SELECT `uId` AS `id` FROM `users` WHERE `uAuthSource` = :source' === $sql) {
                foreach (TableUser::$rows as $row) {
                    if ($bind['source'] === $row['authsource']) {
                        $this->_rows[] = ['id' => $row['id']];
                    }
                }
            } elseif (0 === strpos($sql, 'SELECT `lsID` FROM `LDAPServers`')) {
                if (null === $this->_saved || false === strpos($sql, 'LOCK IN SHARE MODE')) {
                    throw new \Exception('the server row is not locked');
                }
                $this->_rows = isset($GLOBALS['servers'][$bind['id']]) ? [['lsID' => $bind['id']]] : [];
            } elseif (false !== strpos($sql, "'lsdomain'")) {
                // The step that adds the domain did not run with 'noDomains'.
                $this->_rows = [['n' => empty($GLOBALS['noTable']) && empty($GLOBALS['noDomains']) ? 1 : 0]];
            } elseif (false !== strpos($sql, '`lsDomain` AS `domain`')) {
                if (!empty($GLOBALS['domainsFail'])) {
                    return $this->_fail('gone away', 2006);
                }
                // A plain read of a restore does not see what is new.
                if (!empty($GLOBALS['restoring']) && false === strpos($sql, 'LOCK IN SHARE MODE')) {
                    throw new \Exception('the server rows are not locked');
                }
                foreach ($GLOBALS['servers'] as $id => $one) {
                    $this->_rows[] = [
                        'id' => (string)$id, 'name' => $one['row']['name'] ?? '',
                        'base' => $one['row']['searchDN'] ?? '', 'domain' => $one['row']['domain'] ?? null
                    ];
                }
            } elseif (preg_match('/^UPDATE `LDAPServers` SET `lsDomain` = CASE `lsID`((?: WHEN \d+ THEN :d\d+)+) END WHERE `lsID` IN \(([\d,]+)\)$/', $sql, $part)) {
                if (null === $this->_saved) {
                    throw new \Exception('the domains outside a transaction');
                }
                if (!empty($GLOBALS['updateFails'])) {
                    return $this->_fail('gone away', 2006);
                }
                preg_match_all('/ WHEN (\d+) THEN :(d\d+)/', $part[1], $when, PREG_SET_ORDER);
                $new = [];
                foreach ($when as list(, $id, $key)) {
                    $new[$id] = $bind[$key];
                }
                // A server that no WHEN names gets NULL.
                $new += array_fill_keys(explode(',', $part[2]), null);
                $all = $new + array_map(static function ($one) {
                    return $one['row']['domain'] ?? null;
                }, $GLOBALS['servers']);
                $all = array_map('strtolower', array_filter($all, 'is_string'));
                if ($all !== array_unique($all)) {
                    return $this->_fail('duplicate', 1062);
                }
                foreach ($new as $id => $domain) {
                    $GLOBALS['servers'][$id]['row']['domain'] = $domain;
                }
            } elseif (preg_match('/^SELECT (GET|RELEASE)_LOCK\(CONCAT\(\'fog_admin_guard_\', MD5\(DATABASE\(\)\)\)(, \d+)?\)/', $sql, $part)) {
                // $GLOBALS['locks'] has what was asked of the lock.
                $GLOBALS['locks'][] = $part[1] . ($part[2] ?? '');
                $this->_rows = [['got' => empty($GLOBALS['lockBusy']) ? '1' : '0']];
            } elseif (false !== strpos($sql, 'information_schema')) {
                $this->_rows = [['n' => empty($GLOBALS['noTable']) ? 1 : 0]];
            } elseif (false !== strpos($sql, 'FOR UPDATE')) {
                $row = TableUser::$rows[$bind['id']] ?? null;
                if ($row && $bind['source'] === $row['authsource']) {
                    $this->_rows = [['uId' => $bind['id']]];
                }
            } elseif (preg_match('/^SELECT `(ruaRoleID|ugmGroupID)` AS `id` FROM `(?:roleUserAssoc` WHERE `ruaUserID|userGroupMembers` WHERE `ugmUserID)` = :user$/', $sql, $part)) {
                foreach (TableUser::$rows[$bind['user']]['ruaRoleID' === $part[1] ? 'roles' : 'usergroups'] ?? [] as $id) {
                    $this->_rows[] = ['id' => $id];
                }
            } elseif (false !== strpos($sql, 'ldapGroupUserGroupAssoc')) {
                $this->_rows = $GLOBALS['groupRows'] ?? [];
            } elseif (false !== strpos($sql, 'ldapGroupRoleAssoc')) {
                $GLOBALS['granted'][] = $bind['server'];
                $this->_rows = $GLOBALS['roleRowsOf'][$bind['server']] ?? $GLOBALS['roleRows'] ?? [];
            } elseif (0 === strpos($sql, 'SELECT `lgName` FROM `LDAPGroups`')) {
                // true for each server, or a list of server ids.
                $broken = $GLOBALS['noMapping'] ?? false;
                if (true === $broken || in_array($bind['server'], (array)$broken, true)) {
                    return $this->_fail('gone away', 2006);
                }
                foreach ($GLOBALS['mapped'][$bind['server']] ?? [] as $name) {
                    $this->_rows[] = ['lgName' => $name];
                }
            } elseif (false !== strpos($sql, 'FROM `ldapUserGrant`') && 0 === strpos($sql, 'SELECT')) {
                foreach (self::$grants[$bind['user']] ?? [] as $grant) {
                    $this->_rows[] = ['lugTargetType' => $grant[0], 'lugTargetID' => $grant[1]];
                }
            } elseif (0 === strpos($sql, 'DELETE FROM `ldapUserGrant`')) {
                // Without these conditions it is each row of the account.
                $isOne = false !== strpos($sql, '`lugUserID` = :user AND `lugTargetType` = :type AND `lugTargetID` = :target');
                // What the account has now, in the table that the query names.
                $held = [];
                foreach (['roles' => ['roleUserAssoc', 'ruaUserID', 'ruaRoleID'], 'usergroups' => ['userGroupMembers', 'ugmUserID', 'ugmGroupID']] as $kind => $of) {
                    if (false !== strpos($sql, vsprintf('AND NOT EXISTS (SELECT 1 FROM `%s` WHERE `%s` = `lugUserID` AND `%s` = `lugTargetID`)', $of))) {
                        $held = array_map('strval', TableUser::$rows[$bind['user']][$kind] ?? []);
                    }
                }
                self::$grants[$bind['user']] = array_values(array_filter(self::$grants[$bind['user']] ?? [], static function ($row) use ($bind, $isOne, $held) {
                    return $isOne && ($row !== [$bind['type'], (string)$bind['target']] || in_array($row[1], $held, true));
                }));
                self::$grants = array_filter(self::$grants);
            } elseif (0 === strpos($sql, 'INSERT IGNORE INTO `ldapUserGrant`')) {
                $row = [$bind['type'], (string)$bind['target']];
                if (!in_array($row, self::$grants[$bind['user']] ?? [], true)) {
                    self::$grants[$bind['user']][] = $row;
                }
            } elseif (preg_match('/^SELECT `(?:at|oc|ua)ID` AS `id` FROM `(\w+)`/', $sql, $part)) {
                foreach (self::$credentials[$part[1]] ?? [] as $id => $user) {
                    if ($user === $bind['user']) {
                        $this->_rows[] = ['id' => (string)$id];
                    }
                }
            } elseif (0 === strpos($sql, 'DELETE FROM `userAuths`')) {
                self::$credentials['userAuths'] = array_diff(self::$credentials['userAuths'] ?? [], [$bind['user']]);
            }
            return $this;
        }
        /** Adds a row to ldapIdentity. */
        public static function link($server, $external, $user, $name = 'seen')
        {
            static $id = 0;
            $id++;
            self::$links[] = compact('id', 'server', 'external', 'user', 'name');
        }
        /** Adds a row to ldapPastLink. */
        public static function past($user, $external, $domain, $name = 'seen')
        {
            static $id = 0;
            $id++;
            self::$pasts[] = compact('id', 'user', 'external', 'domain', 'name');
        }
        private static function _tables()
        {
            return [TableUser::$rows, self::$links, self::$grants, self::$credentials, self::$pasts, $GLOBALS['servers']];
        }
        private function _fail($error, $code)
        {
            $this->error = $error;
            $this->errorCode = $code;
            $this->_rows = false;
            if (\FOG\Db\PDODB::$throwOnQueryError) {
                throw new \PDOException($error);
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
            return $this->_rows;
        }
    }
    /** The current core has transaction(). */
    class TableNewDb extends TableDb
    {
        public function transaction(callable $work)
        {
            $throwing = \FOG\Db\PDODB::$throwOnQueryError;
            \FOG\Db\PDODB::$throwOnQueryError = true;
            try {
                $this->query('START TRANSACTION');
                try {
                    $work();
                    $this->query('COMMIT');
                } catch (\Throwable $e) {
                    $this->query('ROLLBACK');
                    throw $e;
                }
            } finally {
                \FOG\Db\PDODB::$throwOnQueryError = $throwing;
            }
        }
    }
    \FOG\Base\Hook::$DB = $old ? new TableDb() : new TableNewDb();
    foreach (['Util/LDAPDatabase', 'Items/LDAPIdentity', 'Items/LDAPPastLink', 'Hooks/LDAPPluginHook', 'Hooks/LDAPDeleteMassItems'] as $file) {
        require dirname(__DIR__, 2) . "/ldap/src/$file.php";
    }
    /** Asks again which tables and columns exist, as a new request does. */
    function newRequest()
    {
        foreach (['RealLDAP' => '_hasDomains', 'LDAPIdentity' => '_installed', 'LDAPPastLink' => '_installed'] as $class => $name) {
            $asked = new ReflectionProperty('FOG\Plugins\LDAP\Items\\' . $class, $name);
            $asked->setAccessible(true);
            $asked->setValue(null, null);
        }
    }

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

    // The listener that Route::deletemass() calls.
    $deleteHook = (new ReflectionClass(\FOG\Plugins\LDAP\Hooks\LDAPDeleteMassItems::class))->newInstanceWithoutConstructor();
    // An external ID.
    $id = static function ($digit) {
        return 'uuid:' . str_repeat($digit, 8) . '-0000-4000-8000-000000000000';
    };
    // A server at dc<number>, where each username has one entry with this ID.
    $dc = static function ($number, $domain, array $people, array $row = []) use ($server) {
        $of = $server;
        $of['row'] = $row + [
            'name' => 'server' . $number, 'address' => 'dc' . $number, 'domain' => $domain,
            'bindDN' => 'cn=svc', 'bindPwd' => 'svc'
        ] + $of['row'];
        $of['passwords'] = ['cn=svc' => 'svc'];
        foreach ($people as $name => $external) {
            $dn = "uid=$name,dc=x";
            $of['passwords'][$dn] = 'secret';
            $of['names'][$name] = [$dn];
            $of['ids'][$dn] = '' === $external ? [] : ['entryuuid' => ['count' => 1, substr($external, 5)]];
        }
        return $of;
    };
    // Signs in with the password. The result is the id of the account, or 0.
    $signIn = static function ($name) {
        $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = [];
        $user = $authenticated = null;
        (new \FOG\Plugins\LDAP\Hooks\LDAPPluginHook())->checkAddUser(
            ['username' => $name, 'password' => 'secret', 'user' => &$user, 'authenticated' => &$authenticated]
        );
        return $authenticated ? (int)$user->get('id') : 0;
    };
}
