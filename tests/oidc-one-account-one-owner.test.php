<?php
/**
 * One account has one owner: FOG, a directory or one identity.
 *
 * Runs the real OIDCFlow, OIDCIdentity, OIDCManager and hooks against
 * stand-ins for core, for the provider and for the database:
 *
 *   - a new identity whose username an account has is refused, whoever owns
 *     the account and whatever its state. Nothing is written to the account;
 *   - a new identity with a free username gets a new account when the provider
 *     allows it, and is refused when it does not;
 *   - the person sees one text, and the log and the audit row have the reason;
 *   - a link that exists signs in, however an older release made it;
 *   - nothing links an account that OIDC does not own, also not the REST API;
 *   - a user with full access can unlink an identity, but nothing takes away
 *     the one that the last administrator signs in with;
 *   - the database update and the uninstall drop the table of release 1.6.42;
 *   - a sign-in deletes only the grant records that it used, so a role that
 *     comes back from Recently Deleted meanwhile keeps its record;
 *   - a sign-in does not take the rights of the last administrator;
 *   - FOG 1.6, which has fewer of the core helpers, behaves the same.
 *
 * Usage: php tests/oidc-one-account-one-owner.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    /** Stand-in for core's base class, with what the flow reads. */
    class FOGBase
    {
        public static $DB;
        public static $FOGUser;
        public static $message = '';
        public static function setMessage($text, $title = '', $type = '')
        {
            self::$message = $text;
        }
        public static function getToken($length)
        {
            return substr(bin2hex(random_bytes($length)), 0, $length);
        }
        public static function getSetting($key)
        {
            return FOGController::getSetting($key);
        }
    }
}

namespace FOG\Net {
    /** The provider: discovery, keys and the token. */
    class FOGURLRequests
    {
        public function process($url, $method, $body, $a, $b, $callback)
        {
            $callback('', 200);
            $issuer = 'https://idp.example';
            return [json_encode([
                'issuer' => $issuer,
                'authorization_endpoint' => "$issuer/auth",
                'token_endpoint' => "$issuer/token",
                'jwks_uri' => "$issuer/keys",
                'end_session_endpoint' => "$issuer/logout",
                'id_token' => 'signed-token'
            ])];
        }
    }
}

namespace Firebase\JWT {
    class JWK
    {
        public static function parseKeySet($keys)
        {
            return $keys;
        }
    }
    class JWT
    {
        public static $leeway;
        public static $claims = [];
        public static function decode($token, $keys)
        {
            return (object)self::$claims;
        }
    }
}

namespace FOG\Plugins\OIDC\Util {
    /** Thrown where the real flow sends a redirect and exits. */
    class Sent extends \Error
    {
    }
    function header($line)
    {
        if (0 === strpos($line, 'Location: ')) {
            throw new Sent(substr($line, 10));
        }
    }
    function session_status()
    {
        return PHP_SESSION_ACTIVE;
    }
    function session_write_close()
    {
    }
    function session_regenerate_id($delete)
    {
        $GLOBALS['regenerated'][] = [$delete, $_SESSION];
    }
    function error_log($line)
    {
        $GLOBALS['errorLog'][] = $line;
    }
}

namespace FOG\Plugins\OIDC\Hooks {
    function filter_input($type, $name)
    {
        return $GLOBALS['rawPost'][$name] ?? null;
    }
    function error_log($line)
    {
        $GLOBALS['errorLog'][] = $line;
    }
}

namespace {
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    foreach (
        [
            'Items/OIDC', 'Items/OIDCIdentity', 'Items/OIDCUserGrant',
            'Util/OIDCDatabase', 'Util/OIDCFlow', 'Hooks/AddOIDCUserTab',
            'Hooks/OIDCDeleteMassItems', 'Managers/OIDCManager',
            'Managers/OIDCIdentityManager', 'Managers/OIDCGroupManager',
            'Managers/OIDCGroupRoleAssociationManager',
            'Managers/OIDCGroupUserGroupAssociationManager',
            'Managers/OIDCUserGrantManager'
        ] as $file
    ) {
        require $root . "/oidc/src/$file.php";
    }

    use FOG\Base\FOGBase;
    use FOG\Base\FOGController;
    use FOG\Plugins\OIDC\Items\OIDC;
    use FOG\Plugins\OIDC\Items\OIDCIdentity;
    use FOG\Plugins\OIDC\Util\OIDCFlow;
    use FOG\Router\Route;

    // One process holds one core, so the old one runs in a child.
    $old = 'old-core' === ($argv[1] ?? '');

    /** Core's Initiator, for its escaping. */
    class Initiator
    {
        public static function e($value)
        {
            return htmlspecialchars((string)$value, ENT_QUOTES);
        }
    }

    /** Core's refusal of a plain insert. */
    class ProofDuplicate extends \Exception
    {
    }
    class_alias('ProofDuplicate', 'FOG\Exception\DuplicateKey');

    /** Core's User over an array of rows, with the unique name of MySQL. */
    class ProofUser extends FOGController
    {
        /** What another request does just before an insert. */
        public static $before;
        /** Whether the current save() is a plain insert. */
        protected $plain = false;
        public static $rows = [];
        public static $sessions = [];
        public function __construct($id = 0)
        {
            $this->data = self::$rows[(int)$id] ?? [];
            if ($id && self::isUnread('uId')) {
                // The two lists have their own read.
                $this->data = ['id' => $id] + array_intersect_key($this->data, self::LISTS);
            }
        }
        /** Core swallows a failed read, and gives an account that is not valid. */
        private static function isUnread($column)
        {
            return FOGBase::$DB && FOGBase::$DB->isUnread("SELECT * FROM `users` WHERE `$column`");
        }
        /** The two lists that core reads at the first use: list => query. */
        const LISTS = [
            'roles' => 'SELECT `ruaRoleID` FROM `roleUserAssoc`',
            'usergroups' => 'SELECT `ugmGroupID` FROM `userGroupMembers`'
        ];
        private $_read = [];
        public function get($key)
        {
            // Core gives an empty list for a failed read.
            if (isset(self::LISTS[$key], $this->data['id']) && !isset($this->_read[$key])) {
                $this->_read[$key] = true;
                if (FOGBase::$DB && FOGBase::$DB->isUnread(self::LISTS[$key])) {
                    $this->data[$key] = [];
                }
            }
            return parent::get($key);
        }
        /** Whether utf8_general_ci has the two for one name. */
        public static function same($one, $two)
        {
            $plain = static function ($name) {
                return rtrim(strtr(mb_strtolower($name), ["\u{E9}" => 'e', "\u{F6}" => 'o', "\u{F4}" => 'o']), ' ');
            };
            return $plain($one) === $plain($two);
        }
        public function isValid()
        {
            return parent::isValid() && '' !== (string)$this->get('name');
        }
        public function isAPIOnly()
        {
            return '1' === (string)$this->get('apionly');
        }
        public function load($key = 'id')
        {
            foreach (self::isUnread('uName') ? [] : self::$rows as $row) {
                if (self::same($row[$key], $this->data[$key])) {
                    $this->data = $row;
                }
            }
            return $this;
        }
        public function set($key, $value, $override = false)
        {
            $this->_read[$key] = true;
            return parent::set($key, $value);
        }
        /** The number of the save that fails. */
        public static $saveFails = 0;
        /** What each save throws, or null. */
        public static $saveThrows;
        public function save()
        {
            if (0 === --self::$saveFails) {
                return false;
            }
            if (self::$saveThrows) {
                throw self::$saveThrows;
            }
            if ((int)($this->data['id'] ?? 0) < 1) {
                $this->data['id'] = self::insert($this->data, $this->plain);
            }
            // Core deletes what goes before it inserts what comes, and refuses
            // the delete when no administrator is left at that moment.
            foreach (ProofOldAuthorization::$by ? ['roles' => 'userRoles', 'usergroups' => 'userGroups'] : [] as $list => $change) {
                $row = &self::$rows[$this->data['id']];
                $stays = array_values(array_intersect($row[$list], $this->data[$list]));
                if (count($stays) < count($row[$list])
                    && !ProofOldAuthorization::adminExistsGiven([$change => [$this->data['id'] => $stays]])
                ) {
                    throw new \Exception('core: no administrator would remain');
                }
                $row[$list] = $this->data[$list];
                unset($row);
            }
            self::$rows[$this->data['id']] = ['name' => self::cut($this->data['name'])] + $this->data;
            return true;
        }
        /** MySQL without a strict sql_mode. */
        public static function cut($name)
        {
            if (isset($GLOBALS['storesAs'])) {
                return $GLOBALS['storesAs'];
            }
            return mb_substr(preg_replace('/[\x{10000}-\x{10FFFF}].*$/su', '', $name), 0, 255);
        }
        /** Returns the id, or 0 for a name that is refused. */
        public static function insert(array $data, $plain)
        {
            if (self::$before) {
                (self::$before)();
            }
            foreach (self::$rows as $id => $row) {
                if (self::same($row['name'], self::cut($data['name']))) {
                    if ($plain) {
                        throw new ProofDuplicate();
                    }
                    return $id;
                }
            }
            $id = 900 + count(self::$rows);
            self::$rows[$id] = ['id' => $id, 'name' => self::cut($data['name'])] + $data;
            return $id;
        }
        public function establishSession($source)
        {
            self::$sessions[] = [$this->get('name'), $source];
            $_SESSION['FOG_USER'] = $this->get('id');
        }
    }
    /** The current core can also insert only, and remembers who turned API access off. */
    require $root . '/tests/stubs/api-off-by.php';
    class ProofNewUser extends ProofUser
    {
        use ApiOffBy;
        const SIGN_IN_KEEPS_API_OFF = true;
        protected static function apiUnread($sql)
        {
            return FOGBase::$DB && FOGBase::$DB->isUnread($sql);
        }
        public function plainInsert($on = true)
        {
            $this->plain = $on;
            return $this;
        }
    }
    class_alias($old ? 'ProofUser' : 'ProofNewUser', 'FOG\Items\User');

    /** Core's catch-all site, for FOG 1.6. */
    class ProofSites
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
    class_alias('ProofSites', 'FOG\Auth\SiteScope');

    /** Core's page helpers. */
    class ProofPage
    {
        public $obj;
        public static function makeTabUpdateURL($tab, $id)
        {
            return "?tab=$tab&id=$id";
        }
        public static function makeButton($id, $text, $class, $props = '')
        {
            return "<button id=\"$id\" class=\"$class\" $props>$text</button>";
        }
        public static function makeModal($id, $header, $body, $footer)
        {
            return "<div id=\"$id\">$header$body$footer</div>";
        }
    }
    class_alias('ProofPage', 'FOG\Base\FOGPage');

    /** Core's audit log. */
    class ProofAudit
    {
        const DENIED = 'denied';
        public static $rows = [];
        public static function record(array $row)
        {
            self::$rows[] = $row;
        }
    }
    class_alias('ProofAudit', 'FOG\Audit\Audit');

    /** Authorization of FOG 1.6. */
    class ProofOldAuthorization
    {
        public static $full = true;
        public static $admins = [];
        public static $locks = [];
        /** The roles and user groups that make an administrator, or null for $admins. */
        public static $by;
        /** The test that cannot be read: 'any', 'interactiveOnly' or null. */
        public static $unread;
        public static function can($perm)
        {
            return '*' === $perm && self::$full;
        }
        public static function adminExistsGiven($changes = [])
        {
            if ((empty($changes['interactiveOnly']) ? 'any' : 'interactiveOnly') === self::$unread) {
                throw new \PDOException('gone away');
            }
            foreach (self::$by ? ProofUser::$rows : [] as $id => $row) {
                if (empty($row['disabled'])
                    && (empty($changes['interactiveOnly']) || '1' !== $row['apionly'])
                    && (array_intersect(self::$by['roles'], $changes['userRoles'][$id] ?? $row['roles'])
                    || array_intersect(self::$by['usergroups'], $changes['userGroups'][$id] ?? $row['usergroups']))
                ) {
                    return true;
                }
            }
            if (self::$by) {
                return false;
            }
            foreach (array_diff(self::$admins, $changes['excludeUsers'] ?? []) as $id) {
                $row = ProofUser::$rows[$id];
                if (!empty($changes['interactiveOnly']) && '1' === $row['apionly']) {
                    continue;
                }
                return true;
            }
            return false;
        }
        public static function resetCache()
        {
        }
    }
    /** Authorization of the current core. */
    class ProofAuthorization extends ProofOldAuthorization
    {
        public static function assertPermission($perm, $message = '')
        {
            if (!self::can($perm)) {
                throw new \Exception($message, 403);
            }
        }
        /** What another request does before the lock. */
        public static $onLock;
        public static function lockAdminGuard()
        {
            self::$locks[] = FOGBase::$DB->log[] = 'lock';
            if (self::$onLock) {
                (self::$onLock)();
            }
        }
        public static function unlockAdminGuard()
        {
            self::$locks[] = FOGBase::$DB->log[] = 'unlock';
        }
    }
    class_alias($old ? 'ProofOldAuthorization' : 'ProofAuthorization', 'FOG\Auth\Authorization');

    /** The statements of the plugin, over arrays. */
    class ProofDb
    {
        public static $throwOnQueryError = false;
        public $error = false;
        public $errorCode = 0;
        /** How many of the next raw inserts are the victim of a deadlock. */
        public $deadlock = 0;
        /** The rows that a ROLLBACK puts back. */
        public $before = [];
        private $_inserted = 0;
        /** Whether the table of release 1.6.42 is there. */
        public $oldTable = false;
        /** What the uninstall had dropped when that table went. */
        public $droppedAfter;
        public $log = [];
        /** oidcUserGrant: rows of account, type and id. */
        public $grants = [];
        /** The roles that the groups of the claim give. */
        public $gives = [];
        /** The first word of a query of oidcUserGrant that fails. */
        public $grantsFail = 'none';
        /** Core gives [] and not false for a query that fails in execute(). */
        public $failsEmpty = false;
        /** A query that matches this expression fails and gives no rows. */
        public $unread = '';
        /** What another request does before a query that starts with the key. */
        public $meanwhile = [];
        /** The read after the first so many ones fails, or null. */
        public $failAfter;
        /** The user groups that the groups of the claim give. */
        public $givesGroups = [];
        private $_rows = [];
        /** Whether a read fails. ProofUser asks it for the reads of core. */
        public function isUnread($sql)
        {
            if (null !== $this->failAfter && 0 === strpos($sql, 'SELECT') && 0 === $this->failAfter--) {
                return true;
            }
            return '' !== $this->unread && 1 === preg_match($this->unread, $sql);
        }
        public function query($sql, $data = [], $bind = [])
        {
            foreach ($this->meanwhile as $start => $run) {
                if (0 === strpos($sql, $start)) {
                    unset($this->meanwhile[$start]);
                    $run();
                }
            }
            $this->_rows = [];
            $this->error = false;
            $this->log[] = $sql;
            $has = static function ($part) use ($sql) {
                return false !== strpos($sql, $part);
            };
            $grant = [$bind['user'] ?? 0, $bind['type'] ?? '', (string)($bind['target'] ?? '')];
            if ($this->isUnread($sql)) {
                $this->error = 'gone away';
                if (self::$throwOnQueryError) {
                    throw new \PDOException('gone away');
                }
            } elseif ($has('`oidcUserGrant`') && 0 === strpos($sql, $this->grantsFail)) {
                $this->error = 'gone away';
                $this->_rows = $this->failsEmpty ? [] : false;
                if (self::$throwOnQueryError) {
                    throw new \PDOException('gone away');
                }
            } elseif ($has('FROM `oidcGroupRoleAssoc`')) {
                foreach ($this->gives as $role) {
                    $this->_rows[] = ['target' => $role];
                }
            } elseif ($has('FROM `oidcGroupUserGroupAssoc`')) {
                foreach ($this->givesGroups as $group) {
                    $this->_rows[] = ['target' => $group];
                }
            } elseif (preg_match('/^SELECT `(ruaRoleID|ugmGroupID)` AS `id` FROM `(?:roleUserAssoc` WHERE `ruaUserID|userGroupMembers` WHERE `ugmUserID)` = :user$/', $sql, $m)) {
                // A new account has neither yet.
                foreach (ProofUser::$rows[$bind['user']]['ruaRoleID' === $m[1] ? 'roles' : 'usergroups'] ?? [] as $id) {
                    $this->_rows[] = ['id' => $id];
                }
            } elseif ('SELECT `opEnabled` AS `enabled` FROM `OIDCProviders` WHERE `opID` = :id' === $sql) {
                foreach (FOGController::$stored[OIDC::class] as $row) {
                    if ($row['id'] === $bind['id']) {
                        $this->_rows[] = ['enabled' => $row['enabled']];
                    }
                }
            } elseif ('SELECT `oiProviderID` AS `providerId`, `oiSubject` AS `subject`, `oiUserID` AS `userId` FROM `oidcIdentity` WHERE `oiID` = :id' === $sql) {
                $row = FOGController::$stored[OIDCIdentity::class][$bind['id']] ?? null;
                $this->_rows = $row ? [array_intersect_key($row, ['providerId' => 1, 'subject' => 1, 'userId' => 1])] : [];
            } elseif ('SELECT `uId` FROM `users` WHERE `uId` = :id FOR UPDATE' === $sql) {
                $this->_rows = isset(ProofUser::$rows[$bind['id']]) ? [['uId' => $bind['id']]] : [];
            } elseif (0 === strpos($sql, 'SELECT `ougTargetType`')) {
                foreach ($this->grants as $row) {
                    if ($row[0] === $bind['user']) {
                        $this->_rows[] = ['ougTargetType' => $row[1], 'ougTargetID' => $row[2]];
                    }
                }
            } elseif (0 === strpos($sql, 'INSERT IGNORE INTO `oidcUserGrant`')) {
                if (!in_array($grant, $this->grants, true)) {
                    $this->grants[] = $grant;
                }
            } elseif (0 === strpos($sql, 'DELETE FROM `oidcUserGrant`')) {
                // Without these conditions it is each row of the account.
                $isOne = $has('`ougUserID` = :user AND `ougTargetType` = :type AND `ougTargetID` = :target');
                // What the account has now, in the table that the query names.
                $held = [];
                foreach (['roles' => ['roleUserAssoc', 'ruaUserID', 'ruaRoleID'], 'usergroups' => ['userGroupMembers', 'ugmUserID', 'ugmGroupID']] as $kind => $of) {
                    if ($has(vsprintf('AND NOT EXISTS (SELECT 1 FROM `%s` WHERE `%s` = `ougUserID` AND `%s` = `ougTargetID`)', $of))) {
                        $held = array_map('strval', ProofUser::$rows[$grant[0]][$kind] ?? []);
                    }
                }
                $this->grants = array_values(array_filter($this->grants, static function ($row) use ($isOne, $grant, $held) {
                    return $isOne ? $row !== $grant || in_array($row[2], $held, true) : $row[0] !== $grant[0];
                }));
            } elseif ('DROP TABLE IF EXISTS `oidcLinkRequest`' === $sql) {
                $this->oldTable = false;
                $this->droppedAfter = \FOG\Base\FOGManagerController::$uninstalled;
            } elseif ($has('INSERT INTO `users`')) {
                if ($this->deadlock) {
                    $this->deadlock--;
                    $this->errorCode = 1213;
                    throw new \PDOException('deadlock');
                }
                try {
                    $this->_inserted = ProofUser::insert(
                        ['name' => $bind['name'], 'password' => $bind['pass'], 'authsource' => $bind['source']],
                        true
                    );
                } catch (ProofDuplicate $e) {
                    $this->errorCode = 1062;
                    throw new \PDOException('duplicate');
                }
            } elseif ('SELECT `uId` FROM `users` WHERE `uName` = :name' === $sql) {
                foreach (ProofUser::$rows as $id => $row) {
                    if (ProofUser::same($row['name'], $bind['name'])) {
                        $this->_rows[] = ['uId' => $id];
                    }
                }
            } elseif ($has('SELECT `uName`')) {
                $this->_rows[] = ['name' => ProofUser::$rows[$bind['id']]['name']];
            } elseif ($has('`uAuthSource` = :source')) {
                // The accounts of the provider that no other link opens.
                $open = [];
                $without = array_map('intval', explode(',', explode('`oiID` NOT IN (', $sql)[1]));
                foreach (FOGController::$saved as $i => $saved) {
                    if (OIDCIdentity::class === $saved[0]
                        && !in_array($i + 1, $without, true)
                        && '1' === FOGController::$stored[OIDC::class][$saved[1]['providerId']]['enabled']
                    ) {
                        $open[] = $saved[1]['userId'];
                    }
                }
                foreach (ProofUser::$rows as $id => $row) {
                    if ($bind['source'] === $row['authsource'] && !in_array($id, $open, true)) {
                        $this->_rows[] = ['id' => $id];
                    }
                }
            } elseif (preg_match('/^SELECT `oiID` AS `id` FROM `oidcIdentity` WHERE `(\w+)` IN \(([\d,]+)\)$/', $sql, $m)) {
                foreach (FOGController::$saved as $i => $saved) {
                    $of = ['oiID' => $i + 1, 'oiProviderID' => $saved[1]['providerId'] ?? 0, 'oiUserID' => $saved[1]['userId'] ?? 0];
                    if (OIDCIdentity::class === $saved[0] && in_array((string)$of[$m[1]], explode(',', $m[2]), true)) {
                        $this->_rows[] = ['id' => $i + 1];
                    }
                }
            } elseif ($has('DELETE FROM `oidcIdentity`')) {
                unset(FOGController::$saved[$bind['id'] - 1]);
            } elseif ($has('AND `oiUserID` <> :user AND `oiID` <> :id')) {
                // The other accounts that have the subject.
                foreach (FOGController::$saved as $i => $saved) {
                    if (OIDCIdentity::class === $saved[0]
                        && (int)$saved[1]['providerId'] === $bind['provider']
                        && 0 === strcasecmp($saved[1]['subject'], $bind['subject'])
                        && (int)$saved[1]['userId'] !== $bind['user']
                        && $i + 1 !== $bind['id']
                    ) {
                        $this->_rows[] = ['subject' => $saved[1]['subject']];
                    }
                }
            } elseif ($has('FROM `oidcIdentity`') && $has('`oiSubject` = :subject')) {
                foreach (FOGController::$saved as $saved) {
                    if (OIDCIdentity::class === $saved[0]
                        && $saved[1]['providerId'] === $bind['provider']
                        && 0 === strcasecmp($saved[1]['subject'], $bind['subject'])
                    ) {
                        $this->_rows[] = ['oiUserID' => $saved[1]['userId'], 'oiSubject' => $saved[1]['subject']];
                    }
                }
            } elseif ($has('FROM `oidcIdentity`') && $has('AS `issuer`')) {
                foreach (FOGController::$saved as $i => $saved) {
                    if (OIDCIdentity::class === $saved[0] && $saved[1]['userId'] === $bind['user']) {
                        $this->_rows[] = ['id' => $i + 1, 'provider' => 'Acme', 'issuer' => 'https://idp.example', 'createdTime' => 'now'] + $saved[1];
                    }
                }
            } elseif ('START TRANSACTION' === $sql) {
                $this->before = [ProofUser::$rows, FOGController::$saved, $this->grants];
            } elseif ('ROLLBACK' === $sql) {
                list(ProofUser::$rows, FOGController::$saved, $this->grants) = $this->before;
            }
            return $this;
        }
        public function insertId()
        {
            return $this->_inserted;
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
    class_alias('ProofDb', 'FOG\Db\PDODB');
    /** The current core runs a transaction itself. */
    class ProofNewDb extends ProofDb
    {
        public function transaction(callable $work)
        {
            $throwing = self::$throwOnQueryError;
            // Each statement throws inside it.
            ProofDb::$throwOnQueryError = true;
            try {
                $this->query('START TRANSACTION');
                try {
                    $work();
                } catch (\Throwable $e) {
                    $this->query('ROLLBACK');
                    throw $e;
                }
                $this->query('COMMIT');
            } finally {
                ProofDb::$throwOnQueryError = $throwing;
            }
        }
    }

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };

    $home = '/fog/management/index.php';
    $login = '/fog/management/login.php';
    $neutral = 'This username cannot sign in here yet. Ask your FOG administrator.';
    FOGController::$settings = ['FOG_WEB_ROOT' => 'fog', 'FOG_WEB_HOST' => 'fog.example'];

    // Starts every case from the same server: bob (5) and eve (6) are local
    // accounts, and one provider is enabled.
    $reset = static function (array $provider = []) use ($old) {
        FOGController::$saved = [];
        FOGController::$stored = [
            OIDC::class => [
                1 => $provider + [
                    'id' => 1, 'name' => 'Acme', 'issuer' => 'https://idp.example',
                    'clientId' => 'fog', 'userClaim' => 'preferred_username',
                    'groupClaim' => 'groups', 'enabled' => '1', 'allowapi' => '0'
                ]
            ]
        ];
        $account = ['authsource' => '', 'apionly' => '0', 'api' => '0', 'display' => '', 'roles' => [], 'usergroups' => []];
        ProofUser::$rows = [
            5 => ['id' => 5, 'name' => 'bob', 'password' => '$2y$11$bob', 'token' => 'old'] + $account,
            6 => ['id' => 6, 'name' => 'eve', 'password' => '$2y$11$eve', 'token' => 'old'] + $account
        ];
        ProofUser::$sessions = ProofAudit::$rows = [];
        ProofUser::$before = null;
        ProofSites::$joined = $GLOBALS['regenerated'] = $GLOBALS['errorLog'] = [];
        ProofOldAuthorization::$full = true;
        ProofOldAuthorization::$admins = [5, 6];
        ProofOldAuthorization::$locks = [];
        ProofOldAuthorization::$by = ProofAuthorization::$onLock = null;
        ProofUser::$saveFails = 0;
        ProofUser::$saveThrows = ProofOldAuthorization::$unread = null;
        \FOG\Base\FOGManagerController::$uninstalled = [];
        FOGBase::$DB = FOGController::$DB = \FOG\Base\FOGManagerController::$DB
            = $old ? new ProofDb() : new ProofNewDb();
        FOGBase::$FOGUser = FOGController::$FOGUser = new \FOG\Items\User(6);
        FOGController::$destroyed = [];
        $held = new ReflectionProperty(\FOG\Plugins\OIDC\Util\OIDCDatabase::class, '_held');
        $held->setAccessible(true);
        $held->setValue(null, false);
        $changed = new ReflectionProperty(OIDCIdentity::class, '_changed');
        $changed->setAccessible(true);
        $changed->setValue(null, []);
        FOGBase::$message = '';
        $_SESSION = [];
    };
    // Comes back from the provider as a subject with a username, and returns
    // where the browser goes.
    $callback = static function ($sub = 'sub-bob', $name = 'bob', array $more = []) {
        \Firebase\JWT\JWT::$claims = $more + [
            'iss' => 'https://idp.example', 'aud' => 'fog', 'nonce' => 'n',
            'sub' => $sub, 'preferred_username' => $name
        ];
        $_SESSION[OIDCFlow::SESSION_KEY] = [
            'provider' => 1, 'state' => 's', 'nonce' => 'n', 'verifier' => 'v', 'created' => time()
        ];
        Route::$query = ['state' => 's', 'code' => 'c'];
        $level = ob_get_level();
        try {
            OIDCFlow::callback();
        } catch (\FOG\Plugins\OIDC\Util\Sent $e) {
            while (ob_get_level() < $level) {
                ob_start();
            }
            return $e->getMessage();
        }
        return 'nothing';
    };
    $link = static function ($subject, $userId) {
        // As an older release left it: also for a local account.
        FOGController::$saved[] = [OIDCIdentity::class, ['name' => 'name-' . $subject, 'providerId' => 1, 'subject' => $subject, 'userId' => $userId]];
        $id = count(FOGController::$saved);
        FOGController::$stored[OIDCIdentity::class][$id] = ['id' => $id] + FOGController::$saved[$id - 1][1];
        return $id;
    };
    $links = static function () {
        $out = [];
        foreach (FOGController::$saved as $saved) {
            if (OIDCIdentity::class === $saved[0]) {
                $out[] = $saved[1]['subject'] . '=' . $saved[1]['userId'];
            }
        }
        return $out;
    };
    // Whether the last sign-in was refused: one text, one audit row, one log
    // line, nobody signed in, nothing written.
    $refusedBecause = static function ($reason, array $rows, $userId, $label) use ($links, $neutral) {
        $audit = ProofAudit::$rows[0] ?? [];
        $text = json_decode($audit['text'] ?? '', true);
        $wrong = array_keys(array_filter([
            'text' => $neutral !== FOGBase::$message,
            'link' => [] !== $links(),
            'session' => [] !== ProofUser::$sessions || isset($_SESSION['FOG_USER']),
            'accounts' => $rows !== ProofUser::$rows,
            'writes' => [] !== preg_grep('/^(UPDATE|DELETE|INSERT INTO `(?!users`))/', FOGBase::$DB->log),
            'audit' => ['oidc.signin.refused'] !== array_column(ProofAudit::$rows, 'type'),
            'denied' => 'denied' !== ($audit['outcome'] ?? ''),
            'subject' => [$userId, $label, $label] !== [$audit['subjectID'], $audit['subjectLabel'], $audit['createdBy']],
            'provider' => 'Acme' !== ($text['provider'] ?? ''),
            'claims' => [\Firebase\JWT\JWT::$claims['sub'], trim(\Firebase\JWT\JWT::$claims['preferred_username'])] !== [$text['subject'] ?? '', $text['name'] ?? ''],
            'reason' => false === strpos($text['reason'] ?? '', $reason),
            'log' => 1 !== count($GLOBALS['errorLog']) || false === strpos($GLOBALS['errorLog'][0], $audit['text'])
        ]));
        if ($wrong) {
            echo '  wrong: ' . implode(', ', $wrong) . "\n";
        }
        return [] === $wrong;
    };

    /*
     * 1. A new identity, and an account that has the name.
     */
    foreach (['0', '1'] as $jit) {
        $accounts = [
            'a local account' => [[], 'a local FOG account'],
            'an account of a directory' => [['authsource' => 'ldap'], 'an account of the sign-in source ldap'],
            'an account of a provider with no link' => [['authsource' => 'oidc'], 'not linked to this identity'],
            'an API-only account' => [['apionly' => '1'], 'a local FOG account'],
            'an API-only account of a provider' => [['apionly' => '1', 'authsource' => 'oidc'], 'not linked to this identity'],
            'an account with no password' => [['password' => ''], 'a local FOG account'],
            'an account with no token' => [['token' => null], 'a local FOG account'],
            'an account that cannot use the API' => [['api' => ''], 'a local FOG account']
        ];
        foreach ($accounts as $label => $case) {
            $reset(['jitProvision' => $jit]);
            ProofUser::$rows[5] = $case[0] + ProofUser::$rows[5];
            $rows = ProofUser::$rows;
            $check(
                "$label is refused (jitProvision $jit)",
                $login === $callback() && $refusedBecause($case[1], $rows, 5, 'bob')
            );
            $check("$label: the reason names it (jitProvision $jit)", false !== strpos(ProofAudit::$rows[0]['text'], 'FOG user 5,'));
            $check("$label: the name is not tried (jitProvision $jit)", [] === preg_grep('/INSERT|TRANSACTION/', FOGBase::$DB->log));
        }
        // The database has these for one name.
        foreach (['BOB', 'Bob', "b\u{F6}b", "B\u{F4}b", ' bob', 'bob '] as $claimed) {
            $reset(['jitProvision' => $jit]);
            $rows = ProofUser::$rows;
            $check(
                "the variant '$claimed' is refused (jitProvision $jit)",
                $login === $callback('sub-bob', $claimed) && $refusedBecause('a local FOG account', $rows, 5, 'bob')
            );
        }
        // Another person at the same provider has the account.
        $reset(['jitProvision' => $jit]);
        ProofUser::$rows[5]['authsource'] = 'oidc';
        $link('sub-bob', 5);
        $check(
            "an account that is linked to a different identity is refused (jitProvision $jit)",
            $login === $callback('sub-new', 'bob') && $neutral === FOGBase::$message
            && ['sub-bob=5'] === $links() && [] === ProofUser::$sessions
        );
        $check("a subject that differs in case is a different identity (jitProvision $jit)", $login === $callback('SUB-BOB', 'bob') && [] === ProofUser::$sessions && ['sub-bob=5'] === $links());
    }
    $reset();
    $callback();
    $rows = ProofUser::$rows;
    $check('a repeat is refused too', $login === $callback() && $rows === ProofUser::$rows && 2 === count(ProofAudit::$rows));

    /*
     * 2. A new identity, and no account that has the name.
     */
    $reset();
    $rows = ProofUser::$rows;
    $check('jitProvision off: refused', $login === $callback('sub-new', 'new') && $refusedBecause('"Create Users On First Login" is off', $rows, 0, 'new'));
    foreach (['nobody new can sign in', 'Do not make the account by hand', 'no roles, unless a provider group mapping', 'an administrator can add roles'] as $part) {
        $check("the reason says: $part", false !== strpos($GLOBALS['errorLog'][0], $part));
    }
    $reset(['jitProvision' => '1']);
    $check('jitProvision on: a new account', $home === $callback('sub-new', 'new') && [['new', 'oidc']] === ProofUser::$sessions);
    $made = end(ProofUser::$rows);
    $check('that this plugin owns', 'new' === $made['name'] && 'oidc' === $made['authsource'] && 64 === strlen($made['password']));
    $check('with a link and no roles', ['sub-new=' . $made['id']] === $links() && [] === array_filter($made['roles']));
    $check('in one transaction', in_array('COMMIT', FOGBase::$DB->log, true) && !in_array('ROLLBACK', FOGBase::$DB->log, true));
    $check('without a refusal', [] === ProofAudit::$rows && [] === $GLOBALS['errorLog']);
    $check('the session id is new, once, before the session is made', [[true, []]] === $GLOBALS['regenerated']);
    $check('the next sign-in uses it', $home === $callback('sub-new', 'new') && 1 === count($links()) && 3 === count(ProofUser::$rows));

    // Another request takes the name after the lookup and before the insert.
    foreach (['New' => '', 'new' => 'oidc'] as $name => $source) {
        $reset(['jitProvision' => '1']);
        ProofUser::$before = static function () use ($name, $source) {
            ProofUser::$rows[8] = ['name' => $name, 'authsource' => $source, 'password' => 'theirs', 'id' => 8] + ProofUser::$rows[5];
            // The other request committed it.
            FOGBase::$DB->before[0] = ProofUser::$rows;
        };
        $went = $callback('sub-new', 'new');
        $rows = ProofUser::$rows;
        $check("a name that was taken meanwhile is refused ('$source')", $login === $went && $refusedBecause('another request took the username during this sign-in', $rows, 8, $name));
        $check("and that account is unchanged ('$source')", 'theirs' === $rows[8]['password'] && $source === $rows[8]['authsource'] && 3 === count($rows));
    }

    // The same person signs in twice at once: the other sign-in made the link.
    $both = static function ($subject, $providerId) use ($reset, $callback) {
        $reset(['jitProvision' => '1']);
        ProofUser::$before = static function () use ($subject, $providerId) {
            ProofUser::$rows[8] = ['name' => 'new', 'authsource' => 'oidc', 'id' => 8] + ProofUser::$rows[5];
            FOGController::$saved[] = [OIDCIdentity::class, ['providerId' => $providerId, 'subject' => $subject, 'userId' => 8]];
            FOGBase::$DB->before = [ProofUser::$rows, FOGController::$saved, FOGBase::$DB->grants];
            ProofUser::$before = null;
        };
        return $callback('sub-new', 'new');
    };
    $check('two sign-ins of one person at once both work', $home === $both('sub-new', 1) && [['new', 'oidc']] === ProofUser::$sessions && [] === ProofAudit::$rows && 1 === count($links()) && 3 === count(ProofUser::$rows));
    // Core inserts in one statement. The two of FOG 1.6 can deadlock.
    foreach ([1 => $home, 2 => $home, 3 => $old ? $login : $home] as $times => $goes) {
        $reset(['jitProvision' => '1']);
        FOGBase::$DB->deadlock = $times;
        $check("$times deadlocks with other sign-ins", $goes === $callback('sub-new', 'new') && ($goes === $home ? 1 : 0) === count($links()) && $old === (0 === FOGBase::$DB->deadlock));
    }
    $check('but not of two subjects', $login === $both('sub-other', 1) && [] === ProofUser::$sessions && $neutral === FOGBase::$message);
    $check('nor of two providers', $login === $both('sub-new', 2) && [] === ProofUser::$sessions && $neutral === FOGBase::$message);

    // A claim that is not a text.
    foreach (['a list' => ['new', 'x'], 'an object' => ['a' => 'new'], 'true' => true, 'a float' => 1.5] as $label => $value) {
        foreach (['preferred_username', 'sub'] as $claim) {
            $reset(['jitProvision' => '1']);
            $rows = ProofUser::$rows;
            $went = $callback('sub-new', 'new', [$claim => $value]);
            $text = json_decode(ProofAudit::$rows[0]['text'] ?? '', true);
            $check(
                "$label as $claim is refused",
                $login === $went && $neutral === FOGBase::$message && $rows === ProofUser::$rows && [] === $links() && [] === ProofUser::$sessions
                && "the claim \"$claim\" is not a text" === ($text['reason'] ?? '') && 1 === count($GLOBALS['errorLog'])
            );
        }
        $reset(['jitProvision' => '1']);
        $check("$label as the display name is not used", $home === $callback('sub-new', 'new', ['name' => $value]) && 'new' === end(ProofUser::$rows)['display']);
        $check("$label as the display name keeps the old one", $home === $callback('sub-new', 'new', ['name' => 'Ann']) && $home === $callback('sub-new', 'new', ['name' => $value]) && 'Ann' === end(ProofUser::$rows)['display']);
    }
    $reset(['jitProvision' => '1']);
    $check('a whole number is a text', $home === $callback(42, 4711) && '4711' === end(ProofUser::$rows)['name'] && 0 === strpos($links()[0], '42='));

    $long = str_repeat('n', 255);
    foreach (
        [
            'a 4-byte character' => "bob\u{1F600}",
            'a name longer than the column' => $long . 'x'
        ] as $label => $claimed
    ) {
        $reset(['jitProvision' => '1']);
        ProofUser::$rows[5]['name'] = false === strpos($claimed, 'n') ? 'bob' : $long;
        $rows = ProofUser::$rows;
        $check("$label is refused", $login === $callback('sub-new', $claimed) && $refusedBecause('FOG cannot store this username', $rows, 0, ''));
        // The columns of the audit log cannot hold it either.
        $reset();
        ProofUser::$rows[5]['name'] = 'bill';
        $rows = ProofUser::$rows;
        $check("$label: audited when jitProvision is off", $login === $callback('sub-new', $claimed) && $refusedBecause('FOG cannot store this username', $rows, 0, ''));
        $check("$label: in a text that fits", 0 === preg_match('/[^\x20-\x7E]/', ProofAudit::$rows[0]['text']));
    }
    foreach ([' new', 'new '] as $claimed) {
        $reset(['jitProvision' => '1']);
        $check('a name with an outer space is provisioned without it', $home === $callback('sub-new', $claimed) && 'new' === end(ProofUser::$rows)['name'] && 1 === count($links()));
    }
    $reset(['jitProvision' => '1']);
    $check('a name that fills the column is provisioned', $home === $callback('sub-new', $long));
    $check('and joins the catch-all site', !$old || 1 === count(ProofSites::$joined));

    // The database stores a different name, for a reason nobody foresaw.
    $reset(['jitProvision' => '1']);
    $GLOBALS['storesAs'] = 'other';
    $check('a different stored name is refused', $login === $callback('sub-new', 'new') && [] === $links() && [] === ProofUser::$sessions && 2 === count(ProofUser::$rows));
    unset($GLOBALS['storesAs']);

    /*
     * 3. A claim cannot forge the log.
     */
    $reset();
    $callback('sub-new', "x\",\"reason\":\"fine\"}\nFOG OIDC: ok");
    $check('the log line stays one line', false === strpos($GLOBALS['errorLog'][0], "\n"));
    $check('and the reason is ours', false !== strpos(json_decode(ProofAudit::$rows[0]['text'], true)['reason'], 'is off'));

    /*
     * 4. Links that exist, however an older release made them.
     */
    foreach (['a local account' => '', 'an account of a directory' => 'ldap', 'an account of a provider' => 'oidc'] as $label => $source) {
        foreach (['', '1'] as $jit) {
            $reset(['jitProvision' => $jit]);
            ProofUser::$rows[5]['authsource'] = $source;
            $link('sub-bob', 5);
            $rows = ProofUser::$rows;
            $check("$label that was linked by name signs in (jitProvision '$jit')", $home === $callback() && [['bob', 'oidc']] === ProofUser::$sessions);
            $check("$label: the account stays what it is (jitProvision '$jit')", $rows == ProofUser::$rows && ['sub-bob=5'] === $links() && [] === ProofAudit::$rows);
        }
    }
    $check('also with a new username at the provider', $home === $callback('sub-bob', 'robert') && 2 === count(ProofUser::$sessions) && 'bob' === ProofUser::$rows[5]['name']);
    $check('but not with the name of a different account', $login === $callback('sub-bob', 'eve') && 2 === count(ProofUser::$sessions));
    $check('which has its own text', 'This identity is linked to a different FOG account' === FOGBase::$message);
    unset(ProofUser::$rows[5]);
    $check('a link to a deleted account signs nobody in', $login === $callback('sub-bob', 'robert') && 2 === count(ProofUser::$sessions));
    $reset();
    $link('sub-bob', 5);
    $callback('sub-bob', 'bob', ['name' => 'Bob B']);
    $check('the display name follows the provider', 'Bob B' === ProofUser::$rows[5]['display']);
    $reset(['singleLogout' => '1']);
    $link('sub-bob', 5);
    $callback();
    $check('single logout has what it needs', 'signed-token' === ($_SESSION[OIDCFlow::LOGOUT_KEY]['idToken'] ?? ''));
    foreach ([$long . 'x', "sub-bob\u{1F600}", 'sub-bob '] as $subject) {
        $check('a subject that the column would change is refused', $login === $callback($subject, 'bob') && 1 === count(ProofUser::$sessions));
    }
    $code = 0;
    try {
        OIDCIdentity::link(1, $long . 'x', 'bob', 5);
    } catch (\Exception $e) {
        $code = 1;
    }
    $check('also where the link is made', 1 === $code && ['sub-bob=5'] === $links());

    // FOG\Router\HTTPResponseCodes is core's; the hook reads two of them.
    class ProofCodes
    {
        const HTTP_BAD_REQUEST = 400;
        const HTTP_FORBIDDEN = 403;
    }
    class_alias('ProofCodes', 'FOG\Router\HTTPResponseCodes');
    global $node, $tab;
    $node = 'user';
    $tab = 'user-oidcidentity';
    $answer = static function ($what, $userId, $id) {
        $code = 202;
        $msg = '';
        $GLOBALS['rawPost'] = ['linkid' => $id];
        $_POST = ['linkid' => $id, $what => 1];
        (new \FOG\Plugins\OIDC\Hooks\AddOIDCUserTab())->editSuccess(
            ['User' => new \FOG\Items\User($userId), 'code' => &$code, 'msg' => &$msg]
        );
        return $code;
    };

    /*
     * 5. Unlinking, from the user page.
     */
    $reset();
    $id = $link('one', 5);
    $check('full access unlinks', 202 === $answer('unlinkidentity', 5, $id) && [] === $links());
    $check('it is audited', ['oidc.link.removed'] === array_column(ProofAudit::$rows, 'type') && '{"provider":"Acme","name":"name-one","subject":"one"}' === ProofAudit::$rows[0]['text']);
    $check('as allowed, by the signed-in user', !isset(ProofAudit::$rows[0]['outcome'], ProofAudit::$rows[0]['createdBy']));
    $check('under the lock, until the request ends', $old || ['lock'] === ProofOldAuthorization::$locks);

    $reset();
    $id = $link('one', 5);
    ProofOldAuthorization::$full = false;
    $check('anyone else is refused', 403 === $answer('unlinkidentity', 5, $id) && 1 === count($links()));
    $code = 0;
    try {
        (new OIDCIdentity($id))->unlink();
    } catch (\Exception $e) {
        $code = $e->getCode();
    }
    $check('the model refuses too', 403 === $code && 1 === count($links()));
    ProofOldAuthorization::$full = true;
    $check('the page of a different account cannot unlink', 400 === $answer('unlinkidentity', 6, $id) && 1 === count($links()));

    // bob is the only administrator, and signs in only with the provider.
    $only = static function () use ($reset, $link) {
        $reset();
        ProofOldAuthorization::$admins = [5];
        ProofUser::$rows[5]['authsource'] = 'oidc';
        $id = $link('one', 5);
        FOGBase::$DB->log = [];
        return $id;
    };
    $id = $only();
    $check('the last way in of the last administrator stays', 400 === $answer('unlinkidentity', 5, $id) && 1 === count($links()));
    $id = $only();
    $link('two', 5);
    $check('a second identity lets the first one go', 202 === $answer('unlinkidentity', 5, $id) && ['two=5'] === $links());
    $id = $only();
    ProofOldAuthorization::$admins = [5, 6];
    $check('a second administrator too', 202 === $answer('unlinkidentity', 5, $id));
    $id = $only();
    ProofOldAuthorization::$admins = [5, 6];
    ProofUser::$rows[6]['apionly'] = '1';
    $check('but not an API-only one', 400 === $answer('unlinkidentity', 5, $id));
    $id = $only();
    ProofOldAuthorization::$admins = [5, 6];
    ProofUser::$rows[6]['authsource'] = 'oidc';
    $check('nor one that has no identity', 400 === $answer('unlinkidentity', 5, $id));
    $id = $only();
    ProofUser::$rows[5]['authsource'] = '';
    $check('an administrator with a FOG password can lose the link', 202 === $answer('unlinkidentity', 5, $id));

    // The other ways to lose a link. Each gives the code of the refusal, or 0.
    $refused = static function (callable $work) {
        try {
            $work();
        } catch (\Exception $e) {
            return false === strpos($e->getMessage(), 'Make sure that another administrator can sign in first.') ? 1 : $e->getCode();
        }
        return 0;
    };
    $delete = static function ($class, array $ids) use ($refused) {
        return $refused(static function () use ($class, $ids) {
            $items = [];
            (new \FOG\Plugins\OIDC\Hooks\OIDCDeleteMassItems())->deletemassitems(
                ['classname' => $class, 'itemIDs' => $ids, 'removeItems' => &$items]
            );
        });
    };
    $disable = static function () {
        (new OIDC(1))->set('enabled', '0')->save();
    };
    $ways = [
        'the identity' => static function ($id) use ($delete) {
            return $delete('oidcidentity', [$id]);
        },
        'several identities' => static function ($id) use ($delete) {
            return $delete('oidcidentity', [99, (string)$id]);
        },
        'the provider' => static function () use ($delete) {
            return $delete('oidc', [1]);
        },
        'the provider, from its page' => static function () use ($refused) {
            return $refused(static function () {
                (new OIDC(1))->destroy();
            });
        },
        'the user' => static function () use ($delete) {
            return $delete('user', [5]);
        },
        'the provider, disabled' => static function () use ($refused, $disable) {
            return $refused($disable);
        },
        'the provider, in the bulk edit' => static function () use ($refused) {
            return $refused(static function () {
                (new OIDC(1))->set('enabled', '')->assertAssignable();
            });
        }
    ];
    foreach ($ways as $label => $way) {
        $id = $only();
        $check("$label: refused", 409 === $way($id));
        $check("$label: nothing is written", 1 === count(FOGController::$saved) && [] === FOGController::$destroyed && [] === preg_grep('/^(DELETE|UPDATE|INSERT)/', FOGBase::$DB->log));
        $check("$label: under the lock, until the request ends", $old || ['lock'] === ProofOldAuthorization::$locks);
        $id = $only();
        ProofOldAuthorization::$admins = [5, 6];
        $check("$label: a second administrator lets it go", 0 === $way($id));
        $id = $only();
        ProofOldAuthorization::$admins = [];
        $check("$label: free when no administrator can sign in", 0 === $way($id));
        $id = $only();
        FOGBase::$FOGUser = FOGController::$FOGUser = new \FOG\Items\User(0);
        // The rule of full access is not part of this case.
        $check("$label: free without a signed-in user", 0 === $way($id) && [] === ProofOldAuthorization::$locks);
    }
    $check('the provider goes from its page when it may', [] !== FOGController::$stored && [[OIDC::class, 1]] === (static function () use ($only, $ways) {
        $only();
        ProofOldAuthorization::$admins = [5, 6];
        $ways['the provider, from its page']();
        return FOGController::$destroyed;
    })());
    // bob has a password and an identity, and goes with both.
    $only();
    ProofUser::$rows[5]['authsource'] = '';
    $check('a deleted user does not count with a password', 409 === $delete('user', [5]));
    $only();
    $link('two', 5);
    $check('two links that go at once', 409 === $delete('oidcidentity', [1, 2]));
    $only();
    $link('eve', 6);
    $check('a link that nobody needs is free', 0 === $delete('oidcidentity', [2]) && 0 === $delete('user', [6]));
    $reset();
    ProofUser::$rows[5]['authsource'] = 'oidc';
    $check('so is the delete of a user who has no link', 0 === $delete('user', [6]));
    $only();
    $check('an empty list is free', 0 === $delete('oidcidentity', []) && 0 === $delete('user', []) && 0 === $delete('oidc', []) && [] === ProofOldAuthorization::$locks && [] === FOGBase::$DB->log);
    $check('other classes are free', 0 === $delete('role', [5]) && [] === ProofOldAuthorization::$locks);
    $check('so is a new name for the provider', 0 === $refused(static function () {
        (new OIDC(1))->set('name', 'Other')->save();
    }));
    $only();
    FOGController::$stored[OIDC::class][1]['enabled'] = '0';
    $check('and a provider that was off already', 0 === $refused($disable));

    /*
     * 6. After an unlink, the identity is a new one.
     */
    foreach (['', 'ldap', 'oidc'] as $source) {
        foreach (['', '1'] as $jit) {
            $reset(['jitProvision' => $jit]);
            ProofUser::$rows[5]['authsource'] = $source;
            $id = $link('sub-bob', 5);
            $check("unlinked ('$source', jitProvision '$jit')", 202 === $answer('unlinkidentity', 5, $id));
            $rows = ProofUser::$rows;
            ProofAudit::$rows = FOGBase::$DB->log = [];
            $check("its next sign-in is refused ('$source', jitProvision '$jit')", $login === $callback() && $refusedBecause('the username belongs to FOG user 5', $rows, 5, 'bob'));
        }
    }
    $check('a POST with no answer changes nothing', 400 === $answer('approvelink', 5, 1));

    /*
     * 7. The link class over REST. The body of a create or an edit is set on
     * the object, and the bulk edit asks assertAssignable() first.
     */
    $write = static function ($id, array $values, $how = 'save') {
        $identity = new OIDCIdentity($id);
        foreach ($values as $key => $value) {
            $identity->set($key, $value);
        }
        try {
            if ('batch' === $how) {
                (new \FOG\Plugins\OIDC\Managers\OIDCIdentityManager())->insertBatch(array_keys($values), [array_values($values)]);
            } else {
                $identity->$how();
            }
        } catch (\Exception $e) {
            return $e->getCode();
        }
        return 0;
    };
    $new = ['name' => 'x', 'providerId' => '1', 'subject' => 'S', 'userId' => '6'];
    $eve = static function (array $row) use ($reset) {
        $reset();
        ProofUser::$rows[6] = $row + ProofUser::$rows[6];
    };
    foreach (['save', 'assertAssignable', 'batch'] as $how) {
        foreach (
            [
                'a local account' => [[], 409],
                'an LDAP account' => [['authsource' => 'ldap'], 409],
                'an account of OIDC' => [['authsource' => 'oidc'], 0],
                'an API-only account of OIDC' => [['authsource' => 'oidc', 'apionly' => '1'], 409]
            ] as $label => $case
        ) {
            $eve($case[0]);
            $check("a link to $label, $how", $case[1] === $write(0, $new, $how) && (0 === $case[1] && 'save' === $how ? ['S=6'] : []) === $links());
        }
        $eve(['authsource' => 'oidc']);
        $check("a link to no account, $how", 409 === $write(0, ['userId' => '99'] + $new, $how) && [] === $links());
    }
    // A subject that two accounts have signs in nobody.
    foreach (['save', 'assertAssignable', 'batch'] as $how) {
        $eve(['authsource' => 'oidc']);
        ProofUser::$rows[5]['authsource'] = 'oidc';
        $first = $link('S', 5);
        $check("a subject of another account, $how", 409 === $write(0, $new, $how) && ['S=5'] === $links());
        $check("the same account again, $how", 0 === $write(0, ['userId' => '5'] + $new, $how));
        $eve(['authsource' => 'oidc']);
        $first = $link('S', 5);
        $check("the subject at another provider, $how", 0 === $write(0, ['providerId' => '2'] + $new, $how));
        $eve(['authsource' => 'oidc']);
        $first = $link('S', 5);
        $check("the subject in another case, $how", 0 === $write(0, ['subject' => 's'] + $new, $how));
        $eve(['authsource' => 'oidc']);
        $check("a subject that the column would cut, $how", 409 === $write(0, ['subject' => str_repeat('S', 256)] + $new, $how));
        if ('batch' !== $how) {
            $first = $link('S', 6);
            ProofUser::$rows[5]['authsource'] = 'oidc';
            $second = $link('T', 5);
            $check("an edit to a subject of another account, $how", 409 === $write($second, ['subject' => 'S'], $how));
            $check("the link itself can move, $how", 0 === $write($first, ['userId' => '5'], $how));
        }
    }
    $eve(['authsource' => 'oidc']);
    ProofUser::$rows[5]['authsource'] = 'oidc';
    $batch = static function (array ...$rows) {
        try {
            (new \FOG\Plugins\OIDC\Managers\OIDCIdentityManager())->insertBatch(['name', 'providerId', 'subject', 'userId'], $rows);
        } catch (\Exception $e) {
            return $e->getCode();
        }
        return 0;
    };
    $check('one subject for two accounts in one batch', 409 === $batch(['x', 1, 'S', 5], ['y', '1', 'S', '6']));
    $check('two subjects in one batch', 0 === $batch(['x', 1, 'S', 5], ['y', '1', 's', '6'], ['z', 2, 'S', 6], ['x', 1, 'S', '5']));
    $check('a batch without the subject', 409 === $write(0, ['name' => 'x', 'providerId' => 1, 'userId' => 6], 'batch'));
    // A batch that names a link and not its provider.
    $first = $link('S', 5);
    $second = $link('T', 6);
    $check('a batch gives a stored link the subject of another account', 409 === $write($second, ['id' => $second, 'subject' => 'S', 'userId' => 6], 'batch'));
    $check('a batch gives a stored link a free subject', 0 === $write($second, ['id' => $second, 'subject' => 'U', 'userId' => 6], 'batch'));
    $check('a batch without the account', 409 === $write(0, ['name' => 'x', 'subject' => 'S'], 'batch'));
    foreach (['save', 'assertAssignable'] as $how) {
        $reset();
        $id = $link('one', 5);
        $check("a link to a local account gets another name, $how", 0 === $write($id, ['name' => 'other', 'userId' => '5', 'providerId' => '1', 'subject' => 'one'], $how));
        // The stand-in adds a row, and core changes the row that is there.
        FOGController::$saved = array_slice(FOGController::$saved, 0, $id);
        foreach (['userId' => '6', 'providerId' => '2', 'subject' => 'ONE'] as $key => $value) {
            $check("but not another $key, $how", 409 === $write($id, [$key => $value], $how));
        }
        ProofUser::$rows[6]['authsource'] = 'oidc';
        $check("it can move to an account of OIDC, $how", 0 === $write($id, ['userId' => '6'], $how));
        ProofUser::$rows[5]['authsource'] = 'oidc';
        ProofOldAuthorization::$admins = [];
        $check("a link of OIDC gets another subject, $how", 0 === $write($id, ['subject' => 'two'], $how));
    }
    // A changed link takes a sign-in away, as an unlink does. bob is the only
    // administrator, eve and bob are accounts of OIDC.
    $lone = static function ($admins = [5]) use ($only) {
        $id = $only();
        ProofUser::$rows[6]['authsource'] = 'oidc';
        ProofOldAuthorization::$admins = $admins;
        return $id;
    };
    foreach (['userId' => 6, 'providerId' => 2, 'subject' => 'two'] as $key => $value) {
        foreach (['save', 'assertAssignable'] as $how) {
            $id = $lone();
            $check("the last administrator keeps the $key of the link, $how", 409 === $write($id, [$key => $value], $how) && ['one=5'] === $links() && ($old || ['lock'] === ProofOldAuthorization::$locks));
            $check("another name is free, $how", 0 === $write($id, ['name' => 'x'], $how));
            $id = $lone();
            $link('two', 5);
            $check("a second link lets the $key go, $how", 0 === $write($id, [$key => $value], $how));
        }
        // The bulk edit saves one after the other.
        $id = $lone();
        $second = $link('two', 5);
        $first = $write($id, [$key => $value]);
        // The stand-in adds a row, and core changes the row that is there.
        array_pop(FOGController::$saved);
        $check("both links in one bulk edit of the $key", 0 === $first && 409 === $write($second, [$key => 'subject' === $key ? 'three' : $value]));
    }
    $id = $lone();
    $second = $link('two', 5);
    $first = $write($id, ['subject' => 'one']);
    array_pop(FOGController::$saved);
    $check('a link that a bulk edit leaves as it was still counts', 0 === $first && 0 === $write($second, ['subject' => 'one']));
    $id = $lone();
    $check('an import over the link', 409 === $write(0, ['id' => $id, 'userId' => 6] + $new, 'batch'));
    $link('two', 5);
    $check('an import over one of two', 0 === $write(0, ['id' => $id, 'userId' => 6] + $new, 'batch'));

    // The way back after an unlink, or after the provider was deleted.
    $eve(['authsource' => 'oidc']);
    $check('a repaired link signs in', $login === $callback('sub-eve', 'eve') && 0 === $write(0, ['subject' => 'sub-eve', 'providerId' => 1, 'userId' => 6] + $new) && $home === $callback('sub-eve', 'eve') && [['eve', 'oidc']] === ProofUser::$sessions);

    /*
     * 8. The tab.
     */
    $tabOf = static function () {
        $tabs = [];
        (new \FOG\Plugins\OIDC\Hooks\AddOIDCUserTab())->injectTabData(
            ['obj' => new \FOG\Items\User(5), 'pluginsTabData' => &$tabs]
        );
        if ([] === $tabs) {
            return '';
        }
        ob_start();
        $tabs[0]['generator']();
        return ob_get_clean();
    };
    $reset();
    $callback();
    $check('no identity: no tab, also after a refusal', '' === $tabOf());
    $link('<one>', 5);
    $html = $tabOf();
    $check('an identity shows the tab', false !== strpos($html, '&lt;one&gt;') && false === strpos($html, '<one>'));
    $check('with the issuer', false !== strpos($html, 'https://idp.example'));
    $check('and Unlink, and no other answer', 1 === substr_count($html, 'oidc-link-unlink') && 0 === preg_match('/approve|dismiss"|dismiss-/i', $html));
    $check('the dialog says that the next sign-in is refused', false !== strpos($html, 'FOG refuses the next sign-in of this identity while a FOG account has its username.'));
    $check('and names the way back', false !== strpos($html, 'Return To Local Login'));
    ProofOldAuthorization::$full = false;
    $check('nobody else sees it', '' === $tabOf());

    // An account of OIDC that has no link: the ways out, in both places.
    $reset();
    ProofUser::$rows[5]['authsource'] = 'oidc';
    $callback();
    require $root . '/oidc/src/Pages/OIDCManagement.php';
    $page = (new ReflectionClass(\FOG\Plugins\OIDC\Pages\OIDCManagement::class))->newInstanceWithoutConstructor();
    $page->obj = new OIDC(1);
    $dialog = new ReflectionMethod($page, 'deleteModal');
    $dialog->setAccessible(true);
    $html = $dialog->invoke($page);
    foreach (['the REST API class oidcidentity', 'Return To Local Login', 'delete the account'] as $part) {
        $check("the log names the way out: $part", false !== strpos($GLOBALS['errorLog'][0], $part));
        $check("the delete dialog too: $part", false !== strpos($html, $part));
    }
    $check('the delete dialog keeps the buttons of core', false !== strpos($html, 'id="deleteModal"') && false !== strpos($html, 'id="confirmDeleteModal"') && false !== strpos($html, 'id="closeDeleteModal"'));

    /*
     * 9. The update from release 1.6.42, with a request that waits.
     */
    $names = static function () {
        return preg_grep('/oidcLinkRequest/', FOGBase::$DB->log);
    };
    // The files are new and the database is not.
    $reset(['jitProvision' => '1']);
    FOGBase::$DB->oldTable = true;
    $rows = ProofUser::$rows;
    $check('the person who waited is refused', $login === $callback() && $refusedBecause('a local FOG account', $rows, 5, 'bob'));
    $check('a new person signs in', $home === $callback('sub-new', 'new'));
    $link('one', 5);
    $tabOf();
    foreach (['oidc', 'user', 'oidcidentity'] as $class) {
        $items = [];
        (new \FOG\Plugins\OIDC\Hooks\OIDCDeleteMassItems())->deletemassitems(
            ['classname' => $class, 'itemIDs' => [99], 'removeItems' => &$items]
        );
        $check("a delete of $class does not name the requests", !isset($items['oidclinkrequest']));
    }
    $check('nothing reads or writes the old table', [] === $names() && FOGBase::$DB->oldTable);

    $steps = (new \FOG\Plugins\OIDC\Managers\OIDCManager())->schema();
    $check('no step moved', 13 === count($steps) && array_keys($steps) === range(0, 12));
    // Runs the steps from a count, as core does.
    $update = static function ($applied) use ($steps) {
        foreach (array_slice($steps, $applied) as $step) {
            $result = is_callable($step) ? $step() : FOGBase::$DB->query($step);
            if (is_string($result)) {
                return false;
            }
        }
        return true;
    };
    foreach (['1.6.42' => [11, true], '1.6.41' => [10, false]] as $release => $from) {
        $reset();
        FOGBase::$DB->oldTable = $from[1];
        $link('sub-bob', 5);
        $rows = ProofUser::$rows;
        FOGBase::$DB->log = [];
        $check("the update from $release ends", $update($from[0]));
        $check("and drops the requests and nothing else ($release)", !FOGBase::$DB->oldTable && ['DROP TABLE IF EXISTS `oidcLinkRequest`', $steps[12]] === FOGBase::$DB->log);
        $check("the links and accounts stay ($release)", ['sub-bob=5'] === $links() && $rows === ProofUser::$rows && $home === $callback());
    }

    /*
     * 10. The uninstall, with the old table and without it.
     */
    foreach ([true, false] as $there) {
        $reset();
        FOGBase::$DB->oldTable = $there;
        $rows = ProofUser::$rows;
        (new \FOG\Plugins\OIDC\Managers\OIDCManager())->uninstall();
        $gone = \FOG\Base\FOGManagerController::$uninstalled;
        $check('the uninstall drops the old table', 1 === count($names()) && !FOGBase::$DB->oldTable);
        $check('before the providers that it points at', !in_array('OIDCProviders', FOGBase::$DB->droppedAfter ?? ['OIDCProviders'], true) && 'OIDCProviders' === end($gone));
        $check('and every other table', 6 === count(array_unique($gone)));
        $check('and no account', $rows === ProofUser::$rows);
    }

    /*
     * 11. The records of what the provider gave (fogproject#3646). New (7) has
     * role 5 and user group 8 by hand, and the rest from the provider.
     */
    $given = static function (array $prior, array $gives) use ($reset, $link) {
        $reset();
        $held = ['role' => ['5'], 'usergroup' => ['8']];
        foreach ($prior as list($type, $target)) {
            FOGBase::$DB->grants[] = [7, $type, $target];
            $held[$type][] = $target;
        }
        ProofUser::$rows[7] = ['id' => 7, 'name' => 'new', 'authsource' => 'oidc', 'roles' => $held['role'], 'usergroups' => $held['usergroup']] + ProofUser::$rows[5];
        FOGBase::$DB->gives = $gives;
        $link('sub-new', 7);
    };
    $enters = static function () use ($callback, $home) {
        return $home === $callback('sub-new', 'new', ['groups' => ['staff']]);
    };
    $holds = static function (array $roles, array $groups) {
        $has = [ProofUser::$rows[7]['roles'], ProofUser::$rows[7]['usergroups']];
        array_walk($has, 'sort');
        return [$roles, $groups] === $has;
    };
    $records = static function () {
        $rows = array_map(static function ($row) {
            return array_slice($row, 1);
        }, FOGBase::$DB->grants);
        sort($rows);
        return $rows;
    };
    // The restore of something that the person had from the provider.
    $comesBack = static function ($type, $target) {
        return static function () use ($type, $target) {
            ProofUser::$rows[7]['role' === $type ? 'roles' : 'usergroups'][] = $target;
            FOGBase::$DB->grants[] = [7, $type, $target];
        };
    };
    foreach (['role' => '4', 'usergroup' => '9'] as $type => $target) {
        foreach (['DELETE FROM `oidcUserGrant`', 'INSERT IGNORE INTO `oidcUserGrant`'] as $when) {
            $given([['role', '2']], ['1']);
            FOGBase::$DB->meanwhile = [$when => $comesBack($type, $target)];
            $check("a $type comes back, $when: the sign-in works", $enters() && [] === FOGBase::$DB->meanwhile);
            $check('it is there, with its record', $holds('role' === $type ? ['1', '4', '5'] : ['1', '5'], 'role' === $type ? ['8'] : ['8', '9']) && [['role', '1'], [$type, $target]] === $records());
            $check('the next sign-in takes it away', $enters() && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());
        }
        $given([['role', '2'], ['usergroup', '6']], []);
        FOGBase::$DB->meanwhile = ['DELETE FROM `oidcUserGrant`' => $comesBack($type, $target)];
        $check("a $type comes back, and the provider gives nothing: only the old records go", $enters() && [[$type, $target]] === $records());
        $check('and the next sign-in takes it away too', $enters() && $holds(['5'], ['8']) && [] === $records());
        // Two sign-ins at once, and the provider gave the other one more. It
        // read the account after this one saved it, and the record was there.
        $given([[$type, $target]], []);
        FOGBase::$DB->meanwhile = ['DELETE FROM `oidcUserGrant`' => static function () use ($type, $target) {
            ProofUser::$rows[7]['role' === $type ? 'roles' : 'usergroups'][] = $target;
        }];
        $check(
            "another sign-in gives the $type again: the record stays",
            $enters() && $holds('role' === $type ? ['4', '5'] : ['5'], 'role' === $type ? ['8'] : ['8', '9']) && [[$type, $target]] === $records()
        );
        $check('so the next sign-in takes it away', $enters() && $holds(['5'], ['8']) && [] === $records());
    }
    $given([['role', '1'], ['role', '2'], ['usergroup', '1']], []);
    $check('the provider gives nothing: every record goes', $enters() && $holds(['5'], ['8']) && [] === $records());
    $given([['role', '1'], ['usergroup', '1']], ['1']);
    $check('a role and a user group with one number', $enters() && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());
    $given([['role', '2']], ['1']);
    FOGBase::$DB->meanwhile = ['DELETE FROM `oidcUserGrant`' => static function () {
        FOGBase::$DB->grants = [[7, 'role', '1']];
    }];
    $check('two sign-ins at once take the same role away', $enters() && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());
    foreach ([false, true] as $throws) {
        $how = $throws ? ' (the query throws)' : '';
        ProofDb::$throwOnQueryError = $throws;
        $given([['role', '2'], ['usergroup', '6']], ['1']);
        FOGBase::$DB->grantsFail = 'SELECT';
        $check(
            "the records cannot be read: nothing goes$how",
            $enters() && $holds(['1', '2', '5'], ['6', '8']) && [['role', '1'], ['role', '2'], ['usergroup', '6']] === $records()
            && 1 === count(preg_grep('/recorded grants/', $GLOBALS['errorLog']))
        );
        FOGBase::$DB->grantsFail = 'none';
        $check("and the next sign-in ends them$how", $enters() && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());
        $given([['role', '2']], ['1']);
        FOGBase::$DB->grantsFail = 'DELETE';
        $check("a record cannot be deleted: the new one is there$how", $enters() && [['role', '1'], ['role', '2']] === $records() && 1 === count(preg_grep('/granted targets/', $GLOBALS['errorLog'])));
        $given([['role', '1'], ['role', '2']], ['1']);
        FOGBase::$DB->grantsFail = 'INSERT';
        $check("a record cannot be written: the one from before stays$how", $enters() && [['role', '1']] === $records() && 1 === count(preg_grep('/granted targets/', $GLOBALS['errorLog'])));
    }
    ProofDb::$throwOnQueryError = false;
    $given([['role', '2'], ['usergroup', '6']], ['1']);
    FOGBase::$DB->grantsFail = 'SELECT';
    FOGBase::$DB->failsEmpty = true;
    $check(
        'the read fails and gives no rows: nothing goes',
        $enters() && $holds(['1', '2', '5'], ['6', '8']) && [['role', '1'], ['role', '2'], ['usergroup', '6']] === $records()
        && 1 === count(preg_grep('/recorded grants/', $GLOBALS['errorLog']))
    );

    /*
     * 12. A read that fails and gives no rows is not "none".
     */
    foreach (['oidcGroupRoleAssoc', 'oidcGroupUserGroupAssoc'] as $table) {
        foreach ([false, true] as $throws) {
            ProofDb::$throwOnQueryError = $throws;
            $given([['role', '1'], ['usergroup', '6']], ['1']);
            FOGBase::$DB->unread = "/FROM `$table`/";
            $check(
                "FOG cannot read $table: refused, and nothing goes" . ($throws ? ' (the query throws)' : ''),
                !$enters() && [] === ProofUser::$sessions && $holds(['1', '5'], ['6', '8']) && [['role', '1'], ['usergroup', '6']] === $records()
                && 1 === count(preg_grep('/group mappings/', $GLOBALS['errorLog']))
            );
        }
        ProofDb::$throwOnQueryError = false;
    }
    // The username is the name of bob, and the identity is linked to new.
    foreach (['* FROM `users` WHERE `uName`', '`uId` FROM `users` WHERE `uName`', '* FROM `users` WHERE `uId`'] as $read) {
        foreach (['sub-new', 'sub-other'] as $sub) {
            $given([], []);
            FOGController::$stored[OIDC::class][1]['jitProvision'] = '1';
            FOGBase::$DB->unread = '/^SELECT ' . preg_quote($read, '/') . '/';
            $rows = ProofUser::$rows;
            $check(
                "$sub, FOG cannot read $read: refused, and no new account",
                $login === $callback($sub, 'bob') && $rows === ProofUser::$rows && ['sub-new=7'] === $links() && [] === ProofUser::$sessions
            );
        }
    }
    // Eve has the link, and the provider gives a new username.
    $reset(['jitProvision' => '1']);
    ProofUser::$rows[6]['authsource'] = 'oidc';
    ProofUser::$rows[6]['disabled'] = '1';
    $link('sub-eve', 6);
    FOGBase::$DB->unread = '/^SELECT.*`oidcIdentity`/s';
    $rows = ProofUser::$rows;
    $check(
        'FOG cannot read the links: refused, and no new account',
        $login === $callback('sub-eve', 'eva') && $rows === ProofUser::$rows && ['sub-eve=6'] === $links() && [] === ProofUser::$sessions
    );
    $check('FOG cannot read the links: a second link is refused', '' !== (static function () {
        try {
            OIDCIdentity::assertOneAccount(1, 'sub-eve', 5, 0);
        } catch (Exception $e) {
            return $e->getMessage();
        }
        return '';
    })());
    FOGBase::$DB->unread = '/^SELECT.*`oidcIdentity`/s';
    $check('FOG cannot read the links: the page of the user has no tab', '' === $tabOf() && 1 === count(preg_grep('/Identity Provider Links/', $GLOBALS['errorLog'])));

    // The roles and user groups of the person (fogproject#3711). Core gives an
    // empty list, and FOG 1.6 then deletes what is not in the new one.
    foreach (['roleUserAssoc', 'userGroupMembers'] as $table) {
        foreach (["SELECT `\\w+` FROM", 'SELECT `\w+` AS `id` FROM'] as $read) {
            $given([], ['1']);
            FOGBase::$DB->unread = "/^$read `$table`/";
            $check(
                "FOG cannot read $table, $read: refused, and nothing given by hand goes",
                !$enters() && [] === ProofUser::$sessions && $holds(['5'], ['8']) && 'The database could not be read' === FOGBase::$message
            );
        }
    }
    // Eve is the last administrator, through the provider. Core gives an empty
    // row for a failed read.
    $reset();
    ProofUser::$rows[6]['authsource'] = 'oidc';
    ProofOldAuthorization::$admins = [6];
    $link('sub-eve', 6);
    $provider = (new OIDC(1))->set('enabled', '0');
    FOGController::$stored[OIDC::class] = [];
    FOGBase::$DB->unread = '/`OIDCProviders`/';
    $check('FOG cannot read the provider: it is not disabled', '' !== (static function () use ($provider) {
        try {
            $provider->assertAssignable();
        } catch (Exception $e) {
            return $e->getMessage();
        }
        return '';
    })());
    // Bob has the subject. An import gives it to the link of eve, and does not
    // name the provider.
    $reset();
    ProofUser::$rows[5]['authsource'] = ProofUser::$rows[6]['authsource'] = 'oidc';
    $link('S', 5);
    $second = $link('T', 6);
    $import = static function () use ($second) {
        \FOG\Base\FOGManagerController::$inserted = [];
        try {
            (new \FOG\Plugins\OIDC\Managers\OIDCIdentityManager())->insertBatch(['id', 'subject', 'userId'], [[$second, 'S', 6]]);
        } catch (Exception $e) {
            return [] === \FOG\Base\FOGManagerController::$inserted;
        }
        return false;
    };
    $check('an import of the subject of somebody else is refused', $import());
    FOGController::$stored[OIDCIdentity::class] = [];
    FOGBase::$DB->unread = '/`oiID` = :id$/';
    $check('and when FOG cannot read the stored link', $import());

    /*
     * 13. A sign-in does not take the rights of the last administrator
     * (fogproject#3706). Role 1 and user group 7 make one. Bob (5) is another
     * account.
     */
    $admin = static function (array $prior, array $gives, array $groups = [], array $bob = []) use ($given) {
        $given($prior, $gives);
        FOGBase::$DB->givesGroups = $groups;
        ProofOldAuthorization::$by = ['roles' => ['1'], 'usergroups' => ['7']];
        ProofUser::$rows[5] = $bob + ProofUser::$rows[5];
    };
    // FOG 1.6 has no lock, so there it happens when the transaction starts.
    $meanwhile = static function (callable $run) use ($old) {
        if ($old) {
            FOGBase::$DB->meanwhile = ['START TRANSACTION' => $run];
        } else {
            ProofAuthorization::$onLock = $run;
        }
    };
    $keeps = static function ($what) {
        return ["FOG OIDC: FOG account 7 keeps $what, because no other administrator is left"] === $GLOBALS['errorLog'];
    };
    $state = static function () {
        return [ProofUser::$rows, FOGBase::$DB->grants];
    };
    $admin([['role', '1'], ['role', '3']], ['2']);
    $check('the last administrator signs in', $enters() && [['new', 'oidc']] === ProofUser::$sessions);
    $check('and keeps the role with its record', $holds(['1', '2', '5'], ['8']) && [['role', '1'], ['role', '2']] === $records() && $keeps('role 1'));
    ProofUser::$rows[5]['roles'] = ['1'];
    $GLOBALS['errorLog'] = [];
    $check('with another administrator it goes', $enters() && $holds(['2', '5'], ['8']) && [['role', '2']] === $records() && [] === $GLOBALS['errorLog']);
    foreach (['disabled', 'apionly'] as $flag) {
        $admin([['role', '1']], ['2'], [], ['roles' => ['1'], $flag => '1']);
        $check("the other administrator is $flag", $enters() && $holds(['1', '2', '5'], ['8']) && $keeps('role 1'));
    }
    $admin([['role', '1']], ['2'], ['7']);
    $check(
        'a user group gives the same rights: the role goes',
        $enters() && $holds(['2', '5'], ['7', '8']) && [['role', '2'], ['usergroup', '7']] === $records() && [] === $GLOBALS['errorLog']
    );
    $admin([['usergroup', '7']], ['1']);
    $check(
        'a role gives the same rights: the user group goes',
        $enters() && $holds(['1', '5'], ['8']) && [['role', '1']] === $records() && [] === $GLOBALS['errorLog']
    );
    $admin([['usergroup', '7'], ['usergroup', '9']], ['2']);
    $check(
        'an administrator through a user group only',
        $enters() && $holds(['2', '5'], ['7', '8']) && [['role', '2'], ['usergroup', '7']] === $records() && $keeps('user group 7')
    );
    $admin([['role', '1']], ['2'], [], ['roles' => ['1']]);
    $meanwhile(static function () {
        ProofUser::$rows[5]['roles'] = ['2'];
    });
    $check('two at once: the second one keeps the role', $enters() && $holds(['1', '2', '5'], ['8']) && $keeps('role 1'));
    $admin([['role', '1']], ['2'], [], ['roles' => ['1']]);
    $meanwhile(static function () {
        ProofUser::$rows[7]['roles'][] = '6';
    });
    $check('a role given by hand meanwhile stays', $enters() && $holds(['2', '5', '6'], ['8']) && [['role', '2']] === $records());
    $admin([['role', '1']], ['2'], [], ['roles' => ['1']]);
    $meanwhile(static function () {
        unset(ProofUser::$rows[7]);
    });
    $check('the account is gone meanwhile: refused', !$enters() && !isset(ProofUser::$rows[7]) && [] === ProofUser::$sessions);
    if (!$old) {
        $admin([['role', '1']], ['2'], [], ['roles' => ['1']]);
        $meanwhile(static function () {
            throw new \Exception('busy', 409);
        });
        $start = $state();
        $check('the lock is busy: refused, and nothing changes', !$enters() && $start === $state() && 'busy' === FOGBase::$message && [] === ProofUser::$sessions);
        $admin([['role', '2']], ['1', '2']);
        $check('nothing goes: no lock', $enters() && [] === ProofOldAuthorization::$locks && $holds(['1', '2', '5'], ['8']));
        $admin([['role', '1']], ['2'], [], ['roles' => ['1']]);
        $order = static function () {
            return array_values(array_intersect(FOGBase::$DB->log, ['lock', 'START TRANSACTION', 'COMMIT', 'ROLLBACK', 'unlock']));
        };
        $check(
            'something goes: the lock, until the COMMIT',
            $enters() && ['lock', 'START TRANSACTION', 'COMMIT', 'unlock'] === $order() && $holds(['2', '5'], ['8'])
        );
        $admin([['role', '1']], ['2'], [], ['roles' => ['1']]);
        ProofUser::$saveFails = 2;
        $check('or until the ROLLBACK', !$enters() && ['lock', 'START TRANSACTION', 'ROLLBACK', 'unlock'] === $order());
        $admin([['role', '1']], ['2'], [], ['roles' => ['1']]);
        \FOG\Plugins\OIDC\Util\OIDCDatabase::holdAdminLock();
        $check('a lock that the request has stays', $enters() && 1 === array_sum(array_map(static function ($what) {
            return 'lock' === $what ? 1 : -1;
        }, ProofOldAuthorization::$locks)) && $holds(['2', '5'], ['8']));
    }
    // Nobody but an API-only account is an administrator.
    $admin([['role', '3'], ['usergroup', '9']], ['2'], [], ['roles' => ['1'], 'apionly' => '1']);
    $check('what makes no administrator goes, also when none can use the web interface', $enters() && $holds(['2', '5'], ['8']) && [] === $GLOBALS['errorLog']);
    // Core takes no role from anybody then.
    $admin([['role', '3']], ['2']);
    $start = $state();
    $check(
        'FOG has no administrator at all: core refuses',
        !$enters() && $start === $state() && [] === ProofUser::$sessions && 'core: no administrator would remain' === FOGBase::$message
    );
    foreach (['any', 'interactiveOnly'] as $test) {
        $admin([['role', '3']], ['2'], [], ['roles' => ['1']]);
        ProofOldAuthorization::$unread = $test;
        $start = $state();
        $check(
            "the test for $test cannot be read: refused, and nothing changes",
            !$enters() && $start === $state() && [] === ProofUser::$sessions && 'The database could not be read' === FOGBase::$message
        );
    }
    // A save that takes nothing.
    foreach (['The database could not be read' => new \PDOException('SELECT secret'), 'core says no' => new \Exception('core says no')] as $text => $thrown) {
        $admin([['role', '2']], ['1', '2']);
        ProofUser::$saveThrows = $thrown;
        $check("the save throws, and nothing goes: refused with \"$text\"", !$enters() && [] === ProofUser::$sessions && $text === FOGBase::$message);
    }
    // A save fails: of the grants, and of the API access that goes off first.
    // The current core stores API access itself, and has its own text.
    $lee = ['roles' => ['1']];
    foreach (['nothing goes' => [['1', '2'], '0'], 'the API access goes' => [['1', '2'], '1'], 'also a role goes' => [['1'], '1']] as $label => list($gives, $api)) {
        $admin([['role', '2']], $gives, [], $lee);
        ProofUser::$rows[7]['api'] = $api;
        ProofUser::$saveFails = 1;
        $start = $state();
        $check(
            "the first save fails, $label: refused, and nothing is recorded",
            !$enters() && $start === $state() && [] === ProofUser::$sessions
            && ($api && !$old ? 'The API access of the account could not be stored.' : 'The database could not be read') === FOGBase::$message
        );
        $check('the next sign-in stores all', $enters() && $holds(array_merge($gives, ['5']), ['8']) && '0' === ProofUser::$rows[7]['api']);
    }
    // Each read and each save under the lock fails in turn.
    foreach (['failAfter' => 7, 'saveFails' => 2] as $what => $least) {
        for ($i = 0; $i < 30; $i++) {
            $admin([['role', '1']], ['2'], [], ['roles' => ['1']]);
            $meanwhile(static function () use ($what, $i) {
                if ('saveFails' === $what) {
                    ProofUser::$saveFails = $i + 1;
                } else {
                    FOGBase::$DB->failAfter = $i;
                }
            });
            $start = $state();
            $in = $enters();
            if ($in && $holds(['2', '5'], ['8'])) {
                break;
            }
            $check(
                "$what $i: refused, and nothing changes",
                !$in && $start === $state() && [] === ProofUser::$sessions && 'The database could not be read' === FOGBase::$message
            );
        }
        $check("$what: each one was tried", $i >= $least && $i < 30);
    }

    if (!$old) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
        $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);
    }

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
