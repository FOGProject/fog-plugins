<?php
/**
 * An identity is linked to an existing FOG account only with proof.
 *
 * Runs the real OIDCFlow, OIDCIdentity, OIDCLinkRequest and hooks against
 * stand-ins for core, for the provider and for the database:
 *
 *   - a first sign-in that names an existing account signs nobody in and
 *     links nothing. It asks for the FOG password of that account;
 *   - only the password of that account, in the same session and in time,
 *     links the identity, and it does so once;
 *   - a user with full access can approve the link instead. The approval ends
 *     the credentials of the account, and is refused where it cannot;
 *   - an account that the provider creates never touches one that exists;
 *   - a user with full access can unlink an identity, but nothing takes away
 *     the one that the last administrator signs in with;
 *   - every other sign-in is what it was, also while the new table is
 *     missing;
 *   - FOG 1.6, which has fewer of the core helpers, behaves the same.
 *
 * Usage: php tests/oidc-first-sign-in-needs-proof.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    /** Stand-in for core's base class, with what the flow reads. */
    class FOGBase
    {
        public static $DB;
        public static $FOGUser;
        public static $reqmethod = 'GET';
        public static $EventManager;
        public static $HookManager;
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
    }
    function filter_input($type, $name)
    {
        return $GLOBALS['rawPost'][$name] ?? null;
    }
}

namespace FOG\Plugins\OIDC\Hooks {
    function filter_input($type, $name)
    {
        return $GLOBALS['rawPost'][$name] ?? null;
    }
}

namespace {
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    foreach (
        [
            'Items/OIDC', 'Items/OIDCIdentity', 'Items/OIDCLinkRequest',
            'Items/OIDCUserGrant', 'Util/OIDCDatabase', 'Util/OIDCFlow', 'Hooks/AddOIDCUserTab',
            'Hooks/OIDCDeleteMassItems', 'Managers/OIDCManager',
            'Managers/OIDCLinkRequestManager'
        ] as $file
    ) {
        require $root . "/oidc/src/$file.php";
    }

    use FOG\Base\FOGBase;
    use FOG\Base\FOGController;
    use FOG\Plugins\OIDC\Items\OIDC;
    use FOG\Plugins\OIDC\Items\OIDCIdentity;
    use FOG\Plugins\OIDC\Items\OIDCLinkRequest;
    use FOG\Plugins\OIDC\Util\OIDCFlow;
    use FOG\Router\Route;

    // One process holds one core, so the old one runs in a child.
    $old = 'old-core' === ($argv[1] ?? '');
    define('FOG_CSP_NONCE', 'nonce');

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
        public static $attempts = [];
        public function __construct($id = 0)
        {
            $this->data = self::$rows[(int)$id] ?? [];
        }
        public function load($key = 'id')
        {
            foreach (self::$rows as $row) {
                if (0 === strcasecmp($row[$key], $this->data[$key])) {
                    $this->data = $row;
                }
            }
            return $this;
        }
        public function set($key, $value, $override = false)
        {
            return parent::set($key, $value);
        }
        public function save()
        {
            if ((int)($this->data['id'] ?? 0) < 1) {
                $this->data['id'] = self::insert($this->data, $this->plain);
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
                if (0 === strcasecmp($row['name'], self::cut($data['name']))) {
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
        public function isAPIOnly()
        {
            return '1' === (string)$this->get('apionly');
        }
        public static function generateHash($password, $cost = 11)
        {
            return password_hash($password, PASSWORD_BCRYPT, ['cost' => $cost]);
        }
        public function authenticate($username, $password)
        {
            self::$attempts[] = $username;
            $found = (new self())->set('name', $username)->load('name');
            $right = !$found->isAPIOnly() && $password === $found->get('typed');
            if ($right && isset($GLOBALS['authenticatesAs'])) {
                return new self($GLOBALS['authenticatesAs']);
            }
            return $right ? $found : new self(0);
        }
        public function establishSession($source)
        {
            self::$sessions[] = [$this->get('name'), $source];
            $_SESSION['FOG_USER'] = $this->get('id');
        }
    }
    /** The current core can also insert only. */
    class ProofNewUser extends ProofUser
    {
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

    /** Core's look at the columns: whether the database was updated. */
    class ProofColumns
    {
        public static $exists = 1;
        public static function getColumns($table, $column)
        {
            return 'oidcLinkRequest' === $table && 'olrID' === $column ? self::$exists : 0;
        }
    }
    class_alias('ProofColumns', 'FOG\Db\DatabaseManager');

    /** Core's event and hook managers. */
    class ProofListeners
    {
        public static $heard = [];
        public function notify($event, $data)
        {
            self::$heard[] = ['event', $event, $data['Failure']];
        }
        public function processEvent($event, $data)
        {
            self::$heard[] = ['hook', $event, $data['username']];
        }
    }
    FOGBase::$EventManager = FOGBase::$HookManager = new ProofListeners();

    /** Core's page helpers. */
    class ProofPage
    {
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

    /** Core's CSRF check. */
    class ProofCSRF
    {
        public static function token()
        {
            return $_SESSION['_csrf_token'] = $_SESSION['_csrf_token'] ?? 'csrf';
        }
        public static function validate($given)
        {
            return ($_SESSION['_csrf_token'] ?? null) === $given;
        }
    }
    class_alias('ProofCSRF', 'FOG\Auth\CSRF');

    /** Core's audit log. */
    class ProofAudit
    {
        const LOGIN = 'auth.login';
        public static $rows = [];
        public static $texts = [];
        public static function record(array $row)
        {
            self::$rows[] = $row['type'];
            self::$texts[] = $row['text'];
        }
    }
    class_alias('ProofAudit', 'FOG\Audit\Audit');

    /** Authorization of FOG 1.6. */
    class ProofOldAuthorization
    {
        public static $full = true;
        public static $admins = [];
        public static $locks = [];
        public static function can($perm)
        {
            return '*' === $perm && self::$full;
        }
        public static function localAdminExists($changes = [])
        {
            return self::adminExistsGiven($changes + ['localOnly' => true]);
        }
        public static function adminExistsGiven($changes = [])
        {
            foreach (array_diff(self::$admins, $changes['excludeUsers'] ?? []) as $id) {
                $row = ProofUser::$rows[$id];
                if (!empty($changes['localOnly']) && '' !== ($changes['authSources'][$id] ?? $row['authsource'])) {
                    continue;
                }
                if (!empty($changes['interactiveOnly']) && '1' === $row['apionly']) {
                    continue;
                }
                return true;
            }
            return false;
        }
        public static function assertLocalAdminRemains($changes = [])
        {
            if (self::localAdminExists() && !self::localAdminExists($changes)) {
                throw new \Exception('no local administrator');
            }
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
        public static function lockAdminGuard()
        {
            self::$locks[] = 'lock';
        }
        public static function unlockAdminGuard()
        {
            self::$locks[] = 'unlock';
        }
    }
    class_alias($old ? 'ProofOldAuthorization' : 'ProofAuthorization', 'FOG\Auth\Authorization');

    /** Core's token and OAuth client, which end themselves. */
    class ProofToken
    {
        private $_id;
        public function __construct($id)
        {
            $this->_id = $id;
        }
        public function revoke()
        {
            unset(FOGBase::$DB->tokens[$this->_id]);
        }
    }
    class_alias('ProofToken', 'FOG\Items\APIToken');
    if ($old) {
        // FOG 1.6 has no OAuth clients. The stubs would make up the class.
        array_map('spl_autoload_unregister', spl_autoload_functions());
    } else {
        class ProofClient
        {
            public static $works = true;
            public function __construct($id)
            {
            }
            public function revoke()
            {
                FOGBase::$DB->clients = [];
                return self::$works;
            }
        }
        class_alias('ProofClient', 'FOG\Items\OAuthClient');
    }

    /** The statements of the plugin, over arrays. */
    class ProofDb
    {
        public static $throwOnQueryError = false;
        public $error = false;
        public $errorCode = 0;
        /** The rows that a ROLLBACK puts back. */
        public $before = [];
        private $_inserted = 0;
        public $requests = [];
        public $remembered = [];
        public $tokens = [];
        public $clients = [];
        public $logins = [];
        public $log = [];
        public $keepRemembered = false;
        private $_rows = [];
        public function query($sql, $data = [], $bind = [])
        {
            $this->_rows = [];
            $this->log[] = $sql;
            $has = static function ($part) use ($sql) {
                return false !== strpos($sql, $part);
            };
            if ($has('INSERT INTO `oidcLinkRequest`')) {
                $this->requests[$bind['provider'] . '|' . $bind['subject']] = $bind;
            } elseif ($has('DELETE FROM `oidcLinkRequest`')) {
                unset($this->requests[$bind['provider'] . '|' . $bind['subject']]);
            } elseif ($has('INSERT INTO `users`')) {
                try {
                    $this->_inserted = ProofUser::insert(
                        ['name' => $bind['name'], 'password' => $bind['pass'], 'authsource' => $bind['source']],
                        true
                    );
                } catch (ProofDuplicate $e) {
                    $this->errorCode = 1062;
                    throw new \PDOException('duplicate');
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
            } elseif ($has('FROM `oidcLinkRequest`') && $has('AS `issuer`')) {
                foreach ($this->requests as $request) {
                    if ($request['user'] === $bind['user']) {
                        $this->_rows[] = ['id' => 7, 'provider' => 'Acme', 'issuer' => 'https://idp.example', 'createdTime' => 'now'] + $request;
                    }
                }
            } elseif ('START TRANSACTION' === $sql) {
                $this->before = [ProofUser::$rows, FOGController::$saved];
            } elseif ('ROLLBACK' === $sql) {
                list(ProofUser::$rows, FOGController::$saved) = $this->before;
            } elseif ($has('FROM `auditLog`')) {
                $this->_rows[] = ['total' => count(array_intersect($this->logins, ['', 'password', 'unknown'])) + count($this->remembered)];
            } elseif ($has('SELECT `atID`')) {
                foreach (array_keys($this->tokens) as $id) {
                    $this->_rows[] = ['atID' => $id];
                }
            } elseif ($has('SELECT `ocID`')) {
                foreach (array_keys($this->clients) as $id) {
                    $this->_rows[] = ['ocID' => $id];
                }
            } elseif ($has('DELETE FROM `userAuths`') && !$this->keepRemembered) {
                $this->remembered = [];
            } elseif ($has('FROM `apiTokens`')) {
                $this->_rows[] = ['total' => count($this->tokens) + count($this->remembered)];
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
            $this->query('START TRANSACTION');
            try {
                $work();
            } catch (\Throwable $e) {
                $this->query('ROLLBACK');
                throw $e;
            }
            $this->query('COMMIT');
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
    $page = '/fog/ext/oidc/link';
    FOGController::$settings = ['FOG_WEB_ROOT' => 'fog', 'FOG_WEB_HOST' => 'fog.example'];

    // Starts every case from the same server: bob (5) and eve (6) have FOG
    // passwords, and one provider is enabled.
    $reset = static function (array $provider = []) use ($old) {
        FOGController::$saved = [];
        FOGController::$stored = [
            OIDC::class => [
                1 => $provider + [
                    'id' => 1, 'name' => 'Acme', 'issuer' => 'https://idp.example',
                    'clientId' => 'fog', 'userClaim' => 'preferred_username',
                    'groupClaim' => 'groups', 'enabled' => '1', 'allowapi' => '0'
                ]
            ],
            OIDCLinkRequest::class => [
                7 => ['id' => 7, 'providerId' => 1, 'subject' => 'sub-bob', 'name' => 'bob', 'userId' => 5]
            ]
        ];
        $account = ['authsource' => '', 'apionly' => '0', 'api' => '0', 'display' => '', 'roles' => [], 'usergroups' => []];
        ProofUser::$rows = [
            5 => ['id' => 5, 'name' => 'bob', 'typed' => ' bobs pass ', 'password' => '$2y$11$bob', 'token' => 'old'] + $account,
            6 => ['id' => 6, 'name' => 'eve', 'typed' => 'eves pass', 'password' => '$2y$11$eve', 'token' => 'old'] + $account
        ];
        ProofUser::$sessions = ProofUser::$attempts = ProofAudit::$rows = ProofAudit::$texts = [];
        ProofUser::$before = null;
        ProofListeners::$heard = ProofSites::$joined = $GLOBALS['regenerated'] = [];
        ProofColumns::$exists = 1;
        ProofOldAuthorization::$full = true;
        ProofOldAuthorization::$admins = [5, 6];
        ProofOldAuthorization::$locks = [];
        FOGBase::$DB = FOGController::$DB = $old ? new ProofDb() : new ProofNewDb();
        FOGBase::$FOGUser = FOGController::$FOGUser = new \FOG\Items\User(6);
        FOGController::$destroyed = [];
        $held = new ReflectionProperty(\FOG\Plugins\OIDC\Util\OIDCDatabase::class, '_held');
        $held->setAccessible(true);
        $held->setValue(null, false);
        FOGBase::$message = '';
        $_SESSION = [];
        unset($GLOBALS['authenticatesAs']);
    };
    // Runs one request and returns where it sends the browser.
    $go = static function ($method, ?array $post = null) {
        FOGBase::$reqmethod = null === $post ? 'GET' : 'POST';
        $GLOBALS['rawPost'] = $post ?? [];
        $_POST = array_map('trim', $post ?? []);
        $level = ob_get_level();
        try {
            OIDCFlow::$method();
        } catch (\FOG\Plugins\OIDC\Util\Sent $e) {
            while (ob_get_level() < $level) {
                ob_start();
            }
            return $e->getMessage();
        }
        return 'nothing';
    };
    // Comes back from the provider as a subject with a username.
    $callback = static function ($sub = 'sub-bob', $name = 'bob') use ($go) {
        \Firebase\JWT\JWT::$claims = [
            'iss' => 'https://idp.example', 'aud' => 'fog', 'nonce' => 'n',
            'sub' => $sub, 'preferred_username' => $name, 'email' => 'private@example'
        ];
        $_SESSION[OIDCFlow::SESSION_KEY] = [
            'provider' => 1, 'state' => 's', 'nonce' => 'n', 'verifier' => 'v', 'created' => time()
        ];
        Route::$query = ['state' => 's', 'code' => 'c'];
        return $go('callback');
    };
    $post = static function ($password, array $more = []) use ($go) {
        return $go('link', $more + ['_csrf' => \FOG\Auth\CSRF::token(), 'password' => $password]);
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
    $untouched = static function () use ($links) {
        return [] === $links() && [] === ProofUser::$sessions && !isset($_SESSION['FOG_USER']);
    };

    if ('page' === ($argv[1] ?? '')) {
        // The page ends the process, so the parent reads it from a child.
        $reset(['name' => '<Acme>']);
        $callback();
        $go('link');
        exit(1);
    }

    /*
     * 1. The first sign-in asks, and does nothing else.
     */
    $reset();
    $check('an existing name goes to the password page', $page === $callback());
    $check('and signs nobody in', $untouched());
    $request = FOGBase::$DB->requests['1|sub-bob'] ?? [];
    $check('and records one request', 5 === ($request['user'] ?? 0) && 'bob' === $request['name']);
    $check('and keeps only the claims it needs', !isset($_SESSION[OIDCFlow::LINK_KEY]['claims']['email']));
    $callback();
    $check('a repeat keeps one request', 1 === count(FOGBase::$DB->requests));

    /*
     * 2. The password step.
     */
    $check('a wrong password asks again', $page === $post('wrong') && $untouched());
    $check(
        'and tells the listeners, as core does',
        [['event', 'LoginFail', 'bob'], ['hook', 'LoginFail', 'bob']] === ProofListeners::$heard
    );
    $check('and says so', '' !== $_SESSION[OIDCFlow::LINK_KEY]['error']);
    $check('the password of a different account is wrong', $page === $post('eves pass') && $untouched());
    $check('only the named account is tried', ['bob', 'bob'] === ProofUser::$attempts);
    $GLOBALS['authenticatesAs'] = 6;
    $check('a password that core gives to a different account is wrong', $page === $post(' bobs pass ') && $untouched());
    unset($GLOBALS['authenticatesAs']);
    $check('a POST without the CSRF token does not try the password', $page === $post(' bobs pass ', ['_csrf' => 'x']) && $untouched());

    $check('the right password signs in', $home === $post(' bobs pass '));
    $check('with a link', ['sub-bob=5'] === $links());
    $check('as the account, with the source of this plugin', [['bob', 'oidc']] === ProofUser::$sessions);
    $check('the request is gone', [] === FOGBase::$DB->requests);
    $check('the link is audited', ['oidc.link.proved'] === ProofAudit::$rows);
    $check('with the claimed name', ['{"provider":"Acme","name":"bob","subject":"sub-bob"}'] === ProofAudit::$texts);
    $check('the session id is new, once, before the session is made', [[true, []]] === $GLOBALS['regenerated']);
    $check('the proof is used up', !isset($_SESSION[OIDCFlow::LINK_KEY]));
    $check('a replay of the POST is refused', $login === $post(' bobs pass ') && 1 === count(ProofUser::$sessions));

    $check('the next sign-in needs no password', $home === $callback() && ['sub-bob=5'] === $links());
    $check('a linked identity that names a different account is refused', $login === $callback('sub-bob', 'eve') && 2 === count(ProofUser::$sessions));

    $reset();
    $check('no pending sign-in is refused', $login === $post(' bobs pass ') && $untouched());
    $check('also for a GET', $login === $go('link'));
    $callback();
    $_SESSION[OIDCFlow::LINK_KEY]['created'] -= OIDCFlow::FLOW_TTL + 1;
    $check('an expired one too', $login === $post(' bobs pass ') && $untouched());
    $check('and it is gone', !isset($_SESSION[OIDCFlow::LINK_KEY]));

    $reset();
    $callback();
    ProofUser::$rows[5]['name'] = 'robert';
    $check('an account with a new name is refused', $login === $post(' bobs pass ') && $untouched());
    $reset();
    $callback();
    ProofUser::$rows[5]['name'] = 'robert';
    ProofUser::$rows[6]['name'] = 'bob';
    $check('an account that took the name is refused', $login === $post('eves pass') && $untouched());

    $reset();
    $callback();
    FOGController::$stored[OIDC::class][1]['enabled'] = '';
    $check('a provider that was disabled is refused', $login === $post(' bobs pass ') && $untouched());
    $reset();
    $callback();
    FOGController::$stored[OIDC::class][1]['issuer'] = 'https://other.example';
    $check('a provider with a different issuer is refused', $login === $post(' bobs pass ') && $untouched());

    $reset();
    $callback();
    $check('Cancel goes to the FOG login page', $login === $post('', ['cancel' => '1']) && $untouched());
    $check('and ends the sign-in', $login === $post(' bobs pass ') && $untouched());

    $reset();
    ProofUser::$rows[5]['apionly'] = '1';
    $check('an API-only account is refused at once', $login === $callback() && $untouched());
    $check('with no request', [] === FOGBase::$DB->requests);

    $reset(['singleLogout' => '1']);
    $callback();
    $post(' bobs pass ');
    $check('single logout has what it needs', 'signed-token' === ($_SESSION[OIDCFlow::LOGOUT_KEY]['idToken'] ?? ''));

    /*
     * 3. No account has the name.
     */
    $reset();
    $check('an unknown name is refused', $login === $callback('sub-new', 'new') && $untouched());
    $reset(['jitProvision' => '1']);
    $check('or provisioned', $home === $callback('sub-new', 'new') && [['new', 'oidc']] === ProofUser::$sessions);
    $check('with a link', 1 === count($links()));
    $check('jitProvision does not link an existing name', $page === $callback() && 1 === count($links()));

    // Another request takes the name after the lookup and before the insert.
    $reset(['jitProvision' => '1']);
    ProofUser::$before = static function () {
        ProofUser::$rows[8] = ['name' => 'New', 'password' => 'theirs', 'id' => 8] + ProofUser::$rows[5];
        // The other request committed it.
        FOGBase::$DB->before[0] = ProofUser::$rows;
    };
    $check('a name that was taken meanwhile is refused', $login === $callback('sub-new', 'new') && $untouched());
    $check('with a reason', false !== strpos(FOGBase::$message, 'please start again'));
    $check('and that account is unchanged', 'theirs' === ProofUser::$rows[8]['password'] && '' === ProofUser::$rows[8]['authsource'] && 3 === count(ProofUser::$rows));

    $long = str_repeat('n', 255);
    foreach (
        [
            'a 4-byte character' => "bob\u{1F600}",
            'a name longer than the column' => $long . 'x'
        ] as $label => $claimed
    ) {
        $reset(['jitProvision' => '1']);
        ProofUser::$rows[5]['name'] = false === strpos($claimed, 'n') ? 'bob' : $long;
        $before = ProofUser::$rows;
        $check("$label is refused", $login === $callback('sub-new', $claimed) && $untouched() && $before === ProofUser::$rows);
        $check("$label: with a reason", false !== strpos(FOGBase::$message, 'cannot store'));
    }
    foreach ([' new', 'new '] as $claimed) {
        $reset(['jitProvision' => '1']);
        $check('a name with an outer space is provisioned without it', $home === $callback('sub-new', $claimed) && 'new' === end(ProofUser::$rows)['name'] && 1 === count($links()));
    }
    $reset(['jitProvision' => '1']);
    $check('a name that fills the column is provisioned', $home === $callback('sub-new', $long));
    $check('and joins the catch-all site', !$old || 1 === count(ProofSites::$joined));
    $check('and is an account of this plugin', 'oidc' === end(ProofUser::$rows)['authsource']);

    // The database stores a different name, for a reason nobody foresaw.
    $reset(['jitProvision' => '1']);
    $GLOBALS['storesAs'] = 'other';
    $check('a different stored name is refused', $login === $callback('sub-new', 'new') && $untouched() && 2 === count(ProofUser::$rows));
    unset($GLOBALS['storesAs']);

    /*
     * 3b. A subject is compared by byte.
     */
    $reset();
    $callback();
    $post(' bobs pass ');
    $check('a subject that differs in case is a different identity', $page === $callback('SUB-BOB', 'bob') && 1 === count(ProofUser::$sessions));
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

    /*
     * 4. The approval, through the hook that the user page calls.
     */
    global $node, $tab;
    $node = 'user';
    $tab = 'user-oidclinkrequest';
    $answer = static function ($what, $userId = 5, $id = 7) {
        $code = 202;
        $msg = '';
        $GLOBALS['rawPost'] = ['linkid' => $id];
        $_POST = ['linkid' => $id, $what => 1];
        (new \FOG\Plugins\OIDC\Hooks\AddOIDCUserTab())->editSuccess(
            ['User' => new \FOG\Items\User($userId), 'code' => &$code, 'msg' => &$msg]
        );
        return $code;
    };
    // FOG\Router\HTTPResponseCodes is core's; the hook reads two of them.
    class ProofCodes
    {
        const HTTP_BAD_REQUEST = 400;
        const HTTP_FORBIDDEN = 403;
    }
    class_alias('ProofCodes', 'FOG\Router\HTTPResponseCodes');
    $unchanged = static function () use ($links) {
        return [] === $links() && '$2y$11$bob' === ProofUser::$rows[5]['password'] && 'old' === ProofUser::$rows[5]['token'];
    };

    $reset();
    $callback();
    FOGBase::$DB->tokens = [1 => 1, 2 => 1];
    FOGBase::$DB->clients = [1 => 1];
    $check('full access approves', 202 === $answer('approvelink'));
    $check('the identity is linked', ['sub-bob=5'] === $links());
    $check('the password is replaced', !in_array(ProofUser::$rows[5]['password'], ['', '$2y$11$bob'], true));
    $check('the account is one of this plugin now', 'oidc' === ProofUser::$rows[5]['authsource']);
    $check('the token is replaced', !in_array(ProofUser::$rows[5]['token'], ['', 'old'], true));
    $check('the API tokens are gone', [] === FOGBase::$DB->tokens);
    $check('the OAuth clients are gone', $old || [] === FOGBase::$DB->clients);
    $check('the request is gone', [] === FOGBase::$DB->requests);
    $check('it ran in one transaction', in_array('COMMIT', FOGBase::$DB->log, true) && !in_array('ROLLBACK', FOGBase::$DB->log, true));
    $check('it is audited', ['oidc.link.approved'] === ProofAudit::$rows);
    $check('with the claimed name', false !== strpos(ProofAudit::$texts[0], '"name":"bob"'));
    $check('the guard is unlocked again', $old || ['lock', 'unlock'] === ProofOldAuthorization::$locks);
    $check('the next sign-in goes through', $home === $callback() && [['bob', 'oidc']] === ProofUser::$sessions);

    $reset();
    $callback();
    ProofOldAuthorization::$full = false;
    $check('anyone else is refused', 403 === $answer('approvelink') && $unchanged());
    $check('also for a dismissal', 403 === $answer('dismisslink') && 1 === count(FOGBase::$DB->requests));
    $code = 0;
    try {
        (new OIDCLinkRequest(7))->approve();
    } catch (\Exception $e) {
        $code = $e->getCode();
    }
    $check('the model refuses too', 403 === $code && $unchanged());
    ProofOldAuthorization::$full = true;
    $check('the page of a different account cannot answer', 400 === $answer('approvelink', 6) && $unchanged());
    $check('a POST with no answer changes nothing', 400 === $answer('other') && $unchanged());
    $check('a dismissal deletes the request', 202 === $answer('dismisslink') && [] === FOGBase::$DB->requests && $unchanged());

    foreach (['password', 'unknown', ''] as $source) {
        $reset();
        FOGBase::$DB->logins = [$source];
        $check("refused after a sign-in with the source '$source'", 400 === $answer('approvelink') && $unchanged());
    }
    $reset();
    FOGBase::$DB->remembered = [1];
    $check('refused after a remembered sign-in', 400 === $answer('approvelink') && $unchanged());
    $reset();
    FOGBase::$DB->logins = ['oidc'];
    $check('a sign-in from a provider does not refuse it', 202 === $answer('approvelink'));

    $reset();
    ProofUser::$rows[5]['authsource'] = 'ldap';
    FOGBase::$DB->logins = ['password'];
    FOGBase::$DB->remembered = [1];
    $check('an account of a directory is approved', 202 === $answer('approvelink') && ['sub-bob=5'] === $links());
    $check('and keeps its stored password', '$2y$11$bob' === ProofUser::$rows[5]['password']);
    $check('and its source', 'ldap' === ProofUser::$rows[5]['authsource']);
    $check('and loses its remembered sign-ins', [] === FOGBase::$DB->remembered);

    $reset();
    ProofOldAuthorization::$admins = [5];
    $check('the last local administrator is refused', 400 === $answer('approvelink') && $unchanged());
    $reset();
    ProofOldAuthorization::$admins = [5, 6];
    ProofUser::$rows[6]['authsource'] = 'oidc';
    $check('an administrator that was approved before does not count', 400 === $answer('approvelink') && $unchanged());
    $reset();
    ProofUser::$rows[6]['apionly'] = '1';
    $check('an API-only administrator does not count', 400 === $answer('approvelink') && $unchanged());
    $reset();
    ProofOldAuthorization::$admins = [6];
    ProofUser::$rows[6]['apionly'] = '1';
    $check('nor does it block an account that is no administrator', 202 === $answer('approvelink'));

    $reset();
    ProofUser::$rows[5]['name'] = 'robert';
    $check('an account with a new name is refused', 400 === $answer('approvelink') && [] === $links());
    $reset();
    ProofUser::$rows[5]['apionly'] = '1';
    $check('an API-only account is refused', 400 === $answer('approvelink') && $unchanged());

    $reset();
    ProofUser::$rows[5]['authsource'] = 'ldap';
    FOGBase::$DB->remembered = [1];
    FOGBase::$DB->keepRemembered = true;
    $check('a credential that stays rolls the approval back', 400 === $answer('approvelink') && in_array('ROLLBACK', FOGBase::$DB->log, true));

    /*
     * 4b. Unlinking, from the same tab.
     */
    $link = static function ($subject, $userId) {
        OIDCIdentity::link(1, $subject, 'name-' . $subject, $userId);
        $id = count(FOGController::$saved);
        FOGController::$stored[OIDCIdentity::class][$id] = ['id' => $id] + FOGController::$saved[$id - 1][1];
        return $id;
    };
    $reset();
    $id = $link('one', 5);
    $check('full access unlinks', 202 === $answer('unlinkidentity', 5, $id) && [] === $links());
    $check('it is audited', ['oidc.link.removed'] === ProofAudit::$rows && false !== strpos(ProofAudit::$texts[0], '"name":"name-one","subject":"one"'));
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
     * 4c. The tab.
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
    $check('no request and no identity: no tab', '' === $tabOf());
    $link('<one>', 5);
    $html = $tabOf();
    $check('an identity shows the tab', false !== strpos($html, '&lt;one&gt;') && false === strpos($html, 'oidc-link-approve'));
    $check('with the issuer', false !== strpos($html, 'https://idp.example'));
    $check('and Unlink', 1 === substr_count($html, 'oidc-link-unlink'));
    $callback();
    $html = $tabOf();
    $check('a request shows in the same tab', false !== strpos($html, 'oidc-link-approve') && false !== strpos($html, 'oidc-link-unlink'));
    $check('the dialog counts the other identities', false !== strpos($html, 'sign in to this account: 1.'));
    $reset();
    $callback();
    $check('and does not count to 0', false === strpos($tabOf(), 'Other identities'));
    $html = $tabOf();
    $check('and names the way back', false !== strpos($html, 'Return To Local Login'));
    ProofOldAuthorization::$full = false;
    $check('nobody else sees it', '' === $tabOf());

    /*
     * 4d. The files are new and the database is not.
     */
    $reset(['jitProvision' => '1']);
    ProofColumns::$exists = 0;
    $check('the user page has no requests', '' === $tabOf());
    $link('one', 5);
    $check('and still shows the identities', '' !== $tabOf());
    $check('a new account is provisioned', $home === $callback('sub-new', 'new'));
    $touched = array_filter(
        FOGBase::$DB->log,
        static function ($sql) {
            return false !== strpos($sql, 'oidcLinkRequest');
        }
    );
    $check('nothing reads or writes the missing table', [] === $touched);

    // The last schema step creates the table. Core repeats a step that
    // returns a text.
    $steps = (new \FOG\Plugins\OIDC\Managers\OIDCManager())->schema();
    $step = end($steps);
    $check('a created table ends the step', !is_string($step()));
    \FOG\Items\Schema::$error = 'refused';
    $check('a failure does not', 'refused' === $step());
    \FOG\Items\Schema::$error = null;

    /*
     * 5. Requests go with what they point at.
     */
    $removed = static function ($class) {
        $items = [];
        (new \FOG\Plugins\OIDC\Hooks\OIDCDeleteMassItems())->deletemassitems(
            ['classname' => $class, 'itemIDs' => [3], 'removeItems' => &$items]
        );
        return $items['oidclinkrequest'] ?? null;
    };
    $reset();
    $check('with the provider', ['providerId' => [3]] === $removed('oidc'));
    $check('with the user', ['userId' => [3]] === $removed('user'));
    $removed('oidcidentity');
    $sql = (string)end(FOGBase::$DB->log);
    $check('with the identity', false !== strpos($sql, 'DELETE `oidcLinkRequest`') && false !== strpos($sql, 'IN (3)'));

    ProofColumns::$exists = 0;
    FOGBase::$DB->log = [];
    $check('a missing table is left out of a delete', null === $removed('oidc') && null === $removed('user'));
    $removed('oidcidentity');
    $check('also for an identity', [] === preg_grep('/oidcLinkRequest/', FOGBase::$DB->log));

    /*
     * 6. The page.
     */
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' page 2>&1', $html, $status);
    $html = implode("\n", $html);
    $check('the page is sent', 0 === $status);
    $check('it names the account', false !== strpos($html, 'value="bob"'));
    $check('it has one password field', 1 === substr_count($html, 'type="password"'));
    $check('it carries the CSRF token', false !== strpos($html, 'name="_csrf" value="csrf"'));
    $check('it says what to do without a password', false !== strpos($html, 'No FOG password?'));
    $check('it escapes the provider name', false !== strpos($html, '&lt;Acme&gt;'));
    $check('it shows the subject', false !== strpos($html, 'Provider subject: sub-bob'));

    if (!$old) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
        $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);
    }

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
