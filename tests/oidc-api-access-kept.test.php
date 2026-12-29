<?php
/**
 * API access that an administrator turned off stays off after an OIDC sign-in.
 *
 * "Allow API" of the provider is the upper limit and the start value. Core
 * remembers in apiOffBy when a sign-in turned API access off, and only that
 * off comes on again (fog-plugins#105).
 *
 * Runs whole sign-ins through the real OIDCFlow against stand-ins for core, the
 * provider and the database:
 *
 *   - each case of the design that a provider can cause, on a FOG that has the
 *     record. A provider that gives no answer signs nobody in, so its answer is
 *     always sure;
 *   - the same cases on a FOG without it: the setting of the provider wins at
 *     each sign-in, as before;
 *   - a failure refuses the sign-in, and never turns API access on;
 *   - what an administrator reads who turns API access on above the limit.
 *
 * Usage: php tests/oidc-api-access-kept.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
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
    class FOGPage
    {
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
                'issuer' => $issuer, 'authorization_endpoint' => "$issuer/auth", 'token_endpoint' => "$issuer/token",
                'jwks_uri' => "$issuer/keys", 'id_token' => 'signed-token'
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

namespace FOG\Audit {
    class Audit
    {
        const DENIED = 'denied';
        public static function record(array $row)
        {
        }
    }
}

namespace FOG\Auth {
    class Authorization
    {
        /** The permissions that the caller lacks. */
        public static $lacks = [];
        public static function can($permission)
        {
            return !in_array($permission, self::$lacks, true);
        }
        public static function adminExistsGiven($changes = [])
        {
            return true;
        }
        public static function lockAdminGuard()
        {
        }
        public static function unlockAdminGuard()
        {
        }
        public static function resetCache()
        {
        }
    }
    class SiteScope
    {
        public static function sitesInUse()
        {
            return false;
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
    }
    function error_log($line)
    {
        $GLOBALS['errorLog'][] = $line;
    }
}

namespace FOG\Plugins\OIDC\Hooks {
    function error_log($line)
    {
        $GLOBALS['errorLog'][] = $line;
    }
}

namespace {
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/tests/stubs/api-off-by.php';
    foreach (
        [
            'Items/OIDC', 'Items/OIDCIdentity', 'Items/OIDCUserGrant', 'Util/OIDCDatabase',
            'Util/OIDCFlow', 'Hooks/AddOIDCUserTab', 'Pages/OIDCManagement'
        ] as $file
    ) {
        require $root . "/oidc/src/$file.php";
    }

    use FOG\Auth\Authorization;
    use FOG\Base\FOGBase;
    use FOG\Base\FOGController;
    use FOG\Plugins\OIDC\Hooks\AddOIDCUserTab;
    use FOG\Plugins\OIDC\Items\OIDC;
    use FOG\Plugins\OIDC\Items\OIDCIdentity;
    use FOG\Plugins\OIDC\Pages\OIDCManagement;
    use FOG\Plugins\OIDC\Util\OIDCFlow;

    // Whether this core knows who turned API access off.
    $knows = !isset($argv[1]);

    /** Core's User over an array of rows. */
    class KeptUser extends FOGController
    {
        public static $rows = [];
        /** The number of the save that fails. */
        public static $saveFails = 0;
        public static $signedIn = [];
        public function __construct($id = 0)
        {
            $this->data = self::$rows[(int)$id] ?? [];
        }
        public function load($key = 'id')
        {
            foreach (self::$rows as $row) {
                if ($row[$key] === $this->data[$key]) {
                    $this->data = $row;
                }
            }
            return $this;
        }
        public function isAPIOnly()
        {
            return false;
        }
        public function plainInsert($on = true)
        {
            return $this;
        }
        public function save()
        {
            if (0 === --self::$saveFails) {
                return false;
            }
            $this->data += ['id' => 1 + max(array_merge([6], array_keys(self::$rows)))];
            self::$rows[$this->data['id']] = $this->data;
            return true;
        }
        public function establishSession($source)
        {
            self::$signedIn[] = $this->get('id');
        }
    }
    /** FOG 1.9 remembers who turned API access off. */
    class KeptApiUser extends KeptUser
    {
        use ApiOffBy;
        const SIGN_IN_KEEPS_API_OFF = true;
        protected static function apiUnread($sql)
        {
            return false;
        }
    }
    class_alias($knows ? 'KeptApiUser' : 'KeptUser', 'FOG\Items\User');

    /** The statements of the plugin, over arrays. */
    class KeptDb
    {
        public static $throwOnQueryError = false;
        public $error = false;
        public $errorCode = 0;
        /** The roles that the groups of the claim give, and the recorded ones. */
        public $gives = [];
        public $grants = [];
        /** A query that matches this expression fails. */
        public $unread = '';
        private $_rows = [];
        private $_before = [];
        public function query($sql, $data = [], $bind = [])
        {
            $this->_rows = [];
            $this->error = false;
            $has = static function ($part) use ($sql) {
                return false !== strpos($sql, $part);
            };
            $providers = FOGController::$stored[OIDC::class];
            if ('' !== $this->unread && preg_match($this->unread, $sql)) {
                $this->error = 'gone away';
            } elseif ($has('`oiSubject` = :subject')) {
                foreach ($this->_links() as $one) {
                    if ($one['providerId'] === $bind['provider'] && $one['subject'] === $bind['subject']) {
                        $this->_rows[] = ['oiUserID' => $one['userId'], 'oiSubject' => $one['subject']];
                    }
                }
            } elseif (0 === strpos($sql, 'SELECT DISTINCT `opID` AS `id`, `opName` AS `name`, `opAllowAPI` AS `allowapi` FROM `oidcIdentity`')) {
                foreach ($providers as $id => $row) {
                    if ((!$has("AND `opEnabled` = '1'") || '1' === $row['enabled']) && in_array([$id, $bind['user']], array_map(static function ($one) {
                        return [$one['providerId'], $one['userId']];
                    }, $this->_links()), true)) {
                        $this->_rows[] = ['id' => $id, 'name' => $row['name'], 'allowapi' => $row['allowapi']];
                    }
                }
            } elseif ($has('`opEnabled` AS `enabled`')) {
                $this->_rows[] = ['enabled' => $providers[$bind['id']]['enabled']];
            } elseif ($has('FROM `oidcGroupRoleAssoc`')) {
                foreach ($this->gives as $role) {
                    $this->_rows[] = ['target' => $role];
                }
            } elseif ($has('FROM `roleUserAssoc`') && 0 === strpos($sql, 'SELECT')) {
                foreach (KeptUser::$rows[$bind['user']]['roles'] ?? [] as $id) {
                    $this->_rows[] = ['id' => $id];
                }
            } elseif (0 === strpos($sql, 'SELECT `ougTargetType`')) {
                foreach ($this->grants as $row) {
                    $this->_rows[] = ['ougTargetType' => $row[0], 'ougTargetID' => $row[1]];
                }
            } elseif (0 === strpos($sql, 'INSERT IGNORE INTO `oidcUserGrant`')) {
                $this->grants[] = [$bind['type'], (string)$bind['target']];
            } elseif (0 === strpos($sql, 'DELETE FROM `oidcUserGrant`')) {
                $this->grants = array_values(array_filter($this->grants, static function ($row) use ($bind) {
                    return $row[1] !== (string)($bind['target'] ?? $row[1]);
                }));
            } elseif ($has('FOR UPDATE')) {
                $this->_rows[] = ['uId' => $bind['id']];
            } elseif ($has('SELECT `uName`')) {
                $this->_rows[] = ['name' => KeptUser::$rows[$bind['id']]['name']];
            }
            return $this;
        }
        private function _links()
        {
            return array_column(array_filter(FOGController::$saved, static function ($saved) {
                return OIDCIdentity::class === $saved[0];
            }), 1);
        }
        public function transaction(callable $work)
        {
            $before = [KeptUser::$rows, FOGController::$saved, $this->grants];
            try {
                $work();
            } catch (\Throwable $e) {
                list(KeptUser::$rows, FOGController::$saved, $this->grants) = $before;
                throw $e;
            }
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
    class_alias('KeptDb', 'FOG\Db\PDODB');

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };

    // bob (7) with a link to provider 1. $api is null for no account.
    $given = static function ($allowed, $api, $offBy, $source = 'oidc') {
        FOGController::$settings = ['FOG_WEB_ROOT' => 'fog', 'FOG_WEB_HOST' => 'fog.example'];
        $provider = [
            'id' => 1, 'name' => 'Acme', 'issuer' => 'https://idp.example', 'clientId' => 'fog', 'userClaim' => 'preferred_username',
            'groupClaim' => 'groups', 'enabled' => '1', 'jitProvision' => '1', 'allowapi' => $allowed
        ];
        FOGController::$stored = [OIDC::class => [1 => $provider]];
        FOGController::$saved = $GLOBALS['errorLog'] = $GLOBALS['apiAsked'] = [];
        FOGBase::$DB = FOGController::$DB = \FOG\Base\Hook::$DB = new KeptDb();
        KeptUser::$rows = [];
        KeptUser::$saveFails = 0;
        $GLOBALS['apiFails'] = false;
        if (null !== $api) {
            KeptUser::$rows[7] = [
                'id' => 7, 'name' => 'bob', 'display' => 'Bob', 'authsource' => $source, 'api' => $api, 'apiOffBy' => $offBy,
                'roles' => ['5'], 'usergroups' => []
            ];
            FOGController::$saved[] = [OIDCIdentity::class, ['providerId' => 1, 'subject' => 'sub-bob', 'userId' => 7]];
        }
    };
    $allow = static function ($allowed) {
        FOGController::$stored[OIDC::class][1]['allowapi'] = $allowed;
    };
    // Signs bob in, and gives the id of the account or 0.
    $enter = static function () {
        \Firebase\JWT\JWT::$claims = [
            'iss' => 'https://idp.example', 'aud' => 'fog', 'nonce' => 'n', 'sub' => 'sub-bob',
            'preferred_username' => 'bob', 'name' => 'Bob', 'groups' => ['staff']
        ];
        $_SESSION = [OIDCFlow::SESSION_KEY => [
            'provider' => 1, 'state' => 's', 'nonce' => 'n', 'verifier' => 'v', 'created' => time()
        ]];
        \FOG\Router\Route::$query = ['state' => 's', 'code' => 'c'];
        KeptUser::$signedIn = [];
        FOGBase::$message = '';
        $level = ob_get_level();
        try {
            OIDCFlow::callback();
        } catch (\FOG\Plugins\OIDC\Util\Sent $e) {
            while (ob_get_level() < $level) {
                ob_start();
            }
        }
        return KeptUser::$signedIn[0] ?? 0;
    };
    // What an administrator does on the API tab.
    $admin = static function ($api) {
        (new \FOG\Items\User(7))->set('api', $api)->save();
    };
    // API access as the table has it, and who turned it off.
    $api = static function () use ($knows) {
        return KeptUser::$rows[7]['api'] . ($knows ? KeptUser::$rows[7]['apiOffBy'] : '');
    };
    // What to expect: with the record, and without it.
    $want = static function ($with, $without) use ($knows) {
        return $knows ? $with : $without;
    };
    $is = static function ($label, $ok) use ($check, $api) {
        $check("$label (" . (isset(KeptUser::$rows[7]) ? $api() : 'no account') . ', ' . FOGBase::$message . ')', $ok);
    };

    $given('1', '1', '');
    $admin('0');
    $is('an administrator turns it off, and it stays off', 7 === $enter() && $want('0', '1') === $api());
    $is('also at the next sign-in', 7 === $enter() && $want('0', '1') === $api());

    $given('0', '1', '');
    $is('"Allow API" goes off', 7 === $enter() && $want('0signin', '0') === $api());
    $is('a second sign-in changes nothing', 7 === $enter() && $want('0signin', '0') === $api());
    $allow('1');
    $is('"Allow API" goes on again', 7 === $enter() && '1' === $api());

    $given('0', '0', '');
    $is('an off by an administrator, and "Allow API" is off', 7 === $enter() && '0' === $api());
    $allow('1');
    $is('"Allow API" goes on: the off by an administrator stays', 7 === $enter() && $want('0', '1') === $api());

    $given('0', '1', '');
    $enter();
    $admin('0');
    $allow('1');
    $is('also an off made while "Allow API" was off', 7 === $enter() && $want('0', '1') === $api());

    // The group that gave role 2 is not in the claim now.
    foreach ([['0', '1', '0signin', '0'], ['0', '0', '0', '0'], ['1', '1', '1', '1'], ['1', '0', '0', '1']] as list($allowed, $was, $then, $before)) {
        $given($allowed, $was, '');
        KeptUser::$rows[7]['roles'] = ['5', '2'];
        FOGBase::$DB->grants = [['role', '2']];
        $is(
            "a mapped group is lost, allowed $allowed, from $was",
            7 === $enter() && $want($then, $before) === $api() && ['5'] === array_values(KeptUser::$rows[7]['roles'])
        );
    }

    // A provider that is off signs nobody in and changes nothing.
    foreach (['1' => '0signin', '0' => '1'] as $allowed => $was) {
        $given((string)$allowed, substr($was, 0, 1), (string)substr($was, 1));
        $start = KeptUser::$rows;
        FOGController::$stored[OIDC::class][1]['enabled'] = '0';
        $is("the provider is off, allowed $allowed: nothing changes", 0 === $enter() && $start === KeptUser::$rows);
    }

    $given('0', '1', '');
    $enter();
    $admin('1');
    $is('an administrator turns it on while "Allow API" is off', '1' === $api());
    $is('the next sign-in turns it off', 7 === $enter() && $want('0signin', '0') === $api());
    $allow('1');
    $is('and it comes back with "Allow API"', 7 === $enter() && '1' === $api());

    $given('0', '1', '');
    $enter();
    $admin('1');
    $admin('0');
    $allow('1');
    $is('off by a sign-in, on and off by an administrator: it stays off', 7 === $enter() && $want('0', '1') === $api());

    foreach (['1' => '1', '0' => '0signin'] as $allowed => $then) {
        $given((string)$allowed, null, '');
        $is("a new person, allowed $allowed", 7 === $enter() && 'oidc' === KeptUser::$rows[7]['authsource'] && $want((string)$then, (string)$allowed) === $api());
        $allow('1');
        $is("a new person, first allowed $allowed: on when \"Allow API\" is on", 7 === $enter() && '1' === $api());
    }

    if ($knows) {
        $given('1', '1', '');
        $enter();
        $is('the provider answered, so it is sure, and it is asked once', [[true, true]] === $apiAsked);
        $given('0', '1', '');
        $enter();
        $is('also when it is off', [[false, true]] === $apiAsked);

        // bob gets role 3, and in the second case loses role 2 too.
        foreach (['nothing goes' => [], 'a role goes' => [['role', '2']]] as $label => $prior) {
            foreach (['1', '0'] as $allowed) {
                $start = static function () use ($given, $allowed, $prior) {
                    $given($allowed, '0' === $allowed ? '1' : '0', '0' === $allowed ? '' : 'signin');
                    KeptUser::$rows[7]['roles'] = $prior ? ['5', '2'] : ['5'];
                    FOGBase::$DB->grants = $prior;
                    FOGBase::$DB->gives = ['3'];
                    $GLOBALS['storedStates'] = [];
                };
                // Off first and on last: no stored row has API access and a
                // role that comes now, or one that goes now.
                $start();
                $is("$label, allowed $allowed: signs in", 7 === $enter() && ('1' === $allowed ? '1' : '0signin') === $api());
                $bad = array_filter($storedStates, static function ($row) use ($allowed) {
                    return $row['api'] && ('1' === $allowed ? in_array('2', $row['roles'], true) || !in_array('3', $row['roles'], true) : true);
                });
                $is("$label, allowed $allowed: API access goes off before the grants and on after them", count($storedStates) > 1 && [] === $bad);

                // A failure refuses. Before the grants, nothing changes.
                $start();
                $rows = [KeptUser::$rows, FOGBase::$DB->grants];
                $after = static function () use ($allowed, $rows) {
                    return '0' === $allowed
                        ? $rows === [KeptUser::$rows, FOGBase::$DB->grants]
                        : '0signin' === KeptUser::$rows[7]['api'] . KeptUser::$rows[7]['apiOffBy'] && in_array('3', KeptUser::$rows[7]['roles'], true);
                };
                $what = '0' === $allowed ? 'nothing changes' : 'the grants are stored, and API access stays off';
                $apiFails = true;
                $is(
                    "$label, the account cannot be read, allowed $allowed: refused, $what",
                    0 === $enter() && $after() && 'The account could not be read.' === FOGBase::$message
                );
                $start();
                // The saves of the grants come first when it is on.
                KeptUser::$saveFails = '0' === $allowed ? 1 : ($prior ? 3 : 2);
                $is(
                    "$label, API access cannot be stored, allowed $allowed: refused, $what",
                    0 === $enter() && $after() && 'The API access of the account could not be stored.' === FOGBase::$message
                );
                $is("$label, allowed $allowed: the next sign-in stores it", 7 === $enter() && ('1' === $allowed ? '1' : '0signin') === $api());
            }
        }
        // The display name is still refreshed, and touches no off.
        $given('1', '0', '');
        KeptUser::$rows[7]['display'] = 'Robert';
        $is('the display name follows the provider', 7 === $enter() && 'Bob' === KeptUser::$rows[7]['display'] && '0' === $api());

        /*
         * What an administrator reads after turning API access on.
         */
        $page = new AddOIDCUserTab();
        $check('the plugin listens to USER_API_LIMIT', in_array(['USER_API_LIMIT', 'apiLimit'], $page->registered, true));
        $notes = static function () use ($page) {
            $GLOBALS['errorLog'] = [];
            $user = new \FOG\Items\User(7);
            $notes = ['another plugin'];
            $page->apiLimit(['User' => &$user, 'notes' => &$notes]);
            return array_slice($notes, 1);
        };
        $on = 'API access is on now. "Allow API" is off on the ';
        $next = ', so the next sign-in of this user turns it off again.';
        $some = ', so a sign-in through it can turn it off again.';
        foreach (
            [
                // "Allow API" of the linked providers, and the text for each
                // caller. An x marks a disabled provider.
                'the one that is off is disabled' => [['1', '0x'], null, null],
                'the one that is on is disabled' => [['1x', '0'], "identity provider p2$next", "sign-in server$next"],
                'each one is disabled' => [['0x'], null, null],
                'no link' => [[], null, null],
                'one provider, on' => [['1'], null, null],
                'one provider, off' => [['0'], "identity provider p1$next", "sign-in server$next"],
                'both off' => [['0', '0'], "identity providers p1, p2$next", "sign-in server$next"],
                'one of two off' => [['1', '0'], "identity provider p2$some", "sign-in server$some"],
                'two of three off' => [
                    ['0', '1', '0'], 'identity providers p1, p3, so a sign-in through one of them can turn it off again.', "sign-in server$some"
                ]
            ] as $label => list($allowed, $named, $hidden)
        ) {
            foreach (['oidc.view' => $hidden, 'user.view' => $named] as $lacks => $text) {
                $given('0', '1', '');
                FOGController::$saved = [];
                // Provider 9 is off, and only another account has a link to it.
                FOGController::$stored[OIDC::class] = [9 => ['id' => 9, 'name' => 'p9', 'enabled' => '1', 'allowapi' => '0']];
                FOGController::$saved[] = [OIDCIdentity::class, ['providerId' => 9, 'subject' => 'other', 'userId' => 8]];
                foreach ($allowed as $i => $one) {
                    FOGController::$stored[OIDC::class][$i + 1] = [
                        'id' => $i + 1, 'name' => 'p' . ($i + 1), 'enabled' => 'x' === substr($one, 1) ? '0' : '1', 'allowapi' => $one[0]
                    ];
                    FOGController::$saved[] = [OIDCIdentity::class, ['providerId' => $i + 1, 'subject' => "s$i", 'userId' => 7]];
                }
                Authorization::$lacks = [$lacks];
                $got = $notes();
                $check("the note, $label, without $lacks: " . json_encode($got), (null === $text ? [] : [$on . $text]) === $got);
            }
        }
        Authorization::$lacks = [];
        $given('0', '1', '', '');
        FOGController::$stored[OIDC::class][1]['name'] = 'HQ 100% <b>';
        $check('also for a local account with a link, and the name stays as it is', [$on . "identity provider HQ 100% <b>$next"] === $notes());
        $given('0', '1', '');
        FOGBase::$DB->unread = '/FROM `oidcIdentity`/';
        $check('a failed read gives no note', [] === $notes() && 1 === count(preg_grep('/no note about API access/', $errorLog)));

        $out = [];
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' no-api-record 2>&1', $out, $status);
        $check('as before on a FOG without the record: ' . implode("\n", $out), 0 === $status);
    }
    $help = new ReflectionMethod(OIDCManagement::class, '_allowApiHelp');
    if (PHP_VERSION_ID < 80100) {
        $help->setAccessible(true);
    }
    $text = $help->invoke(null);
    $check('the help below "Allow API" shows only where it is true', $knows ? false !== strpos($text, 'an administrator can turn it off for one person') : '' === $text);

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
