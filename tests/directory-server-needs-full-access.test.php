<?php
/**
 * An LDAP server or OIDC provider can be added or changed only with full access.
 *
 * Drives the real LDAP and OIDC models against a stand-in for core's
 * Authorization:
 *
 *   - a new row, and an edit of any field but the name and the description,
 *     are refused without `*` and stored with it;
 *   - a save that changes only the spelling of a value is not a change;
 *   - FOG 1.6, which has no assertPermission(), refuses and stores the same.
 *
 * Usage: php tests/directory-server-needs-full-access.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    /** The parent of LDAPDatabase. */
    class FOGBase
    {
        public static $DB;
    }
}

namespace FOG\Items {
    /** Core's mark that a server can have a domain. */
    class User
    {
        const SIGN_IN_KEEPS_ACCOUNT = true;
    }
}

namespace FOG\Audit {
    class Audit
    {
        public static function record(array $row)
        {
        }
    }
}

namespace {
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    require $root . '/ldap/src/Util/LDAPDatabase.php';
    require $root . '/ldap/src/Items/LDAPIdentity.php';
    require $root . '/ldap/src/Items/LDAP.php';
    require $root . '/oidc/src/Util/OIDCDatabase.php';
    require $root . '/oidc/src/Items/OIDC.php';
    require $root . '/oidc/src/Items/OIDCIdentity.php';

    /** Stand-in for core: the caller holds everything, or not. */
    class DirectoryServerAuthorization
    {
        public static $full = false;
        public static function assertPermission($perm, $message = '')
        {
            if ('*' !== $perm || !self::$full) {
                throw new \Exception($message, 403);
            }
        }
    }
    /** The same on FOG 1.6, which has can() only. */
    class DirectoryServerOldAuthorization
    {
        public static function can($perm)
        {
            return '*' === $perm && DirectoryServerAuthorization::$full;
        }
    }
    /** Only says that LDAPServers has its newer columns, and its rows. */
    class DirectoryServerDb
    {
        public $error = false;
        private $_rows = [];
        public function query($sql)
        {
            $this->_rows = false !== strpos($sql, "'lsdomain'") ? [['n' => 1, 'hosts' => 1]] : [];
            if (false !== strpos($sql, '`lsDomain` AS `domain`')) {
                foreach (\FOG\Base\FOGController::$stored['FOG\Plugins\LDAP\Items\LDAP'] ?? [] as $row) {
                    $this->_rows[] = ['id' => $row['id'], 'name' => $row['name'], 'base' => $row['searchDN'] ?? '', 'domain' => $row['domain'] ?? null];
                }
            }
            return $this;
        }
        public function transaction(callable $work)
        {
            $work();
        }
        public function fetch()
        {
            return $this;
        }
        public function get()
        {
            return $this->_rows;
        }
    }
    \FOG\Base\FOGBase::$DB = \FOG\Base\FOGController::$DB = new DirectoryServerDb();
    // One process holds one core, so the old one runs in a child.
    $old = 'old-core' === ($argv[1] ?? '');
    class_alias($old ? 'DirectoryServerOldAuthorization' : 'DirectoryServerAuthorization', 'FOG\Auth\Authorization');

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    $rows = [
        'LDAP' => ['address' => 'dc1', 'port' => '389', 'searchDN' => 'dc=a', 'searchScope' => '2', 'useGroupMatch' => '1', 'tlsVerify' => 'hard', 'nestedGroups' => 'expand'],
        'OIDC' => ['issuer' => 'https://idp', 'clientId' => 'fog', 'scopes' => 'openid', 'userClaim' => 'email', 'groupClaim' => 'groups', 'enabled' => '1'],
    ];
    // Values that save() accepts, for the fields that it validates.
    $valid = ['tlsVerify' => 'never', 'tlsCaCert' => '/ca.pem', 'issuer' => 'https://other', 'scopes' => 'openid email', 'nestedGroups' => 'off', 'otherHosts' => 'fog.example'];
    foreach ($rows as $ns => $row) {
        $item = "FOG\\Plugins\\$ns\\Items\\$ns";
        \FOG\Base\FOGController::$stored[$item] = [1 => ['id' => 1, 'name' => 'a'] + $row];
        // The refusal code, or 0 when the row was stored.
        $save = static function ($id, array $set) use ($item) {
            try {
                $server = new $item($id);
                foreach ($set as $key => $value) {
                    $server->set($key, $value);
                }
                $server->save();
            } catch (\Exception $e) {
                return (int)$e->getCode() ?: $e->getMessage();
            }
            return 0;
        };
        $defaults = (new \ReflectionClass($item))->getDefaultProperties();
        $fields = $defaults['databaseFields'];
        $check($item . ': a restore needs full access', true === ($defaults['restoreNeedsAll'] ?? null));
        // save() ignores the domain of a caller, so it is no change. See
        // tests/ldap-derived-domain.test.php.
        unset($fields['id'], $fields['name'], $fields['description'], $fields['domain']);
        foreach ([false => 403, true => 0] as $full => $code) {
            DirectoryServerAuthorization::$full = (bool)$full;
            $who = $full ? 'with full access' : 'without full access';
            $check("$ns: a new row $who", $code === $save(0, ['name' => 'n'] + $row));
            foreach (array_keys($fields) as $field) {
                $got = $save(1, [$field => $valid[$field] ?? '7']);
                $check("$ns: $field changed $who: $got", $code === $got);
            }
        }
        DirectoryServerAuthorization::$full = false;
        $check("$ns: the name and the description are free", 0 === $save(1, ['name' => 'z', 'description' => 'z']));
        $check("$ns: off as 0 is what was stored as nothing", 0 === $save(1, ['allowapi' => '0']));
        $check("$ns: saved unchanged", 0 === $save(1, []));
    }

    $save = static function (array $stored, array $set) {
        $ldap = 'FOG\Plugins\LDAP\Items\LDAP';
        \FOG\Base\FOGController::$stored[$ldap][1] = $stored + ['id' => 1, 'name' => 'a', 'address' => 'dc1'];
        try {
            $server = new $ldap(1);
            foreach ($set as $key => $value) {
                $server->set($key, $value);
            }
            $server->save();
        } catch (\Exception $e) {
            return (int)$e->getCode();
        }
        return 0;
    };
    $blank = ['tlsVerify' => '', 'nestedGroups' => '', 'kerberosRealms' => 'a.example, b.example,'];
    $page = ['tlsVerify' => 'inherit', 'nestedGroups' => 'off', 'kerberosRealms' => 'A.EXAMPLE,B.EXAMPLE'];
    $check('LDAP: the spelling the page posts is not a change', 0 === $save($blank, $page));
    $check('LDAP: another realm is a change', 403 === $save($blank, ['kerberosRealms' => 'C.EXAMPLE'] + $page));

    // A blank strategy is off, also when the save does not name it.
    foreach (['', ' '] as $strategy) {
        $row = ['nestedGroups' => $strategy] + $page;
        $check("LDAP: a row with the strategy '$strategy' can be renamed", 0 === $save($row, ['name' => 'z']));
        $check("LDAP: '$strategy' to off is not a change", 0 === $save($row, ['nestedGroups' => 'off']));
        foreach (['expand', 'chain'] as $set) {
            $check("LDAP: '$strategy' to $set is a change", 403 === $save($row, ['nestedGroups' => $set]));
            $check("LDAP: $set to '$strategy' is a change", 403 === $save(['nestedGroups' => $set] + $page, ['nestedGroups' => $strategy]));
        }
        $check("LDAP: '$strategy' and another address is a change", 403 === $save($row, ['address' => 'dc2']));
    }

    $list = ['address' => 'dc1, dc2,, DC1,'] + $page;
    $check('LDAP: the clean list of the same addresses is not a change', 0 === $save($list, ['name' => 'z']));
    $check('LDAP: another order of the addresses is a change', 403 === $save($list, ['address' => 'dc2,dc1']));
    $check('LDAP: one address more is a change', 403 === $save($list, ['address' => 'dc1,dc2,dc3']));

    $check('LDAP: a space inside a realm is a change', 403 === $save($blank, ['kerberosRealms' => 'A. EXAMPLE,B.EXAMPLE'] + $page));
    $check(
        'the LDAP page connects to a posted address only with full access',
        false !== strpos(file_get_contents($root . '/ldap/src/Pages/LDAPManagement.php'), "if ('chain' === \$strategy && \\FOG\\Auth\\Authorization::can('*')) {")
    );

    // The add page needs a request to run. The name is unique, so an upsert
    // there could change the server that has it.
    $check(
        'the LDAP add page inserts, and does not overwrite',
        false !== strpos(file_get_contents($root . '/ldap/src/Pages/LDAPManagement.php'), 'self::savePlainInsert($LDAP')
    );

    if (!$old) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
        $check('the same on FOG 1.6: ' . implode(' ', $out), 0 === $status);
    }

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
