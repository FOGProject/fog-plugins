<?php
/**
 * A directory group mapping makes core's role-assignment check.
 *
 * Every member of a mapped group gains the role at the next sign-in, so a
 * mapping is a role assignment. Core refuses one that grants a permission
 * the caller does not hold (Authorization::assertCanAssignRoles()). Without
 * the same check here, an LDAP or OIDC editor maps their own directory group
 * to an administrator role and signs in again.
 *
 * Drives the real Item and Manager classes of both plugins against a
 * stand-in for core's Authorization that refuses role 1 and user group 9:
 *
 *   - save(), insertBatch() and assertAssignable() of each mapping;
 *   - a mapping saved again unchanged is not asked about;
 *   - a rename or a move of a group is a new grant of all its roles;
 *   - an edit of a server or provider, other than its name or description,
 *     is a new grant of all the roles its groups map to;
 *   - a core without the check stores the mapping as before.
 *
 * Usage: php tests/group-mapping-needs-the-role.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    $root = dirname(__DIR__);
    require $root . '/tests/stubs/fog-stubs.php';
    foreach (['LDAP' => 'ldap', 'OIDC' => 'oidc'] as $ns => $dir) {
        require "$root/$dir/src/Items/$ns.php";
        require "$root/$dir/src/Items/{$ns}Group.php";
        foreach (['Role', 'UserGroup'] as $kind) {
            require "$root/$dir/src/Items/{$ns}Group{$kind}Association.php";
            require "$root/$dir/src/Managers/{$ns}Group{$kind}AssociationManager.php";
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
    // The refusal code, or 0 when the work ran.
    $code = static function (callable $work) {
        try {
            $work();
        } catch (\Throwable $e) {
            return (int)$e->getCode() ?: 1;
        }
        return 0;
    };

    // --- a core without the check -------------------------------------------
    // In a child process: the stubs answer for any core class that a test did
    // not declare, so there Authorization exists and has no such method.
    if ('old-core' === ($argv[1] ?? '')) {
        exit($code(static function () {
            (new \FOG\Plugins\LDAP\Items\LDAPGroupRoleAssociation())->set('roleID', 1)->save();
            (new \FOG\Plugins\OIDC\Items\OIDCGroupRoleAssociation())->set('roleID', 1)->save();
            // No $DB here: an edit that reads the mappings would fail.
            (new \FOG\Plugins\LDAP\Items\LDAP())->set('id', 1)->set('address', 'x')->save();
            (new \FOG\Plugins\OIDC\Items\OIDC())->set('id', 1)->set('issuer', 'https://x')
                ->set('clientId', 'x')->set('scopes', 'openid')->set('userClaim', 'sub')->save();
        }) ? 1 : 0);
    }
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
    $check('an older core stores the mapping: ' . implode(' ', $out), 0 === $status);

    /** Stand-in for core: all but role 1 and user group 9 may be assigned. */
    class GroupMapAuthorization
    {
        public static function assertCanAssignRoles(array $ids)
        {
            self::_refuse(1, $ids);
        }
        public static function assertCanJoinUserGroups(array $ids)
        {
            self::_refuse(9, $ids);
        }
        private static function _refuse($refused, array $ids)
        {
            if (in_array($refused, array_map('intval', $ids), true)) {
                throw new \Exception('refused', 403);
            }
        }
    }
    class_alias('GroupMapAuthorization', 'FOG\Auth\Authorization');

    foreach (['LDAP' => 'serverID', 'OIDC' => 'providerID'] as $ns => $owner) {
        $own = strtolower($ns) . 'groupID';
        foreach (['Role' => 'roleID', 'UserGroup' => 'usergroupID'] as $kind => $field) {
            $item = "FOG\\Plugins\\$ns\\Items\\{$ns}Group{$kind}Association";
            $manager = "FOG\\Plugins\\$ns\\Managers\\{$ns}Group{$kind}AssociationManager";
            $bad = 'Role' === $kind ? 1 : 9;
            $save = static function ($id, array $set) use ($item, $code) {
                return $code(static function () use ($item, $id, $set) {
                    $row = new $item($id);
                    foreach ($set as $key => $value) {
                        $row->set($key, $value);
                    }
                    $row->save();
                });
            };
            $check("$item: a new mapping to a role the caller lacks", 403 === $save(0, [$own => 5, $field => $bad]));
            $check("$item: a new mapping to a role the caller holds", 0 === $save(0, [$own => 5, $field => 2]));
            \FOG\Base\FOGController::$stored[$item] = [
                7 => ['id' => 7, $own => 5, $field => $bad],
                8 => ['id' => 8, $own => 5, $field => 2],
            ];
            $check("$item: unchanged, it grants nothing new", 0 === $save(7, [$field => (string)$bad, 'name' => 'x']));
            $check("$item: moved to another group", 403 === $save(7, [$own => 6]));
            $check("$item: changed to a role the caller lacks", 403 === $save(8, [$field => $bad]));

            $bulk = static function (array $fields, array $values) use ($manager, $code) {
                return $code(static function () use ($manager, $fields, $values) {
                    (new $manager())->insertBatch($fields, $values);
                });
            };
            \FOG\Base\FOGManagerController::$inserted = [];
            $check("$manager: one refused role refuses the batch", 403 === $bulk([$own, $field], [[5, 2], [5, $bad]]));
            $check("$manager: and stores no row", [] === \FOG\Base\FOGManagerController::$inserted);
            $check("$manager: the column is found by name", 403 === $bulk([$field, $own], [[$bad, 5]]));
            $check("$manager: a group id is not a role id", 0 === $bulk([$own, $field], [[$bad, 2]]));
            $check("$manager: the held role is stored", [[[$bad, 2]]] === \FOG\Base\FOGManagerController::$inserted);
        }

        $group = "FOG\\Plugins\\$ns\\Items\\{$ns}Group";
        \FOG\Base\FOGController::$stored[$group] = [
            3 => ['id' => 3, 'name' => 'admins', $owner => 1, 'roles' => [1], 'usergroups' => []],
            4 => ['id' => 4, 'name' => 'staff', $owner => 1, 'roles' => [2], 'usergroups' => [9]],
            5 => ['id' => 5, 'name' => 'desk', $owner => 1, 'roles' => [2], 'usergroups' => [2]],
        ];
        $edit = static function ($id, $key, $value) use ($group, $code) {
            return $code(static function () use ($group, $id, $key, $value) {
                (new $group($id))->set($key, $value)->save();
            });
        };
        $check("$group: a rename is a new grant of its roles", 403 === $edit(3, 'name', 'everyone'));
        $check("$group: a move to another server is one too", 403 === $edit(3, $owner, 2));
        $check("$group: a rename is a new grant of its user groups", 403 === $edit(4, 'name', 'everyone'));
        $check("$group: held roles can be renamed", 0 === $edit(5, 'name', 'everyone'));
        $check("$group: a new role is asked about before the row is stored", 403 === $edit(5, 'added', [1]));
        $check("$group: saved unchanged, it grants nothing new", 0 === $edit(3, 'name', 'admins'));
    }

    // --- the server or provider behind the groups ----------------------------
    // Answers the mapping query for the rows of owner 1, 2 and 3.
    \FOG\Base\FOGController::$DB = new class {
        public $fail = false;
        private $_rows;
        public function query($sql, $fields, $binds)
        {
            $maps = false !== strpos($sql, 'RoleAssoc`')
                ? [1 => [1], 2 => [2], 3 => [2]]
                : [1 => [], 2 => [2], 3 => [9]];
            $this->_rows = $this->fail ? false : array_map(static function ($id) {
                return ['target' => (string)$id];
            }, $maps[$binds['owner']] ?? []);
            return $this;
        }
        public function fetch()
        {
            return $this;
        }
        public function get()
        {
            return $this->_rows;
        }
    };
    $servers = [
        'LDAP' => [
            ['address' => 'dc1', 'useGroupMatch' => '1', 'tlsVerify' => 'inherit', 'tlsCaCert' => null],
            ['address' => 'evil', 'port' => '390', 'grpNamAttr' => 'x', 'grpMemberAttr' => 'x', 'searchDN' => 'dc=x', 'useGroupMatch' => '0', 'bindPwd' => 'x', 'kerberosRealms' => 'X', 'tlsVerify' => 'never'],
        ],
        'OIDC' => [
            ['issuer' => 'https://idp', 'clientId' => 'fog', 'scopes' => 'openid', 'userClaim' => 'email', 'groupClaim' => 'groups', 'enabled' => '1'],
            ['issuer' => 'https://evil', 'clientId' => 'x', 'userClaim' => 'sub', 'groupClaim' => 'x', 'enabled' => '0', 'jitProvision' => '1'],
        ],
    ];
    foreach ($servers as $ns => list($row, $edits)) {
        $item = "FOG\\Plugins\\$ns\\Items\\$ns";
        \FOG\Base\FOGController::$stored[$item] = [
            1 => ['id' => 1, 'name' => 'a'] + $row,
            2 => ['id' => 2, 'name' => 'b'] + $row,
            3 => ['id' => 3, 'name' => 'c'] + $row,
            4 => ['id' => 4, 'name' => 'd'] + $row,
        ];
        $save = static function ($id, array $set) use ($item, $code) {
            return $code(static function () use ($item, $id, $set) {
                $server = new $item($id);
                foreach ($set as $key => $value) {
                    $server->set($key, $value);
                }
                $server->save();
            });
        };
        foreach ($edits as $key => $value) {
            $check("$item: $key, with a role the caller lacks", 403 === $save(1, [$key => $value]));
            $check("$item: $key, with a user group the caller lacks", 403 === $save(3, [$key => $value]));
            $check("$item: $key, with held roles only", 0 === $save(2, [$key => $value]));
            $check("$item: $key, with no groups", 0 === $save(4, [$key => $value]));
        }
        $check("$item: the name and the description stay free", 0 === $save(1, ['name' => 'z', 'description' => 'z']));
        $check("$item: off as 0 is what was stored as nothing", 0 === $save(1, ['allowapi' => '0']));
        $check("$item: saved unchanged", 0 === $save(1, []));
        \FOG\Base\FOGController::$DB->fail = true;
        $e = null;
        try {
            (new $item(2))->set('allowapi', '1')->save();
        } catch (\Exception $e) {
            // Checked below.
        }
        $check("$item: mappings that cannot be read refuse the edit", null !== $e);
        \FOG\Base\FOGController::$DB->fail = false;
    }
    $ldap = 'FOG\Plugins\LDAP\Items\LDAP';
    \FOG\Base\FOGController::$stored[$ldap][1]['tlsVerify'] = '';
    \FOG\Base\FOGController::$stored[$ldap][1]['kerberosRealms'] = 'a.example, b.example';
    $page = ['name' => 'z', 'tlsVerify' => 'inherit', 'kerberosRealms' => 'A.EXAMPLE,B.EXAMPLE'];
    $edit = static function ($id, array $set) use ($ldap, $code) {
        return $code(static function () use ($ldap, $id, $set) {
            $server = new $ldap($id);
            foreach ($set as $key => $value) {
                $server->set($key, $value);
            }
            $server->save();
        });
    };
    $check('LDAP: the spelling the page posts is not a change', 0 === $edit(1, $page));
    $check('LDAP: another realm is a change', 403 === $edit(1, ['kerberosRealms' => 'C.EXAMPLE'] + $page));
    // Matching off gives everyone the no-match role.
    \FOG\Base\FOGController::$settings['FOG_PLUGIN_LDAP_NOMATCH_ROLE'] = '1';
    $check('LDAP: matching off, with a no-match role the caller lacks', 403 === $edit(4, ['useGroupMatch' => '0']));
    $check('LDAP: matching on does not use the no-match role', 0 === $edit(4, ['address' => 'dc2']));

    // The add page needs a request too. The name is unique, so an upsert there
    // could change the server that has it.
    $check(
        'the add page inserts, and does not overwrite',
        false !== strpos(file_get_contents($root . '/ldap/src/Pages/LDAPManagement.php'), 'self::savePlainInsert($LDAP')
    );
    // The settings page needs a request to run, so its order is read here:
    // the check comes before the first role setting is stored.
    $src = file_get_contents($root . '/ldap/src/Pages/LDAPManagement.php');
    $src = substr($src, strpos($src, 'function globalsettingsPost('));
    $ask = strpos($src, 'LDAPGroup::assertMayGrant($newRoles)');
    $check(
        'the LDAP default roles are checked before one is stored',
        false !== $ask && $ask < strpos($src, 'self::setSetting(')
    );

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
