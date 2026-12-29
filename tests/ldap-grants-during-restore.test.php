<?php
/**
 * A sign-in deletes only the grant records that it used.
 *
 * A role that comes back from Recently Deleted during a sign-in comes back
 * with its record. The sign-in deleted that record, so FOG took the role for
 * one of an administrator, and the person kept it for good (fogproject#3646).
 *
 * Runs the real LDAPPluginHook on the stand-ins of tests/stubs/ldap-sign-in.php.
 *
 * Usage: php tests/ldap-grants-during-restore.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    require __DIR__ . '/stubs/ldap-sign-in.php';

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };

    $directory = $dc(1, null, ['kim' => $id('1')], [
        'useGroupMatch' => '1', 'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn', 'grpMemberAttr' => 'member', 'nestedGroups' => 'off'
    ]);
    $directory['groups'] = ['cn=staff,dc=x' => ['cn' => ['staff'], 'member' => ['uid=kim,dc=x']]];
    // Kim has role 5 and user group 8 by hand, and the rest from LDAP.
    $given = static function (array $prior, array $gives) use ($directory) {
        $GLOBALS['servers'] = [1 => $directory];
        $GLOBALS['mapped'] = [1 => ['staff']];
        // Somebody else is an administrator.
        $GLOBALS['admins'] = [99];
        $GLOBALS['roleRows'] = array_map(static function ($role) {
            return ['target' => $role];
        }, $gives);
        $GLOBALS['before'] = $GLOBALS['groupCodes'] = [];
        $GLOBALS['grantsFail'] = null;
        TableDb::$links = TableDb::$pasts = [];
        TableDb::$grants = [3 => []];
        $held = ['role' => ['5'], 'usergroup' => ['8']];
        foreach ($prior as $grant) {
            TableDb::$grants[3][] = $grant;
            $held[$grant[0]][] = $grant[1];
        }
        TableUser::$rows = [3 => [
            'id' => 3, 'name' => 'kim', 'authsource' => 'ldap', 'password' => 'x', 'display' => '', 'api' => '0',
            'roles' => $held['role'], 'usergroups' => $held['usergroup']
        ]];
        newRequest();
    };
    $holds = static function (array $roles, array $groups) {
        $has = [TableUser::$rows[3]['roles'], TableUser::$rows[3]['usergroups']];
        array_walk($has, 'sort');
        return [$roles, $groups] === $has;
    };
    $records = static function () {
        $rows = TableDb::$grants[3] ?? [];
        sort($rows);
        return $rows;
    };
    // The restore of something that kim had from LDAP.
    $comesBack = static function ($type, $target) {
        return static function () use ($type, $target) {
            TableUser::$rows[3]['role' === $type ? 'roles' : 'usergroups'][] = $target;
            TableDb::$grants[3][] = [$type, $target];
        };
    };

    // The directory gives role 1 and no longer role 2.
    $given([['role', '2']], ['1']);
    $check('a normal sign-in', 3 === $signIn('kim') && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());

    foreach (['role' => '4', 'usergroup' => '9'] as $type => $target) {
        // After the save, and before the records are written.
        foreach (['DELETE FROM `ldapUserGrant`', 'INSERT IGNORE INTO `ldapUserGrant`'] as $when) {
            $given([['role', '2']], ['1']);
            $before = [$when => $comesBack($type, $target)];
            $check("a $type comes back, $when: the sign-in works", 3 === $signIn('kim') && [] === $before);
            $roles = 'role' === $type ? ['1', '4', '5'] : ['1', '5'];
            $check('it is there, with its record', $holds($roles, 'role' === $type ? ['8'] : ['8', '9']) && [['role', '1'], [$type, $target]] === $records());
            $check('the next sign-in takes it away', 3 === $signIn('kim') && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());
        }
        // The directory gives nothing.
        $given([['role', '2'], ['usergroup', '7']], []);
        $before = ['DELETE FROM `ldapUserGrant`' => $comesBack($type, $target)];
        $signIn('kim');
        $check("a $type comes back, and the directory gives nothing: only the old records go", [[$type, $target]] === $records());
        $check('and the next sign-in takes it away too', 3 === $signIn('kim') && $holds(['5'], ['8']) && [] === $records());
        // Two sign-ins at once, and the directory gave the other one more. It
        // read the account after this one saved it, and the record was there.
        $given([[$type, $target]], []);
        $before = ['DELETE FROM `ldapUserGrant`' => static function () use ($type, $target) {
            TableUser::$rows[3]['role' === $type ? 'roles' : 'usergroups'][] = $target;
        }];
        $check(
            "another sign-in gives the $type again: the record stays",
            3 === $signIn('kim') && $holds('role' === $type ? ['4', '5'] : ['5'], 'role' === $type ? ['8'] : ['8', '9']) && [[$type, $target]] === $records()
        );
        $check('so the next sign-in takes it away', 3 === $signIn('kim') && $holds(['5'], ['8']) && [] === $records());
    }

    // Two sign-ins at once: both read role 2, and the other one was first.
    $given([['role', '2']], ['1']);
    $before = ['DELETE FROM `ldapUserGrant`' => static function () {
        TableDb::$grants[3] = [['role', '1']];
    }];
    $check('both take the same role away', 3 === $signIn('kim') && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());

    $given([['role', '1'], ['role', '2'], ['usergroup', '1']], []);
    $check('the directory gives nothing: every record goes', 3 === $signIn('kim') && $holds(['5'], ['8']) && [] === $records());
    // One number is a role and a user group.
    $given([['role', '1'], ['usergroup', '1']], ['1']);
    $check('a role and a user group with one number', 3 === $signIn('kim') && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());

    $throws = &\FOG\Db\PDODB::$throwOnQueryError;
    foreach ([false, true] as $throws) {
        $how = $throws ? ' (the query throws)' : '';
        $given([['role', '2'], ['usergroup', '7']], ['1']);
        $grantsFail = 'SELECT';
        $check(
            "the records cannot be read: nothing goes$how",
            3 === $signIn('kim') && $holds(['1', '2', '5'], ['7', '8'])
            && [['role', '1'], ['role', '2'], ['usergroup', '7']] === $records() && 1 === count(preg_grep('/recorded grants/', $errorLog))
        );
        $grantsFail = null;
        $check("and the next sign-in ends them$how", 3 === $signIn('kim') && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());

        $given([['role', '2']], ['1']);
        $grantsFail = 'DELETE';
        $check(
            "a record cannot be deleted: the new one is there$how",
            3 === $signIn('kim') && $holds(['1', '5'], ['8']) && [['role', '1'], ['role', '2']] === $records()
            && 1 === count(preg_grep('/granted targets/', $errorLog))
        );
        $given([['role', '1'], ['role', '2']], ['1']);
        $grantsFail = 'INSERT';
        $check(
            "a record cannot be written: the one from before stays$how",
            3 === $signIn('kim') && $holds(['1', '5'], ['8']) && [['role', '1']] === $records() && 1 === count(preg_grep('/granted targets/', $errorLog))
        );
    }
    $throws = false;
    $given([['role', '2'], ['usergroup', '7']], ['1']);
    $grantsFail = 'SELECT';
    $failsEmpty = true;
    $check(
        'the read fails and gives no rows: nothing goes',
        3 === $signIn('kim') && $holds(['1', '2', '5'], ['7', '8'])
        && [['role', '1'], ['role', '2'], ['usergroup', '7']] === $records() && 1 === count(preg_grep('/recorded grants/', $errorLog))
    );
    $failsEmpty = false;
    $grantsFail = null;

    // What a group gives cannot be read, so FOG cannot say what must go.
    foreach (['ldapGroupRoleAssoc', 'ldapGroupUserGroupAssoc'] as $table) {
        foreach ([false, true] as $throws) {
            $given([['role', '1'], ['usergroup', '7']], ['1']);
            $unread = "/FROM `$table`/";
            $check(
                "FOG cannot read $table: refused, and nothing goes" . ($throws ? ' (the query throws)' : ''),
                0 === $signIn('kim') && $holds(['1', '5'], ['7', '8']) && [['role', '1'], ['usergroup', '7']] === $records()
                && 1 === count(preg_grep('/group mappings/', $errorLog))
            );
        }
        $throws = false;
        $unread = null;
    }
    // The roles and user groups of the person (fogproject#3711). Core gives an
    // empty list, and FOG 1.6 then deletes what is not in the new one.
    foreach (['roleUserAssoc', 'userGroupMembers'] as $table) {
        foreach (['SELECT `\w+` FROM', 'SELECT `\w+` AS `id` FROM'] as $read) {
            $given([], ['1']);
            $unread = "/^$read `$table`/";
            $check(
                "FOG cannot read $table, $read: refused, and nothing given by hand goes",
                0 === $signIn('kim') && $holds(['5'], ['8']) && [] === $records() && 1 === count(preg_grep('/was refused: /', $errorLog))
            );
        }
        $unread = null;
    }
    // The first read of the mapped groups fails, and the next one works. Then
    // it looks as if kim is in none of them.
    $admins = [99];
    $given([['role', '1']], ['1']);
    $before = ['SELECT `lgName`' => static function () {
        $GLOBALS['unread'] = '/^SELECT `lgName`/';
        $GLOBALS['before'] = ['SELECT `lgName`' => static function () {
            $GLOBALS['unread'] = null;
        }];
    }];
    $check('FOG cannot read the mapped groups: refused, and nothing goes', 0 === $signIn('kim') && $holds(['1', '5'], ['8']) && [['role', '1']] === $records());
    $unread = null;
    $before = [];

    // In no mapped group: what LDAP gave ends.
    $given([['role', '2'], ['usergroup', '7']], []);
    $servers[1]['groups']['cn=staff,dc=x']['member'] = ['uid=lee,dc=x'];
    $admins = [99];
    $before = ['DELETE FROM `ldapUserGrant`' => $comesBack('role', '4')];
    $check('the end of the rights: a restored role keeps its record', 0 === $signIn('kim') && [['role', '4']] === $records());
    $given([['role', '2'], ['usergroup', '7']], []);
    $servers[1]['groups']['cn=staff,dc=x']['member'] = ['uid=lee,dc=x'];
    $grantsFail = 'SELECT';
    $check('and when they cannot be read, every record stays', 0 === $signIn('kim') && $holds(['2', '5'], ['7', '8']) && [['role', '2'], ['usergroup', '7']] === $records());
    // Only the read under the lock fails.
    $given([['role', '2'], ['usergroup', '7']], []);
    $servers[1]['groups']['cn=staff,dc=x']['member'] = ['uid=lee,dc=x'];
    TableUser::$rows[3]['api'] = '1';
    TableDb::$credentials = ['apiTokens' => [30 => 3], 'oauthClients' => [31 => 3], 'userAuths' => [32 => 3]];
    $before = ['START TRANSACTION' => static function () {
        $GLOBALS['grantsFail'] = 'SELECT';
    }];
    $check(
        'only the roles, user groups and records stay then',
        0 === $signIn('kim') && [] === $before && $holds(['2', '5'], ['7', '8']) && [['role', '2'], ['usergroup', '7']] === $records()
        && 1 === count(preg_grep('/recorded grants/', $errorLog))
    );
    $check('the API access, tokens, clients and remembered sign-ins end', !TableUser::$rows[3]['api'] && [] === array_filter(TableDb::$credentials));
    $check('a sign-in took the API access, so a sign-in can give it back', 'signin' === TableUser::$rows[3]['apiOffBy']);
    $grantsFail = null;
    $check('and the next refused sign-in ends the rest', 0 === $signIn('kim') && $holds(['5'], ['8']) && [] === $records());

    // Under the lock one read decides about the roles and the records.
    $given([['role', '2'], ['usergroup', '7']], []);
    $servers[1]['groups']['cn=staff,dc=x']['member'] = ['uid=lee,dc=x'];
    $before = ['START TRANSACTION' => static function () {
        $GLOBALS['before'] = ['SELECT `lugTargetType`' => static function () {
            $GLOBALS['before'] = ['SELECT `lugTargetType`' => static function () {
                $GLOBALS['grantsFail'] = 'SELECT';
            }];
        }];
    }];
    $check('the roles and their records end together', 0 === $signIn('kim') && $holds(['5'], ['8']) && [] === $records());

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
