<?php
/**
 * A directory that stops answering during the group search takes no rights.
 *
 * A part of the groups signed the person in, and the sync then removed what
 * was missing. No answer (-5, -1) now refuses at that server and writes
 * nothing. Every other error of a search behaves as before.
 *
 * Runs the real LDAP and LDAPPluginHook on the stand-ins of
 * tests/stubs/ldap-sign-in.php.
 *
 * Usage: php tests/ldap-group-search-stall.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    require __DIR__ . '/stubs/ldap-sign-in.php';

    use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };

    $dn = 'uid=kim,ou=people,dc=x';
    $directory = $server;
    $directory['row'] = [
        'name' => 'dc', 'bindDN' => 'cn=svc', 'bindPwd' => 'svc', 'useGroupMatch' => '1', 'allowapi' => '1',
        'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn', 'grpMemberAttr' => 'member', 'nestedGroups' => 'off'
    ] + $directory['row'];
    $directory['passwords'] = ['cn=svc' => 'svc', $dn => 'secret'];
    $directory['names'] = ['kim' => [$dn]];
    $directory['groups'] = [
        'cn=fog-admins,dc=x' => ['cn' => ['fog-admins'], 'member' => [$dn]],
        'cn=printers,dc=x' => ['cn' => ['printers'], 'member' => [$dn]]
    ];
    $start = static function () use ($directory) {
        $GLOBALS['servers'] = [1 => $directory];
        $GLOBALS['mapped'] = [1 => ['fog-admins', 'printers']];
        $GLOBALS['roleRows'] = [['target' => '2']];
        $GLOBALS['admins'] = [2];
        $GLOBALS['settings'] = $GLOBALS['groupCodes'] = $GLOBALS['down'] = [];
        TableUser::$rows = [3 => [
            'id' => 3, 'name' => 'kim', 'authsource' => 'ldap', 'password' => 'x', 'display' => 'Old',
            // A sign-in turned it off, so a sign-in can turn it on.
            'api' => '0', 'apiOffBy' => 'signin', 'roles' => ['1', '5'], 'usergroups' => ['7', '8']
        ]];
        TableDb::$links = [];
        TableDb::$grants = [3 => [['role', '1'], ['usergroup', '7']]];
        TableDb::$credentials = [];
    };
    $state = static function () {
        return [TableUser::$rows, TableDb::$links, TableDb::$grants, TableDb::$credentials];
    };
    $in = static function ($kerberos) {
        $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = [];
        if ($kerberos) {
            $foreign = false;
            $account = LDAPPluginHook::provisionFromDirectory('kim', static function ($LDAP) {
                return [
                    'matched' => $LDAP->kerberosLookup('kim'),
                    'display' => static function () {
                        return $GLOBALS['displayAnswer'] ?? '';
                    },
                    'refusal' => [$LDAP, 'otherNameRefusal'],
                    'lists' => [$LDAP, 'listsController']
                ];
            }, $foreign);
            return $account ? (int)$account->get('id') : 0;
        }
        $account = $authenticated = null;
        (new LDAPPluginHook())->checkAddUser(
            ['username' => 'kim', 'password' => 'secret', 'user' => &$account, 'authenticated' => &$authenticated]
        );
        return $authenticated ? (int)$account->get('id') : 0;
    };

    /*
     * One case for each place where a part of the groups can come from. The
     * codes are those of the group searches, in order. The error goes last.
     */
    $sources = [
        // A name mapped by DN makes the search by membership run too.
        'the search by membership' => [['mapped' => ['fog-admins', 'cn=team,dc=x']], [0]],
        // The first search fails, so each group is checked by itself.
        'the check of one group' => [[], [1, 0, 0]],
        'level 1 of the nested walk' => [['nested' => 'expand'], [0]],
        'the first search' => [[], []]
    ];
    foreach (['password' => false, 'Kerberos' => true] as $how => $kerberos) {
        foreach ($sources as $source => [$setup, $before]) {
            $prepare = static function ($code) use ($start, $setup, $before) {
                $start();
                $GLOBALS['mapped'][1] = $setup['mapped'] ?? $GLOBALS['mapped'][1];
                $GLOBALS['servers'][1]['row']['nestedGroups'] = $setup['nested'] ?? 'off';
                $GLOBALS['groupCodes'] = array_merge($before, [$code]);
            };
            foreach ([-5, -1] as $code) {
                $prepare($code);
                $stored = $state();
                $got = $in($kerberos);
                $check("$how: error $code in $source refuses", 0 === $got);
                $check("$how: error $code in $source changes nothing", $stored === $state());
                $check("$how: error $code in $source ran the search", [] === $GLOBALS['groupCodes']);
            }
            // Another error: the sign-in goes on with what it has, as before.
            // The first search has another one after it, which succeeds.
            $prepare(1);
            $check("$how: another error in $source signs in", 3 === $in($kerberos));
            $row = TableUser::$rows[3];
            $check("$how: another error in $source syncs the rights", ['5', '2'] === array_values($row['roles'])
                && ['8'] === array_values($row['usergroups']) && '1' === $row['api']);
            $prepare(1);
            TableUser::$rows[3]['apiOffBy'] = '';
            $in($kerberos);
            $row = TableUser::$rows[3];
            $check("$how: another error in $source: an off by an administrator stays", ['5', '2'] === array_values($row['roles'])
                && '0' === $row['api'] && '' === $row['apiOffBy']);
        }
        // The next server is still asked.
        $start();
        $GLOBALS['servers'][2] = $directory;
        $GLOBALS['servers'][2]['row'] = ['address' => 'dc2', 'name' => 'two'] + $directory['row'];
        $GLOBALS['mapped'][2] = ['fog-admins'];
        $GLOBALS['groupCodes'] = [-5];
        $GLOBALS['granted'] = [];
        $check("$how: the next server signs the person in", 3 === $in($kerberos) && [2] === $GLOBALS['granted']);
    }

    // The display name is read after the groups. It answers false when that fails.
    $start();
    $GLOBALS['displayAnswer'] = false;
    $check('a failed display name lookup signs in', 3 === $in(true));
    $check('a failed display name lookup keeps the stored name', 'Old' === TableUser::$rows[3]['display']);
    $start();
    TableUser::$rows[3]['display'] = '';
    $in(true);
    $check('with no stored name, the user name stands in', 'kim' === TableUser::$rows[3]['display']);
    unset($GLOBALS['displayAnswer']);
    // The server can go down after the groups are read.
    $start();
    $GLOBALS['servers'][1]['row'] = ['displayNameOn' => '1', 'displayNameAttr' => 'cn'] + $directory['row'];
    $GLOBALS['down'] = [$directory['row']['address']];
    $check('a server that is down gives no display name', false === (new \FOG\Plugins\LDAP\Items\LDAP(1))->getDisplayName('kim', 'secret'));

    echo $n . ' checks, ' . $fails . " failed\n";
    exit($fails ? 1 : 0);
}
