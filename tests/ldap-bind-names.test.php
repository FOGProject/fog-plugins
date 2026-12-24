<?php
/**
 * Which names a directory sign-in binds with, and that the password is proved
 * against the entry whose ID and groups count.
 *
 * With a bind account the entry is found first, whether or not group matching
 * is on. Without one the server gets the username in a bind: as a DN, and with
 * the domain of the search base. A name with an @, such as a
 * userPrincipalName, has its domain, so none is added.
 *
 * Runs the real LDAP class on tests/stubs/ldap-sign-in.php. The server there
 * accepts the DN, the userPrincipalName and DOMAIN\name, as Active Directory
 * does.
 *
 * Usage: php tests/ldap-bind-names.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Plugins\LDAP\Tests {
    require __DIR__ . '/stubs/ldap-sign-in.php';

    use FOG\Plugins\LDAP\Items\LDAP;

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label " . json_encode($GLOBALS['binds']) . "\n";
        }
    };
    // Kim is in a lower OU. The userPrincipalName of Lee has another domain.
    $kim = 'cn=kim,ou=staff,dc=x,dc=y';
    $lee = 'cn=lee,ou=staff,dc=x,dc=y';
    $servers = [1 => $server];
    $servers[1]['passwords'] = [
        'cn=svc' => 'svc',
        $kim => 'kim pw', 'kim@x.y' => 'kim pw', 'x.y\kim' => 'kim pw',
        $lee => 'lee pw', 'long.name@corp.test' => 'lee pw', 'x.y\lee' => 'lee pw'
    ];
    $id = static function ($digit) {
        return ['entryuuid' => ['count' => 1, str_repeat($digit, 8) . '-0000-4000-8000-000000000000']];
    };
    $servers[1]['ids'] = [$kim => $id('1'), $lee => $id('2')];
    $names = [
        'sAMAccountName' => ['kim' => [$kim], 'lee' => [$lee]],
        'userPrincipalName' => ['kim@x.y' => [$kim], 'long.name@corp.test' => [$lee]],
        // The mail address of Lee is the userPrincipalName of Kim.
        'mail' => ['kim@x.y' => [$lee]]
    ];
    $built = ['sAMAccountName' => 'samaccountname', 'userPrincipalName' => 'userprincipalname', 'mail' => 'mail'];
    foreach (
        [
            ['sAMAccountName', 'kim', 'kim pw', $kim, $kim],
            ['sAMAccountName', 'kim', 'lee pw', '', ''],
            ['sAMAccountName', 'kim@x.y', 'kim pw', '', ''],
            ['userPrincipalName', 'kim@x.y', 'kim pw', $kim, $kim],
            ['userPrincipalName', 'kim@x.y', 'lee pw', '', ''],
            ['userPrincipalName', 'long.name@corp.test', 'lee pw', $lee, $lee],
            ['userPrincipalName', 'long.name@corp.test', 'kim pw', '', ''],
            // The server binds Kim, and the search finds Lee.
            ['mail', 'kim@x.y', 'kim pw', '', ''],
            // Only the search knows this name, so it needs a bind account.
            ['mail', 'kim@x.y', 'lee pw', $lee, '']
        ] as list($attribute, $typed, $pass, $withAccount, $without)
    ) {
        foreach ([true, false] as $account) {
            foreach (['0', '1'] as $match) {
                $servers[1]['names'] = $names[$attribute];
                $servers[1]['row'] = [
                    'userNamAttr' => $attribute, 'searchDN' => 'dc=x,dc=y', 'useGroupMatch' => $match,
                    'bindDN' => $account ? 'cn=svc' : '', 'bindPwd' => $account ? 'svc' : ''
                ] + $servers[1]['row'];
                $binds = [];
                $LDAP = new LDAP(1);
                $LDAP->authLDAP($typed, $pass);
                $want = $account ? $withAccount : $without;
                $in = "$attribute, $typed, $pass, matching $match, " . ($account ? 'a bind account' : 'no bind account');
                $check("$in: who it is", $want === $LDAP->signedInDN());
                $check("$in: the password is proved", ('' !== $want) === $LDAP->passwordProved());
                $check("$in: the ID of that entry", ('' === $want ? '' : 'uuid:' . $servers[1]['ids'][$want]['entryuuid'][0]) === $LDAP->signedInID());
                if ('' !== $want) {
                    $check("$in: a bind as that entry", in_array($want, $binds, true));
                }
                if ($account) {
                    $check("$in: no name is guessed", [] === array_diff($binds, ['cn=svc', $kim, $lee]));
                    continue;
                }
                $name = false === strpos($typed, '@') ? "$typed@x.y" : $typed;
                $check(
                    "$in: the names",
                    [] === array_diff($binds, ["$built[$attribute]=$typed,dc=x,dc=y", $name, "x.y\\$typed", $kim, $lee])
                        && in_array($name, $binds, true)
                );
            }
        }
    }

    // The display name asks the server again, with the same names.
    $servers[1]['names'] = $names['userPrincipalName'];
    $servers[1]['ids'][$kim]['displayname'] = ['count' => 1, 'Kim K.'];
    foreach (['cn=svc' => 'svc', '' => ''] as $bindDN => $bindPwd) {
        $servers[1]['row'] = [
            'userNamAttr' => 'userPrincipalName', 'bindDN' => $bindDN, 'bindPwd' => $bindPwd,
            'displayNameOn' => '1', 'displayNameAttr' => 'displayName'
        ] + $servers[1]['row'];
        $binds = [];
        $check("the display name, bind account '$bindDN'", 'Kim K.' === (new LDAP(1))->getDisplayName('kim@x.y', 'kim pw'));
    }

    // With no value to give, the user name stands in, with no notice. An
    // empty attribute name asks the directory nothing.
    $notices = [];
    set_error_handler(function ($level, $message) use (&$notices) {
        if (error_reporting() & $level) {
            $notices[] = $message;
        }
        return true;
    });
    unset($servers[1]['ids'][$kim]['displayname']);
    $check('an entry with no display name gives the user name', 'kim@x.y' === (new LDAP(1))->getDisplayName('kim@x.y', 'kim pw'));
    $servers[1]['row'] = ['displayNameAttr' => ' '] + $servers[1]['row'];
    $binds = [];
    $check('an empty display name attribute gives the user name', 'kim@x.y' === (new LDAP(1))->getDisplayName(' kim@x.y ', 'kim pw'));
    $check('an empty display name attribute makes no bind', [] === $binds);
    restore_error_handler();
    $check('no notice: ' . implode('; ', $notices), [] === $notices);

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
