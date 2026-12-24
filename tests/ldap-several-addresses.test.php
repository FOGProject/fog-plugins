<?php
/**
 * One LDAP server entry can have several addresses, for copies of one
 * directory.
 *
 * FOG asks them in order, and goes on to the next one only when an address
 * gives no answer. Once the password of the person was sent to one address,
 * the sign-in never sends it to another one: a second address counts as a
 * second wrong password, and a proxy asks for approval on a phone again.
 *
 * Runs the real LDAP and LDAPPluginHook on the stand-ins of
 * tests/stubs/ldap-sign-in.php, on the current core and on FOG 1.6.
 *
 * Usage: php tests/ldap-several-addresses.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Plugins\LDAP\Items {
    // The check of the chain rule calls these two directly. $GLOBALS['chain']
    // is address => whether it has the rule. An address that is not in it is
    // down.
    function ldap_read($connection, ...$args)
    {
        $address = preg_replace('#^ldaps?://(.*):\d+$#', '$1', end($GLOBALS['connected']));
        $GLOBALS['probed'][] = $address;
        return isset($GLOBALS['chain'][$address]) ? [$GLOBALS['chain'][$address]] : false;
    }
    function ldap_get_entries($connection, $result)
    {
        return ['count' => 1, 0 => ['supportedcapabilities' => $result[0] ? ['count' => 1, 0 => LDAP::CHAIN_CAPABILITY] : ['count' => 0]]];
    }
}

namespace {
    require __DIR__ . '/stubs/ldap-sign-in.php';

    use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;
    use FOG\Plugins\LDAP\Items\LDAP;

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };

    $dn = 'uid=kim,dc=x';
    $guid = ['objectguid' => ['count' => 1, 0 => str_repeat('a', 16)]];
    $directory = $server;
    $directory['row'] = [
        'name' => 'one', 'address' => 'dc1,dc2', 'bindDN' => 'cn=svc', 'bindPwd' => 'svc',
        'displayNameOn' => '1', 'displayNameAttr' => 'cn', 'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn',
        'grpMemberAttr' => 'member', 'nestedGroups' => 'off'
    ] + $directory['row'];
    $directory['root'] = ['supportedcapabilities' => LDAP::AD_CAPABILITIES];
    $directory['passwords'] = ['cn=svc' => 'svc', $dn => 'secret'];
    $directory['names'] = ['kim' => [$dn], 'k\C3\ADm' => [$dn], 'other' => [$dn]];
    $directory['ids'] = [$dn => $guid + ['cn' => ['count' => 1, 0 => 'Kim K.']]];
    $directory['groups'] = ['cn=fog-admins,dc=x' => ['cn' => ['fog-admins'], 'member' => [$dn]]];

    /*
     * Starts again with one entry. $at is what is different at an address, and
     * $row what is different in the entry.
     */
    $start = static function (array $at = [], array $row = [], array $off = []) use ($directory) {
        $GLOBALS['servers'] = [1 => ['at' => $at, 'row' => $row + $directory['row']] + $directory];
        $GLOBALS['mapped'] = [1 => ['fog-admins']];
        $GLOBALS['down'] = $off;
        $GLOBALS['groupCodes'] = $GLOBALS['connected'] = $GLOBALS['calls'] = $GLOBALS['serverLog'] = $GLOBALS['errorLog'] = [];
        $GLOBALS['diagnostic'] = '';
        return new LDAP(1);
    };
    // The addresses that got a request, and those that got the password of kim.
    $asked = static function () {
        return array_values(array_unique(array_column($GLOBALS['calls'], 0)));
    };
    $got = static function () {
        $with = array_filter($GLOBALS['calls'], static function ($call) {
            return 'bind' === $call[1] && 'secret' === $call[2][1];
        });
        return array_values(array_unique(array_column($with, 0)));
    };
    // The DNs that entriesFor() gives, null, or the reason that it throws.
    $entries = static function ($LDAP) {
        try {
            $rows = $LDAP->entriesFor('kim');
            return null === $rows ? null : array_column($rows, 'dn');
        } catch (\Exception $e) {
            return $e->getMessage();
        }
    };
    $noBind = ['bindDN' => '', 'bindPwd' => ''];
    // A bind with this name gives this result.
    $fail = static function ($name, $code, $message = '') use ($directory) {
        return [
            'passwords' => [$name => 'not this one'] + $directory['passwords'],
            'bindCodes' => [$name => $code],
            'diagnostics' => [$name => $message]
        ];
    };
    $noLogon = '80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 51f, v4563';
    $badPassword = str_replace('51f', '52e', $noLogon);

    /*
     * The first address gives no answer before the password: the second one
     * accepts. A failed TLS connection is no answer (-1) to the first request.
     * Busy (51) and unavailable (52) count as no answer here.
     */
    $moves = ['is down' => [[], ['dc1']]];
    foreach ([-1, -5, 51, 52] as $code) {
        $moves["gives no answer to the bind account ($code)"] = [$fail('cn=svc', $code), []];
        $moves["gives no answer to the search for the person ($code)"] = [['codes' => ['kim' => $code], 'names' => ['kim' => false]], []];
    }
    $moves['has no logon server for the bind account'] = [$fail('cn=svc', 49, $noLogon), []];
    foreach ($moves as $what => list($at, $off)) {
        $LDAP = $start(['dc1' => $at], [], $off);
        $check("password: dc1 $what: dc2 accepts", [] === $LDAP->authLDAP('kim', 'secret'));
        $check("password: dc1 $what: only dc2 gets the password", ['dc2'] === $got());
        $check("password: dc1 $what: this is an answer", $LDAP->answered() && $LDAP->passwordProved());

        $LDAP = $start(['dc1' => $at], [], $off);
        $check("Kerberos: dc1 $what: dc2 accepts", [] === $LDAP->kerberosLookup('kim'));
        $check("Kerberos: dc1 $what: this is an answer", $LDAP->answered());
        $check("Kerberos: dc1 $what: the display name", 'Kim K.' === $LDAP->kerberosDisplayName('kim'));

        // On its own, with no sign-in before it.
        $LDAP = $start(['dc1' => $at], [], $off);
        $check("display name: dc1 $what: dc2 gives it", 'Kim K.' === $LDAP->getDisplayName('kim', 'secret'));
        $check("display name: dc1 $what: only dc2 gets the password", ['dc2'] === $got());

        $LDAP = $start(['dc1' => $at], [], $off);
        $check("other entries: dc1 $what: dc2 gives them", [$dn] === $entries($LDAP));

        // No address answers.
        $LDAP = $start(['dc1' => $at, 'dc2' => $at], [], $off ? ['dc1', 'dc2'] : []);
        $check("password: both: dc1 $what: refused", false === $LDAP->authLDAP('kim', 'secret') && [] === $got());
        $check("password: both: dc1 $what: no answer", !$LDAP->answered());
        $check("Kerberos: both: dc1 $what: no answer", false === $LDAP->kerberosLookup('kim') && !$LDAP->answered());
        $check("other entries: both: dc1 $what: the reason", 0 === strpos($entries($LDAP), $off ? 'the server is down' : 'the search failed with LDAP error'));
    }
    // The certificate is checked against the name in this URL.
    $LDAP = $start([], ['port' => '636', 'isLdaps' => '1'], ['dc1']);
    $LDAP->authLDAP('kim', 'secret');
    $check('LDAPS connects to the address in use', ['ldaps://dc2:636'] === $GLOBALS['connected']);
    $LDAP = $start([], ['address' => '[fe80::1],[fe80::2]'], ['[fe80::1]']);
    $check('an IPv6 address in brackets', [] === $LDAP->authLDAP('kim', 'secret') && ['[fe80::2]'] === $got());

    /*
     * Without a bind account the root entry is read before the password.
     */
    foreach ([-1, -5, 51, 52] as $code) {
        foreach (['authLDAP' => [], 'getDisplayName' => 'Kim K.'] as $method => $answer) {
            $LDAP = $start(['dc1' => ['rootError' => $code]], $noBind);
            $check("$method, no bind account: no root entry ($code): dc2 answers", $answer === $LDAP->$method('kim', 'secret'));
            $check("$method, no bind account: no root entry ($code): only dc2 gets the password", ['dc2'] === $got());
        }
    }
    foreach ([1, 8, 32, 50, 53] as $code) {
        $LDAP = $start(['dc1' => ['rootError' => $code]], $noBind);
        $check("no bind account: a refused root entry ($code) is an answer", [] === $LDAP->authLDAP('kim', 'secret') && ['dc1'] === $got());
    }
    $LDAP = $start(['dc1' => ['rootError' => -1], 'dc2' => ['rootError' => -1]], $noBind);
    $check('no bind account: no address answers', false === $LDAP->authLDAP('kim', 'secret') && [] === $got() && !$LDAP->answered());
    $LDAP = $start([], $noBind, ['dc1']);
    $check('no bind account: dc1 is down', [] === $LDAP->authLDAP('kim', 'secret') && ['dc2'] === $got());

    /*
     * An answer stops, whether or not it is definite about the person.
     */
    $stops = [
        'refuses the bind account' => [$fail('cn=svc', 49), false],
        'refuses the bind account, with a message' => [$fail('cn=svc', 49, $badPassword), false],
        'has no such person' => [['names' => []], true],
        'has two entries for the name' => [['names' => ['kim' => [$dn, 'uid=kim,ou=b,dc=x']]], false],
        'stops the search at two entries with no answer' => [['names' => ['kim' => [$dn, 'uid=kim,ou=b,dc=x']], 'codes' => ['kim' => -5]], false]
    ];
    foreach ([1, 8, 53] as $code) {
        $stops["gives error $code for the bind account"] = [$fail('cn=svc', $code), false];
        $stops["gives error $code for the search"] = [['codes' => ['kim' => $code], 'names' => ['kim' => false]], false];
    }
    foreach ($stops as $what => list($at, $definite)) {
        foreach (['authLDAP' => ['kim', 'secret'], 'kerberosLookup' => ['kim']] as $method => $typed) {
            $LDAP = $start(['dc1' => $at]);
            $check("$method: dc1 $what: refused", false === $LDAP->$method(...$typed));
            $check("$method: dc1 $what: dc2 is not asked", ['dc1'] === $asked() && [] === $got());
            $check("$method: dc1 $what: answered()", $definite === $LDAP->answered());
        }
    }
    $LDAP = $start(['dc1' => $fail('cn=svc', 53)]);
    $check('other entries: another error stops', 'the search failed with LDAP error 53' === $entries($LDAP) && ['dc1'] === $asked());
    $LDAP = $start(['dc1' => ['anonymous' => 1]], $noBind);
    $check('other entries: a server that does not permit it stops', null === $entries($LDAP) && ['dc1'] === $asked());
    $LDAP = $start([], ['port' => '10389']);
    $check('an excluded port is an answer', false === $LDAP->authLDAP('kim', 'secret') && $LDAP->answered());
    $check('an excluded port is one log line', 1 === count($GLOBALS['serverLog']) && [] === $GLOBALS['connected']);

    /*
     * One address: busy and unavailable refuse, as always, and each log line
     * has the name of the method that the caller used.
     */
    $refusals = [
        'the bind account is refused' => [['cn=svc', 49], []],
        'the bind account gets busy' => [['cn=svc', 51], []],
        'the bind account gets unavailable' => [['cn=svc', 52], []],
        'the bind account has no password' => [['cn=svc', 49], ['bindPwd' => '']],
        'the password is refused' => [[$dn, 49], []],
        'the password is refused, no bind account' => [[$dn, 49], $noBind]
    ];
    foreach (['authLDAP' => ['kim', 'secret'], 'getDisplayName' => ['kim', 'secret'], 'kerberosLookup' => ['kim']] as $method => $typed) {
        foreach ($refusals as $what => list($bind, $row)) {
            if ('kerberosLookup' === $method && $dn === $bind[0]) {
                continue;
            }
            $LDAP = $start(['dc1' => $fail(...$bind)], ['address' => 'dc1'] + $row);
            $check("one address, $method: $what: refused", false === $LDAP->$method(...$typed));
            // The stand-in loads the class as RealLDAP.
            $names = preg_replace('/^Plugin FOG.Plugins.LDAP.Items.RealLDAP::(.*?)\(\).*$/s', '$1', $GLOBALS['serverLog']);
            $check("one address, $method: $what: the log names " . implode(', ', $names), [$method] === $names);
        }
    }

    /*
     * The password reached dc1. Nothing after that goes to dc2.
     */
    $sent = [
        'refuses the password' => [$fail($dn, 49), true],
        'gives no answer to the password (-5)' => [$fail($dn, -5), false],
        'gives no answer to the password (-1)' => [$fail($dn, -1), false],
        'is busy for the password' => [$fail($dn, 51), false],
        'is unavailable for the password' => [$fail($dn, 52), false],
        'has no logon server for the person' => [$fail($dn, 49, $noLogon), false]
    ];
    foreach ($sent as $what => list($at, $definite)) {
        foreach (['a bind account' => [], 'no bind account' => $noBind] as $how => $row) {
            $LDAP = $start(['dc1' => $at], $row);
            $check("$how: dc1 $what: refused", false === $LDAP->authLDAP('kim', 'secret'));
            $check("$how: dc1 $what: only dc1 gets the password", ['dc1'] === $got() && ['dc1'] === $asked());
            $check("$how: dc1 $what: answered()", $definite === $LDAP->answered());
            // The check for another person has no password of kim in it.
            if (!$row) {
                $GLOBALS['down'] = ['dc1'];
                $GLOBALS['calls'] = [];
                $check("$how: dc1 $what: the other entries come from dc2", [$dn] === $entries($LDAP) && [] === $got());
            }
            $LDAP = $start(['dc1' => $at], $row);
            $check("$how: the display name: dc1 $what", false === $LDAP->getDisplayName('kim', 'secret') && ['dc1'] === $got());
        }
    }
    // The second and third format of the name, and the bind with the DN that
    // the search found.
    foreach (['kim@x', 'x\kim'] as $format) {
        $LDAP = $start(['dc1' => array_replace_recursive($fail($format, -5), $fail($dn, 49))], $noBind);
        $check("no answer to $format: only dc1 gets the password", false === $LDAP->authLDAP('kim', 'secret') && ['dc1'] === $got());
    }
    $LDAP = $start(['dc1' => [
        'passwords' => ['kim@x' => 'secret'], 'names' => ['kim' => ['cn=Kim,dc=x']], 'bindCodes' => ['cn=Kim,dc=x' => -5]
    ]], $noBind);
    $check('no answer to the DN that the search found: only dc1 gets the password', false === $LDAP->authLDAP('kim', 'secret') && ['dc1'] === $got());
    // No bind account: the person is proved, and the search then stalls.
    $LDAP = $start(['dc1' => ['codes' => ['kim' => -5], 'names' => ['kim' => false]]], $noBind);
    $check('the search after the password gives no answer: only dc1', false === $LDAP->authLDAP('kim', 'secret') && ['dc1'] === $got());
    // The group search.
    foreach (['authLDAP' => ['kim', 'secret'], 'kerberosLookup' => ['kim']] as $method => $typed) {
        $LDAP = $start([], ['useGroupMatch' => '1']);
        $GLOBALS['groupCodes'] = [-5];
        $check("$method: a group search that stalls refuses at this entry", false === $LDAP->$method(...$typed) && ['dc1'] === $asked() && !$LDAP->answered());
    }

    /*
     * The lookups after the sign-in stay at the address that got the password.
     */
    $later = [
        'getDisplayName' => [['kim', 'secret'], 'Kim K.', false],
        'otherNameRefusal' => [['other', 'secret'], '', 'the directory could not look up the name of the FOG account'],
        'listsController' => [['dc9', 'secret'], true, false]
    ];
    foreach ($later as $method => list($typed, $answer, $failed)) {
        foreach (['a bind account' => [], 'no bind account' => $noBind] as $how => $row) {
            // dc1 comes back after the sign-in.
            $LDAP = $start([], $row, ['dc1']);
            $GLOBALS['servers'][1]['controllers'] = ['dc9'];
            $LDAP->authLDAP('kim', 'secret');
            $GLOBALS['down'] = [];
            $check("$method, $how: dc1 comes back: dc2 answers", $answer === $LDAP->$method(...$typed));
            $check("$method, $how: dc1 comes back: it gets nothing", ['dc2'] === $got() && ['dc2'] === $asked());

            // dc1 accepts, and then gives no answer, or is down.
            foreach (['a silent dc1' => [], 'dc1 is down' => ['dc1']] as $what => $off) {
                $LDAP = $start([], $row);
                $GLOBALS['servers'][1]['controllers'] = ['dc9'];
                $LDAP->authLDAP('kim', 'secret');
                $name = $row ? $dn : 'cn=svc';
                $GLOBALS['servers'][1]['at']['dc1'] = $fail($name, -5);
                $GLOBALS['down'] = $off;
                $check("$method, $how: $what: it fails", $failed === $LDAP->$method(...$typed));
                $check("$method, $how: $what: dc2 gets nothing", ['dc1'] === $got() && ['dc1'] === $asked());
            }
        }
        if ('getDisplayName' !== $method) {
            $LDAP = $start([], [], ['dc1']);
            $GLOBALS['servers'][1]['controllers'] = ['dc9'];
            $LDAP->kerberosLookup('kim');
            $GLOBALS['down'] = [];
            $check("$method: Kerberos: it asks where the person was found", $answer === $LDAP->$method($typed[0]) && ['dc2'] === $asked());
        }
    }
    // Each sign-in starts again.
    $LDAP = $start([], [], ['dc1']);
    $LDAP->authLDAP('kim', 'secret');
    $GLOBALS['down'] = ['dc2'];
    $check('the next sign-in on the same object starts at the first address', [] === $LDAP->authLDAP('kim', 'secret') && ['dc2', 'dc1'] === $got());

    /*
     * dc1 did not give its root entry, so its kind is a guess. dc2 is Active
     * Directory, and gives the ID.
     */
    foreach (['authLDAP' => ['kim', 'secret'], 'kerberosLookup' => ['kim']] as $method => $typed) {
        $LDAP = $start(['dc1' => ['root' => [], 'codes' => ['kim' => -5], 'names' => ['kim' => false]]]);
        $LDAP->$method(...$typed);
        $check("$method: the kind of dc1 does not count at dc2", 0 === strpos($LDAP->signedInID(), 'ad:') && !$LDAP->rootUnread());
    }

    /*
     * How long each request waits for an answer: address, request, name of the
     * bind, seconds.
     */
    $waits = static function () {
        return array_map(static function ($call) {
            return implode(' ', array_filter([$call[0], $call[1], $call[2][0] ?? '', $call[3]], 'strlen'));
        }, $GLOBALS['calls']);
    };
    $groups = ['useGroupMatch' => '1'];
    $expected = [
        'a bind account' => [[], [
            'bind cn=svc 10', 'root 10', 'search 10', "bind $dn 60", 'bind cn=svc 60', 'search 60'
        ]],
        'no bind account' => [$noBind, [
            'root 10', "bind $dn 60", "bind $dn 60", "bind $dn 60", 'root 60', 'search 60', 'search 60'
        ]]
    ];
    foreach ($expected as $how => list($row, $requests)) {
        $LDAP = $start([], $row + $groups);
        $LDAP->authLDAP('kim', 'secret');
        $want = preg_replace('/^/', 'dc1 ', $requests);
        $check("$how: the limits: " . implode(', ', $waits()), $want === $waits());
        $GLOBALS['calls'] = [];
        $LDAP->getDisplayName('kim', 'secret');
        $LDAP->otherNameRefusal('other', 'secret');
        $LDAP->listsController('dc9', 'secret');
        $check("$how: 60 seconds after the password", $GLOBALS['calls'] && [60] === array_values(array_unique(array_column($GLOBALS['calls'], 3))));

        // One address: the same requests as always, each with 60 seconds.
        $LDAP = $start([], ['address' => 'dc1'] + $row + $groups);
        $LDAP->authLDAP('kim', 'secret');
        $want = preg_replace('/ 10$/', ' 60', $want);
        // Nothing reads the root entry before the password.
        $want = $row ? array_slice($want, 1) : $want;
        $check("one address, $how: the limits: " . implode(', ', $waits()), $want === $waits());
    }
    $LDAP = $start([], $groups);
    $LDAP->kerberosLookup('kim');
    $check('Kerberos: the limits', ['dc1 bind cn=svc 10', 'dc1 root 10', 'dc1 search 10', 'dc1 search 60'] === $waits());
    $LDAP = $start([], ['address' => 'dc1'] + $groups);
    $LDAP->kerberosLookup('kim');
    $check('one address, Kerberos: the limits', ['dc1 bind cn=svc 60', 'dc1 root 60', 'dc1 search 60', 'dc1 search 60'] === $waits());
    $LDAP = $start([], [], ['dc1']);
    $entries($LDAP);
    $check('other entries: 3 seconds', ['dc2 bind cn=svc 3', 'dc2 root 3', 'dc2 search 3'] === $waits());

    /*
     * A first sign-in while an entry with two addresses is down: the server
     * that accepts must list both.
     */
    $lists = [
        'both' => [['dc1', 'dc2'], 'dc1,dc2', true],
        'the first only' => [['dc1'], 'dc1,dc2', false],
        'the second only' => [['dc2'], 'dc1,dc2', false],
        'one address' => [['dc1'], 'dc1', true],
        'none' => [[], 'dc1', false],
        'no address' => [[''], ' , ', false]
    ];
    foreach ($lists as $what => list($controllers, $address, $accepted)) {
        $start([], [], ['dc1', 'dc2', '']);
        $GLOBALS['servers'][1]['row']['address'] = $address;
        $GLOBALS['servers'][1]['row']['userNamAttr'] = 'samaccountname';
        $GLOBALS['servers'][2] = $GLOBALS['servers'][1];
        $GLOBALS['servers'][2]['controllers'] = $controllers;
        $GLOBALS['servers'][2]['row'] = ['name' => 'two', 'address' => 'dc3'] + $GLOBALS['servers'][1]['row'];
        $GLOBALS['settings'] = [];
        TableUser::$rows = TableDb::$links = [];
        $account = $authenticated = null;
        (new LDAPPluginHook())->checkAddUser(
            ['username' => 'kim', 'password' => 'secret', 'user' => &$account, 'authenticated' => &$authenticated]
        );
        $check("a first sign-in, the directory lists $what", $accepted === (bool)$authenticated);
    }

    /*
     * The list, and what save() stores or refuses.
     */
    $save = static function (array $row) use ($start) {
        $GLOBALS['savedRows'] = $GLOBALS['probed'] = [];
        $LDAP = $start([], ['tlsVerify' => 'inherit', 'tlsCaCert' => ''] + $row);
        try {
            $LDAP->save();
        } catch (\Exception $e) {
            return 'refused: ' . $e->getMessage();
        }
        return $GLOBALS['savedRows'][0]['address'];
    };
    $long = str_repeat('a', 126) . 'b';
    foreach ([
        'dc1' => 'dc1',
        ' dc1 ' => 'dc1',
        'dc2, dc1' => 'dc2,dc1',
        ',dc1,, ,dc2,' => 'dc1,dc2',
        'dc1,DC1,dc2,dc1' => 'dc1,dc2',
        'DC1.example.com,dc1.EXAMPLE.com' => 'DC1.example.com',
        '10.0.0.1,10.0.0.2' => '10.0.0.1,10.0.0.2',
        '[fe80::1], [FE80::1],[fe80::2]' => '[fe80::1],[fe80::2]',
        // 255 characters, and more than that before the list is clean.
        "$long, " . strrev($long) . ',' => "$long," . strrev($long)
    ] as $typed => $stored) {
        $answer = $save(['address' => $typed]);
        $check("'$typed' is stored as '$answer'", $stored === $answer);
    }
    $few = 'An LDAP server needs at least one address';
    $form = '"%s" is not a host name or an IP address';
    foreach ([
        '' => $few,
        ' , ,' => $few,
        'dc 1' => sprintf($form, 'dc 1'),
        "dc1,dc2\tdc3" => sprintf($form, "dc2\tdc3"),
        'dc1,dc2/x' => sprintf($form, 'dc2/x'),
        'ldap://dc1' => sprintf($form, 'ldap://dc1'),
        'dc1,LDAPS:dc2' => sprintf($form, 'LDAPS:dc2'),
        "$long," . strrev($long) . 'c' => 'The list of LDAP server addresses must be 255 characters or fewer'
    ] as $typed => $reason) {
        $answer = $save(['address' => $typed, 'nestedGroups' => 'chain']);
        $check("'$typed': $answer", "refused: $reason" === $answer);
        $check("'$typed': FOG does not connect", [] === $GLOBALS['connected']);
    }

    /*
     * The chain rule: each address that answers must have it.
     */
    foreach ([
        'both have it' => [['dc1' => true, 'dc2' => true], true, 0],
        'the first is down' => [['dc2' => true], true, 1],
        'the second is down' => [['dc1' => true], true, 1],
        'both are down' => [[], true, 1],
        'the first does not have it' => [['dc1' => false, 'dc2' => true], false, 0],
        'the second does not have it' => [['dc1' => true, 'dc2' => false], false, 0],
        'the first is down, the second does not have it' => [['dc2' => false], false, 0]
    ] as $what => list($rule, $stored, $lines)) {
        $GLOBALS['chain'] = $rule;
        $answer = $save(['address' => 'dc1, dc2', 'nestedGroups' => 'chain']);
        $check("chain: $what", $stored === ('dc1,dc2' === $answer));
        $check("chain: $what: the log", $lines === count(preg_grep('/unverified/', $GLOBALS['serverLog'])));
    }

    if (!$old) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
        $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);
    }
    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
