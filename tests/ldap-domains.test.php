<?php
/**
 * Sign-in with a domain: which one server is asked, and which account it is.
 *
 * Runs the real LDAPPluginHook, LDAPKerberos, LDAP and LDAPIdentity on the
 * stand-ins of tests/stubs/ldap-sign-in.php, on the current core and on FOG
 * 1.6:
 *
 *   - the password goes to the server of the domain, and to no other one;
 *   - a name that says no domain goes to no server;
 *   - nobody gets the account of another person: a link and an ID count for
 *     their own server only, and an old account without a link needs a proof;
 *   - Kerberos needs exactly one domain for a realm;
 *   - with no domain, or one, a sign-in works as before;
 *   - which domain a server can store, and who can store it;
 *   - a domain that would lock out every administrator, or the person who
 *     saves it, is not stored.
 *
 * Usage: php tests/ldap-domains.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Plugins\LDAP\Util {
    function error_log($line)
    {
        $GLOBALS['kerberosLog'][] = $line;
    }
    function session_status()
    {
        return PHP_SESSION_ACTIVE;
    }
    function session_regenerate_id($delete)
    {
    }
}

namespace {
    // Core's own pattern for a username.
    define('FOG_STUB_PATTERN', '/(?=^.{3,50}$)^(?!.*[_\s\-\.]{2,})[\w0-9][\w0-9\s\-\.@]*[\w0-9]$/i');
    require __DIR__ . '/stubs/ldap-sign-in.php';
    require dirname(__DIR__) . '/ldap/src/Util/LDAPKerberos.php';

    use FOG\Audit\Audit;
    use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;
    use FOG\Plugins\LDAP\Items\LDAP;
    use FOG\Plugins\LDAP\Util\LDAPKerberos;

    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    $id = static function ($digit) {
        return 'uuid:' . str_repeat($digit, 8) . '-0000-4000-8000-000000000000';
    };
    list($one, $two, $three) = [$id('1'), $id('2'), $id('3')];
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
    // The accounts as name => auth source, from id 3 on.
    $accounts = static function (array $names) {
        TableUser::$rows = [];
        foreach ($names as $name => $source) {
            $i = 3 + count(TableUser::$rows);
            TableUser::$rows[$i] = ['id' => $i, 'name' => (string)$name, 'authsource' => $source, 'password' => 'x', 'display' => ''];
        }
    };
    $links = static function () {
        $rows = array_map(static function ($row) {
            return [$row['server'], $row['external'], $row['user']];
        }, TableDb::$links);
        sort($rows);
        return $rows;
    };
    // What every sign-in starts with.
    $given = static function (array $dcs, array $names = [], array ...$rows) use ($accounts) {
        $GLOBALS['servers'] = $dcs;
        $accounts($names);
        TableDb::$links = TableDb::$pasts = [];
        foreach ($rows as $row) {
            TableDb::link(...$row);
        }
        newRequest();
    };
    // The addresses that got the password of the person, and all addresses.
    $told = static function () {
        $sent = array_filter($GLOBALS['calls'], static function ($call) {
            return 'bind' === $call[1] && 'secret' === ($call[2][1] ?? '');
        });
        return array_values(array_unique(array_column($sent, 0)));
    };
    $asked = static function () {
        return array_values(array_unique(array_column($GLOBALS['calls'], 0)));
    };
    /*
     * Signs in. The result is the name of the account, 'refused', or 'local'
     * when core compares the password itself.
     */
    $signIn = static function ($name, $chosen = '') {
        $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = Audit::$rows = $GLOBALS['calls'] = $GLOBALS['searched'] = [];
        if ('' === $chosen) {
            $user = $authenticated = null;
            (new LDAPPluginHook())->checkAddUser(
                ['username' => $name, 'password' => 'secret', 'user' => &$user, 'authenticated' => &$authenticated]
            );
            if ($authenticated) {
                return $user->get('name');
            }
            return null === $user ? 'local' : 'refused';
        }
        // The login page will hand the chosen domain over like this.
        $foreign = false;
        $user = LDAPPluginHook::provisionFromDirectory($name, static function ($LDAP, $sent = 'no name') {
            return [
                'matched' => $LDAP->authLDAP($sent, 'secret'),
                'display' => static function () use ($sent) {
                    return $sent;
                },
                'refusal' => static function ($other) use ($LDAP) {
                    return $LDAP->otherNameRefusal($other, 'secret');
                },
                'lists' => static function () {
                    return false;
                }
            ];
        }, $foreign, $chosen);
        return $user ? $user->get('name') : ($foreign ? 'local' : 'refused');
    };
    $log = static function ($reason) {
        return 1 === count($GLOBALS['errorLog'])
            && false !== strpos($GLOBALS['errorLog'][0], $reason);
    };
    $names = static function () {
        return array_column(TableUser::$rows, 'name');
    };
    $before = $groupCodes = [];

    /*
     * A Kerberos sign-in ends the request, so it runs in a child.
     */
    if ('kerberos' === ($argv[1] ?? '')) {
        $realms = json_decode($argv[2], true);
        $dcs = [];
        foreach ($realms as $number => list($domain, $realm)) {
            $dcs[$number] = $dc($number, $domain, ['kim' => $id($number)], ['kerberos' => '1', 'kerberosRealms' => $realm]);
        }
        $given($dcs, json_decode($argv[3], true));
        $calls = $kerberosLog = [];
        $_SERVER['AUTH_TYPE'] = 'Negotiate';
        $_SERVER['REMOTE_USER'] = 'kim@CORP.EXAMPLE';
        unset($_SERVER['PHP_AUTH_USER']);
        register_shutdown_function(static function () use ($asked, $names, $links) {
            echo "\n" . json_encode([$asked(), $names(), $links(), $GLOBALS['kerberosLog']]);
        });
        LDAPKerberos::signIn();
        exit;
    }
    $kerberos = static function (array $realms, array $names = []) {
        exec(
            implode(' ', array_map('escapeshellarg', [PHP_BINARY, __FILE__, 'kerberos', json_encode($realms), json_encode($names)])) . ' 2>/dev/null',
            $out
        );
        return json_decode((string)end($out), true) ?: [null, null, null, null];
    };

    $pair = [1 => $dc(1, 'example1', ['kim' => $one]), 2 => $dc(2, 'example2', ['kim' => $two])];

    if ($old) {
        /*
         * FOG 1.6 looks for the account by the typed name again.
         */
        foreach (['kim@example1', 'kim@example2', 'kim'] as $typed) {
            $given($pair, ['kim' => 'ldap'], [1, $one, 3]);
            $before = TableUser::$rows;
            $check("FOG 1.6 refuses $typed", 'refused' === $signIn($typed) && [] === $asked() && $before === TableUser::$rows);
            $check("the log of FOG 1.6 says to update for $typed", $log('Update FOG'));
        }
        $given($pair, ['kim' => '']);
        $check('a local account signs in on FOG 1.6', 'local' === $signIn('kim') && [] === $asked());
        $given([1 => $dc(1, 'example1', ['kim' => $one]), 2 => $dc(2, null, [])]);
        $check('one domain and a bare name: as before on FOG 1.6', 'kim' === $signIn('kim') && ['dc1', 'dc2'] === $asked());
        $check('one domain and the domain typed: refused on FOG 1.6', 'refused' === $signIn('kim@example1') && [] === $asked());

        $savedRows = $updates = [];
        $given([1 => $dc(1, null, [])]);
        $text = '';
        try {
            (new LDAP(1))->set('domain', 'example1')->save();
        } catch (Exception $e) {
            $text = $e->getMessage();
        }
        $check("FOG 1.6 cannot store a domain: $text", false !== strpos($text, 'Update FOG') && [] === $savedRows);
        (new LDAP(1))->save();
        $check(
            'FOG 1.6 does not write the blank domain, which it would store as text',
            1 === count($savedRows) && !array_key_exists('domain', $savedRows[0])
            && [['id' => 1]] === array_column($updates, 1) && false !== strpos($updates[0][0], '`lsDomain` = NULL')
        );
        echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
        exit($fails ? 1 : 0);
    }

    /*
     * Which server is asked.
     */
    $given($pair);
    $check('kim@example2 signs in', 'kim' === $signIn('kim@example2'));
    $check('kim@example2: server 1 gets nothing', ['dc2'] === $asked() && ['dc2'] === $told());
    $check('kim@example2: the link is for server 2', [[2, $two, 10]] === $links());
    $check('the domain has no case', 'kim' === $signIn('kim@EXAMPLE2') && ['dc2'] === $asked());
    $check('kim signs in with the bare name now, at server 2 only', 'kim' === $signIn('kim') && ['dc2'] === $asked());
    $given($pair);
    $check('a chosen domain', 'kim' === $signIn('kim', 'example2') && ['dc2'] === $asked());
    $check('a chosen domain that is typed too', 'kim' === $signIn('kim@example2', 'Example2') && ['dc2'] === $asked());
    $given([1 => $dc(1, 'example1', ['kim@example2' => $one]), 2 => $pair[2]]);
    $check(
        'a chosen domain wins, and the rest of the name is literal',
        'kim@example2' === $signIn('kim@example2', 'example1') && ['dc1'] === $asked()
    );
    $given($pair);
    $check('a chosen domain that no server has', 'refused' === $signIn('kim', 'example3') && [] === $asked() && $log('chosen domain'));
    $given([1 => $dc(1, null, ['kim' => $one])]);
    $check('a chosen domain when no server has one', 'refused' === $signIn('kim', 'example1') && [] === $asked());

    $given($pair, ['kim' => 'ldap'], [1, $one, 3]);
    $check('a bare name with one link asks that server', 'kim' === $signIn('kim') && ['dc1'] === $asked());
    $servers[1]['names']['KIM'] = $servers[1]['names']['kim'];
    $check('in another case too','kim' === $signIn('KIM') && ['dc1'] === $asked());
    foreach (
        [
            'no account' => [[]],
            'an account without a link' => [['kim' => 'ldap']],
            'an account that is linked to both' => [['kim' => 'ldap'], [1, $one, 3], [2, $two, 3]],
            'an account that is linked to a server without a domain' => [['kim' => 'ldap'], [3, $three, 3]],
            'an account whose name has an accent' => [["k\u{E9}m" => 'ldap'], [1, $one, 3]]
        ] as $label => $have
    ) {
        $given($pair + [3 => $dc(3, null, ['kim' => $three])], ...$have);
        $typed = 0 === strpos(key($have[0]) ?? '', "k\u{E9}") ? 'kem' : 'kim';
        $rows = [TableUser::$rows, $links()];
        $check("a bare name and $label: refused", 'refused' === $signIn($typed) && $rows === [TableUser::$rows, $links()]);
        $check("a bare name and $label: nobody is asked", [] === $asked());
        $check("a bare name and $label: the log says why, without the name", $log('the name has no domain') && !$log($typed));
    }
    $given([1 => $dc(1, 'example1', ['kim' => $three]), 2 => $pair[2]], ['kim' => 'ldap'], [1, $one, 3]);
    $rows = [TableUser::$rows, $links()];
    $check(
        'a bare name whose server now has another person: refused',
        'refused' === $signIn('kim') && $rows === [TableUser::$rows, $links()] && $log('another person')
    );
    $given([1 => $dc(1, 'example1', ['kim' => '']), 2 => $pair[2]], ['kim' => 'ldap'], [1, $one, 3]);
    $check('a bare name whose server gives no ID now: refused', 'refused' === $signIn('kim'));

    foreach (
        [
            '', '@example1', 'kim@', 'kim@@example1', "k\u{ED}m@example1", 'k@example1', 'kim--x@example1', "kim\0@example1",
            str_repeat('k', 42) . '@example1', str_repeat('k', 51)
        ] as $typed
    ) {
        $given($pair);
        $rows = strlen($typed);
        $check("a name that FOG refuses ($typed, $rows bytes)", 'refused' === $signIn($typed) && [] === $asked() && [] === TableUser::$rows);
    }
    $long = str_repeat('k', 41);
    $given([1 => $dc(1, 'example1', [$long => $one]), 2 => $pair[2]]);
    $check('50 characters are enough', $long === $signIn($long . '@example1'));
    $given([1 => $dc(1, 'example1', ['kim@x' => $one]), 2 => $pair[2]]);
    $check('two @: the last one has the domain', 'kim@x' === $signIn('kim@x@example1') && ['dc1'] === $asked());
    $check('no domain after the last @', 'refused' === $signIn('kim@example1@x') && [] === $asked());

    // Servers without a domain.
    $three3 = $pair + [3 => $dc(3, null, ['kim' => $three, 'lee' => $three], ['name' => 'old one'])];
    $given($three3);
    $check('a server without a domain is not asked', 'refused' === $signIn('lee') && [] === $asked());
    $check('and is named', ['old one'] === LDAP::leftOut());
    $check('and is not when it gets a domain', [] === LDAP::leftOut(3));
    $given([1 => $pair[1], 3 => $three3[3], 4 => $dc(4, ' ', [])]);
    $check('with one domain no server is left out', [] === LDAP::leftOut());
    $check('with a domain at server 3 the other one is', ['server4'] === LDAP::leftOut(3));
    $check('with a new server that has a domain both are', ['old one', 'server4'] === LDAP::leftOut(0));

    // The database does not say which domains there are.
    $given($pair, ['kim' => 'ldap', 'loc' => ''], [1, $one, 3]);
    $domainsFail = true;
    foreach (['kim', 'kim@example1'] as $typed) {
        $check("the domains cannot be read: $typed is refused", 'refused' === $signIn($typed) && [] === $asked());
    }
    $check('the domains cannot be read: a local account signs in', 'local' === $signIn('loc') && [] === $asked());
    $domainsFail = false;

    /*
     * Which account it is.
     */
    $given($pair, ['kim' => '']);
    $check('a local kim: the person of the directory gets kim@example1', 'kim@example1' === $signIn('kim@example1') && ['dc1'] === $told());
    $check('the local kim did not change', ['kim', 'kim@example1'] === $names() && '' === TableUser::$rows[3]['authsource']);
    $check('the same account at the next sign-in', 'kim@example1' === $signIn('kim@example1') && 2 === count(TableUser::$rows));
    $check('the other one gets kim@example2', 'kim@example2' === $signIn('kim@example2') && 3 === count(TableUser::$rows));
    $check('the local kim signs in with the bare name', 'local' === $signIn('kim') && [] === $asked());
    $check('with a chosen domain it is not the local kim', 'kim@example1' === $signIn('kim', 'example1'));
    $check('a blank choice is no choice', 'local' === $signIn('kim', ' ') && [] === $asked());

    $given($pair, ['kim@example1' => '']);
    $check('a local account with that whole name stays local', 'local' === $signIn('kim@example1') && [] === $asked());
    $check('and a chosen domain means the directory', 'kim' === $signIn('kim@example1', 'example1') && ['dc1'] === $asked());
    $given($pair, ['kim@example1' => 'oidc']);
    $check('also an account of another provider', 'local' === $signIn('kim@example1') && [] === $asked());

    $same = [1 => $dc(1, 'example1', ['kim' => $one]), 2 => $dc(2, 'example2', ['kim' => $one])];
    $given($same);
    $check('one ID at two servers: the first person', 'kim' === $signIn('kim@example1'));
    $check('one ID at two servers: the second person has an own account', 'kim@example2' === $signIn('kim@example2'));
    $check('one ID at two servers: two links', [[1, $one, 10], [2, $one, 11]] === $links());
    $given([1 => $same[1], 2 => $dc(2, 'example2', ['lee' => $one])], ['kim' => 'ldap'], [1, $one, 3]);
    $check('one ID and another name: a new account', 'lee' === $signIn('lee@example2') && 3 === $links()[0][2]);
    $given($same, ['kim' => 'ldap'], [1, $one, 3], [2, $one, 3]);
    $check(
        'a person who is linked to both keeps one account',
        'kim' === $signIn('kim@example1') && 'kim' === $signIn('kim@example2') && 1 === count(TableUser::$rows)
    );
    $given($pair, ['kimberly' => 'ldap'], [1, $one, 3]);
    $check('a link decides, and the account keeps its name', 'kimberly' === $signIn('kim@example1') && ['kimberly'] === $names());

    $none = [1 => $pair[1], 2 => $dc(2, 'example2', [])];
    $given($none, ['kim' => 'ldap']);
    $check('an account without a link, and nobody else has the name', 'kim' === $signIn('kim@example1') && [[1, $one, 3]] === $links());
    $check('the other server did not get the password', ['dc1'] === $told());
    foreach (
        [
            'both servers have a kim' => $pair,
            'both have a kim with the same ID' => $same,
            'a server without a domain has a kim' => $none + [3 => $dc(3, null, ['kim' => $three])],
            'the other server does not say it' => [1 => $pair[1], 2 => $dc(2, 'example2', [], ['bindDN' => '', 'bindPwd' => ''])],
            'the other server has the name with its domain' => [
                1 => $pair[1], 2 => $dc(2, 'example2', ['kim@example2' => $two], ['userNamAttr' => 'mail'])
            ]
        ] as $label => $dcs
    ) {
        foreach (['kim@example1', 'kim@example2'] as $typed) {
            $given($dcs, ['kim' => 'ldap']);
            $check("an account without a link, and $label: $typed is refused", 'refused' === $signIn($typed) && [] === $links());
            $check("an account without a link, and $label: $typed changes nothing", ['kim'] === $names());
        }
    }
    $given($pair, ['kim' => 'ldap']);
    $down = ['dc2'];
    $check('an account without a link, and the other server is down: refused', 'refused' === $signIn('kim@example1') && $log('could not check server2'));
    $given($none);
    $check('a new account does not wait for a server that is down', 'kim' === $signIn('kim@example1'));
    $down = [];
    $given($none, ["k\u{E9}m" => 'ldap']);
    $servers[1] = $dc(1, 'example1', ['kem' => $one]);
    $check('an account whose name differs by an accent', 'refused' === $signIn('kem@example1') && [] === $links());
    $given([1 => $dc(1, 'example1', ['kim' => $three]), 2 => $pair[2]], ['kim' => 'ldap'], [1, $one, 3]);
    $check('another entry of the same server has the name', 'refused' === $signIn('kim@example1') && 1 === count($links()));
    $given($pair, ['kim' => '', 'kim@example1' => '']);
    $check('both names are taken', 'refused' === $signIn('kim', 'example1') && 2 === count(TableUser::$rows) && $log('other accounts have'));
    $given([1 => $dc(1, 'example1', [$long . 'k' => $one]), 2 => $pair[2]], [$long . 'k' => '']);
    $check(
        'the name with the domain has 51 characters',
        'refused' === $signIn($long . 'k', 'example1') && ['dc1'] === $told() && 1 === count(TableUser::$rows) && $log('not a valid FOG username')
    );

    // A directory that gives no ID.
    $noId = [1 => $dc(1, 'example1', ['kim' => '']), 2 => $dc(2, 'example2', [])];
    $given($noId);
    $check('no ID, and nobody else has the name', 'kim' === $signIn('kim@example1') && 'kim' === $signIn('kim@example1') && 1 === count(TableUser::$rows));
    $given([2 => $pair[2]] + $noId);
    $check('no ID, and the other server has a kim', 'refused' === $signIn('kim@example1') && [] === TableUser::$rows);
    foreach (['a local account' => [['kim' => '']], 'an account of the other server' => [['kim' => 'ldap'], [2, $two, 3]]] as $label => $have) {
        $given($noId, ...$have);
        $check("no ID, and $label has the name", 'refused' === $signIn('kim@example1') && ['kim'] === $names());
    }
    $given([1 => $pair[1], 2 => $pair[2]], ['lee' => 'ldap'], [1, 'ad:' . substr($three, 5), 3]);
    $check('another kind of ID than the stored links: no new account', 'refused' === $signIn('kim@example1') && ['lee'] === $names());

    // A server that knows people by a whole address.
    foreach (['userPrincipalName', 'mail'] as $attribute) {
        $upn = ['userNamAttr' => $attribute];
        $given([1 => $dc(1, 'company.com', ['kim@company.com' => $one], $upn), 2 => $pair[2]]);
        $check("$attribute: the domain of the server is typed", 'kim' === $signIn('kim@company.com') && ['dc1'] === $asked());
        $check("$attribute: the bare name after that", 'kim' === $signIn('kim') && ['dc1'] === $asked());
        $check("$attribute: the bare name and the chosen domain", 'kim' === $signIn('kim', 'company.com') && ['dc1'] === $asked());
        $given([1 => $dc(1, 'example1', ['kim@company.com' => $one], $upn), 2 => $pair[2]]);
        $check("$attribute: company.com is no domain", 'refused' === $signIn('kim@company.com') && [] === $asked());
        $check("$attribute: the address and the domain", 'kim@company.com' === $signIn('kim@company.com@example1') && ['dc1'] === $asked());
        $check("$attribute: the address alone after that", 'kim@company.com' === $signIn('kim@company.com') && ['dc1'] === $asked());
        $given([1 => $dc(1, 'company.com', ['k@company.com' => $one], $upn), 2 => $pair[2]]);
        $check("$attribute: a short name that FOG refuses", 'refused' === $signIn('k@company.com') && [] === $asked());
        $given([1 => $dc(1, 'company.com', ['kim@company.com' => $one], $upn), 2 => $none[2]], ['kim' => 'ldap']);
        $check("$attribute: an old account that has only the short name", 'refused' === $signIn('kim@company.com') && [] === $links());

        // Before there were domains, the account got the whole address.
        $company = [1 => $dc(1, 'company.com', ['kim@company.com' => $one], $upn), 2 => $none[2]];
        $whole = ['kim@company.com' => 'ldap'];
        foreach (['typed' => ['kim@company.com'], 'chosen' => ['kim', 'company.com']] as $how => $typed) {
            $label = "$attribute, $how: an old account with the whole address";
            $given($company, $whole);
            $check($label, 'kim@company.com' === $signIn(...$typed) && [[1, $one, 3]] === $links());
            $given($company, $whole + ['kim' => 'ldap']);
            $check("$label comes before the short name", 'kim@company.com' === $signIn(...$typed) && [[1, $one, 3]] === $links());
            $given([2 => $dc(2, 'example2', ['kim@company.com' => $two])] + $company, $whole);
            $check("$label, and the other server has the address: refused", 'refused' === $signIn(...$typed) && [] === $links() && 1 === count($names()));
            $given($company, $whole);
            $down = ['dc2'];
            $check("$label, and the other server is down: refused", 'refused' === $signIn(...$typed) && [] === $links() && 1 === count($names()));
            $down = [];
            $given($company, $whole, [2, $two, 3]);
            $check("$label that another person has", 'kim' === $signIn(...$typed) && [[1, $one, 11], [2, $two, 3]] === $links());
            $given($company, $whole);
            TableDb::past(3, $two, 'example2');
            $check("$label that lost its link", 'kim' === $signIn(...$typed) && [[1, $one, 11]] === $links());
        }
        $given($company, ['kim@company.com' => '']);
        $check("$attribute: a local account with the whole address", 'kim' === $signIn('kim', 'company.com') && [[1, $one, 11]] === $links());
        $given([1 => $dc(1, 'company.com', ['kem@company.com' => $one], $upn), 2 => $none[2]], ["k\u{E9}m@company.com" => 'ldap']);
        $check("$attribute: a whole address that differs by an accent", 'kem' === $signIn('kem', 'company.com') && [[1, $one, 11]] === $links());
    }

    // The same person twice at once, and two persons with one name.
    $given($pair);
    $GLOBALS['before'] = ['START TRANSACTION' => static function () use ($accounts, $one) {
        $accounts(['kim' => 'ldap']);
        TableDb::link(1, $one, 3);
    }];
    $check('the same person twice at once', 'kim' === $signIn('kim@example1') && [[1, $one, 3]] === $links() && ['kim'] === $names());
    $given($pair);
    $GLOBALS['before'] = ['START TRANSACTION' => static function () use ($accounts, $two) {
        $accounts(['kim' => 'ldap']);
        TableDb::link(2, $two, 3);
    }];
    $check('another person takes the name at the same time', 'refused' === $signIn('kim@example1') && [[2, $two, 3]] === $links());
    $check('and the next sign-in works', 'kim@example1' === $signIn('kim@example1'));
    $given([1 => $dc(1, 'example1', ['lee' => $one]), 2 => $dc(2, 'example2', ['kim' => $one])], ['kim' => 'ldap']);
    $GLOBALS['before'] = ['START TRANSACTION' => static function () use ($one) {
        TableDb::link(1, $one, 3);
    }];
    $check('another person with the same ID claims the account at the same time', 'refused' === $signIn('kim@example2') && [[1, $one, 3]] === $links());
    $GLOBALS['before'] = [];

    /*
     * The rights come from the server of the domain, and end there only.
     */
    $grouped = static function ($number, $domain, $external) use ($dc) {
        return $dc($number, $domain, ['kim' => $external], [
            'useGroupMatch' => '1', 'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn', 'grpMemberAttr' => 'member', 'nestedGroups' => 'off'
        ]) + ['groups' => ['cn=staff,dc=x' => ['cn' => ['staff'], 'member' => ['uid=lee,dc=x']]]];
    };
    $mapped = [1 => ['staff'], 2 => ['staff']];
    $admins = [99];
    foreach (
        [
            'the only link' => [true, [1, $one, 3]],
            'a link to the other server too' => [false, [1, $one, 3], [2, $two, 3]],
            'a link to the other server only' => [false, [2, $one, 3]],
            'no link' => [false]
        ] as $label => $rows
    ) {
        $ends = array_shift($rows);
        $given([1 => $grouped(1, 'example1', $one), 2 => $grouped(2, 'example2', $two)], ['kim' => 'ldap'], ...$rows);
        TableUser::$rows[3] += ['roles' => ['1', '5'], 'usergroups' => [], 'api' => '0'];
        TableDb::$grants = [3 => [['role', '1']]];
        $check("in no mapped group, $label: refused", 'refused' === $signIn('kim@example1') && ['dc1'] === $asked());
        $check(
            "in no mapped group, $label: the rights " . ($ends ? 'end' : 'stay'),
            ($ends ? ['5'] : ['1', '5']) === TableUser::$rows[3]['roles']
        );
    }
    $given([1 => $grouped(1, 'example1', $three), 2 => $pair[2]], ['kim' => 'ldap', 'lee' => 'ldap'], [1, $one, 3], [1, $three, 4]);
    TableUser::$rows[4] += ['roles' => ['1', '5'], 'usergroups' => [], 'api' => '0'];
    TableDb::$grants = [4 => [['role', '1']]];
    $check(
        'a bare name whose server has another person: the rights of that person stay',
        'refused' === $signIn('kim') && ['1', '5'] === TableUser::$rows[4]['roles']
    );
    TableDb::$grants = $mapped = $admins = [];

    /*
     * Kerberos.
     */
    $corp = 'CORP.EXAMPLE';
    list($got, $have, $made, $why) = $kerberos([1 => ['example1', $corp], 2 => ['example2', 'OTHER']], ['kim' => '']);
    $check('Kerberos: one domain has the realm', ['dc1'] === $got && ['kim', 'kim@example1'] === $have && 1 === count($made));
    list($got, $have, , $why) = $kerberos([1 => ['example1', $corp], 2 => ['example2', $corp]]);
    $check('Kerberos: two domains have the realm', [] === $got && [] === $have && false !== strpos((string)($why[0] ?? ''), 'it must be one'));
    list($got, $have, , $why) = $kerberos([1 => ['example1', 'OTHER'], 2 => ['example2', 'OTHER'], 3 => [null, $corp]]);
    $check(
        'Kerberos: only a server without a domain has the realm',
        [] === $got && [] === $have && false !== strpos((string)($why[0] ?? ''), 'it must be one')
    );
    list($got, $have) = $kerberos([1 => ['example1', $corp], 2 => ['example2', 'OTHER'], 3 => [null, $corp]]);
    $check('Kerberos: a server without a domain has it too', ['dc1'] === $got && ['kim'] === $have);
    list($got) = $kerberos([1 => ['example1', $corp], 2 => [null, $corp]]);
    $check('Kerberos: one domain in all is as before', ['dc1', 'dc2'] === $got);

    /*
     * No domain, or one.
     */
    $given([1 => $dc(1, null, ['kim' => $one]), 2 => $dc(2, null, [])]);
    $check('no domain: every server is asked', 'kim' === $signIn('kim') && ['dc1', 'dc2'] === $asked());
    $noDomains = true;
    $given($pair, ['kim' => 'ldap'], [1, $one, 3]);
    $servers[2] = $none[2];
    $check('before the update of the plugin: every server is asked', 'kim' === $signIn('kim') && ['dc1', 'dc2'] === $asked());
    // Core gives false for a field that the model does not have.
    $check('before the update of the plugin: the model has no domain', false === (new LDAP(1))->get('domain'));
    $noDomains = false;
    newRequest();
    $check('after it the model has the domain', 'example1' === (new LDAP(1))->get('domain'));
    $check(
        'core reads the fields of the class for the API, the list and the import',
        'lsDomain' === (new ReflectionClass(LDAP::class))->getDefaultProperties()['databaseFields']['domain']
    );
    $solo = [1 => $dc(1, 'example1', ['kim' => $one]), 2 => $dc(2, null, [])];
    $given($solo);
    $check('one domain, a bare name: every server is asked', 'kim' === $signIn('kim') && ['dc1', 'dc2'] === $asked());
    $check('one domain, typed: only that server gets the password', 'kim' === $signIn('kim@example1') && ['dc1'] === $told());
    $given($solo);
    $check('one domain, typed: a new account', 'kim' === $signIn('kim@example1') && ['dc1'] === $told() && [[1, $one, 10]] === $links());
    $given([1 => $solo[1], 2 => $dc(2, null, ['kim' => $two])]);
    $check('one domain, typed: another person at the other server', 'refused' === $signIn('kim@example1') && [] === TableUser::$rows);
    $given($solo, ['kim' => '']);
    $check('one domain, typed: a local account has the name', 'refused' === $signIn('kim@example1') && [] === $asked());

    /*
     * What a server can store.
     */
    $store = static function ($id, $domain) {
        $GLOBALS['savedRows'] = [];
        try {
            (new LDAP($id))->set('domain', $domain)->save();
        } catch (Exception $e) {
            return $e->getCode() ?: $e->getMessage();
        }
        return $GLOBALS['savedRows'][0]['domain'];
    };
    $given([1 => $dc(1, 'example1', []), 2 => $dc(2, null, [])]);
    // Another request gives the third server its domain while this one waits
    // for the administrator lock. A request takes the lock once.
    $held = new ReflectionProperty('FOG\Plugins\LDAP\Util\LDAPDatabase', '_held');
    $held->setAccessible(true);
    $held->setValue(null, false);
    $given([1 => $dc(1, null, []), 2 => $dc(2, null, [])], ['kim' => 'ldap'], [1, $one, 3]);
    $admins = [3];
    $onLock = static function () use ($dc) {
        $GLOBALS['servers'][3] = $dc(3, 'example3', []);
    };
    $check('two saves at once: the second one is refused', 409 === $store(2, 'example2'));
    $given([1 => $dc(1, 'example1', []), 2 => $dc(2, null, [])]);
    // A local administrator, who can sign in with any domains.
    $admins = [99];
    foreach (['Corp.Example.COM' => 'corp.example.com', ' a-b ' => 'a-b', '1' => '1', '' => null, ' ' => null] as $typed => $stored) {
        $check("the domain '$typed' is stored in one spelling", $stored === $store(2, (string)$typed));
    }
    $check('29 characters', str_repeat('a', 29) === $store(2, str_repeat('a', 29)));
    foreach ([str_repeat('a', 30), 'a..b', '-a', 'a-', '.a', 'a.', 'a b', 'a@b', 'a_b', "\u{E9}a", "a\nb", 'a--b', 'a,b'] as $bad) {
        $check("the domain '$bad' is refused", false !== strpos((string)$store(2, $bad), 'A domain has letters'));
    }
    foreach (['example1', 'EXAMPLE1', ' example1 '] as $taken) {
        $check("the domain '$taken' of another server is refused", false !== strpos((string)$store(2, $taken), 'Another LDAP server'));
    }
    $check('a server keeps its own domain', 'example1' === $store(1, 'example1'));
    $notFull = true;
    $row = &$servers[1]['row'];
    $row += ['nestedGroups' => 'off', 'tlsVerify' => 'inherit'];
    $check('without full access a domain cannot be added', 403 === $store(2, 'example2'));
    $check('without full access a domain cannot be changed', 403 === $store(1, 'example3'));
    $check('without full access a domain cannot be removed', 403 === $store(1, ''));
    $check('without full access another spelling is no change', 'example1' === $store(1, 'EXAMPLE1'));
    $notFull = false;
    unset($row);

    /*
     * Nobody is locked out by the save. Account 3 is of LDAP, 4 is local.
     */
    $people = ['kim' => 'ldap', 'loc' => ''];
    $first = [1 => $dc(1, 'example1', []), 2 => $dc(2, null, []), 3 => $dc(3, null, [])];
    $both = [2 => $dc(2, 'example2', [])] + $first;
    $all = [3 => $dc(3, 'example3', [])] + $both;
    list($you, $noAdmin) = ['you could not sign in', 'no administrator could sign in'];
    foreach (
        [
            'a local administrator saves' => [$first, [4], 4, [], 2, 'example2', 'example2'],
            'the only administrator is of LDAP, at a server without a domain' => [$first, [3], 4, [[3, $three, 3]], 2, 'example2', $noAdmin],
            'the only administrator is of LDAP and has no link' => [$first, [3], 4, [], 2, 'example2', $noAdmin],
            'the only administrator is of LDAP, at a server with a domain' => [$first, [3], 4, [[1, $one, 3]], 2, 'example2', 'example2'],
            'the server of the person gets its domain now' => [$first, [3], 3, [[2, $two, 3]], 2, 'example2', 'example2'],
            'the server of the person has no domain' => [$first, [4], 3, [[3, $three, 3]], 2, 'example2', $you],
            'the person has no link' => [$first, [4], 3, [], 2, 'example2', $you],
            'the first domain locks nobody out' => [[1 => $dc(1, null, [])] + $first, [3], 3, [], 1, 'example1', 'example1'],
            'a save that changes no domain' => [$both, [3], 3, [[3, $three, 3]], 2, 'EXAMPLE2', 'example2'],
            'another domain for the same server' => [$both, [3], 3, [[2, $two, 3]], 2, 'other', 'other'],
            'the domain of the person goes, and two stay' => [$all, [4], 3, [[2, $two, 3]], 2, '', $you],
            'the domain of the only administrator goes, and two stay' => [$all, [3], 4, [[2, $two, 3]], 2, '', $noAdmin],
            'the domain of the person goes, and one stays' => [$both, [3], 3, [[2, $two, 3]], 2, '', null],
            'nobody is signed in, and no administrator can sign in' => [$first, [3], 0, [], 2, 'example2', $noAdmin]
        ] as $label => list($dcs, $admins, $saver, $rows, $server, $domain, $wanted)
    ) {
        $given($dcs, $people, ...$rows);
        FOG\Base\FOGBase::$FOGUser = new TableUser($saver);
        $savedRows = $connected = [];
        $code = 0;
        try {
            (new LDAP($server))->set('domain', $domain)->save();
            $got = $savedRows[0]['domain'];
        } catch (Exception $e) {
            $got = $e->getMessage();
            $code = $e->getCode();
        }
        $refused = in_array($wanted, [$you, $noAdmin], true);
        $check("$label: $got", $refused ? false !== strpos((string)$got, $wanted) : $wanted === $got);
        $check("$label: the code, and nothing stored", ($refused ? [409, 0] : [0, 1]) === [$code, count($savedRows)]);
    }
    // An import stores one new server after the other.
    foreach (['a local administrator' => [[4], [true, true]], 'an administrator of LDAP' => [[3], [true, false]]] as $label => list($admins, $wanted)) {
        $given([1 => $dc(1, null, [])], $people, [1, $one, 3]);
        FOG\Base\FOGBase::$FOGUser = new TableUser(4);
        foreach (['one', 'two'] as $i => $domain) {
            $savedRows = [];
            $new = new LDAP(0);
            foreach ($dc($i + 2, $domain, [])['row'] as $key => $value) {
                $new->set($key, $value);
            }
            try {
                $new->save();
                $servers[$i + 2] = ['row' => ['id' => $i + 2] + $savedRows[0]];
            } catch (Exception $e) {
                $check("an import and $label: why", false !== strpos($e->getMessage(), $noAdmin));
            }
            $check("an import and $label: the domain $domain", $wanted[$i] === isset($servers[$i + 2]));
        }
    }
    FOG\Base\FOGBase::$FOGUser = null;

    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
    $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
