<?php
/**
 * Sign-in with a domain: which one server is asked, and which account it is.
 *
 * Runs the real LDAPPluginHook, LDAPKerberos, LDAP and LDAPIdentity on the
 * stand-ins of tests/stubs/ldap-sign-in.php, on the current core and on FOG
 * 1.6:
 *
 *   - the server of a chosen domain is asked first, and when it refuses, no
 *     other one gets the password;
 *   - when it accepts, the account is the one of a sign-in without domains;
 *   - with no chosen domain a sign-in works as without domains, and the domain
 *     that the name ends with decides only when that refuses;
 *   - a person whose name another one has gets an account of their own;
 *   - Kerberos asks the one server with a domain that accepts the realm, or
 *     every server that does;
 *   - with no domain, or one, a sign-in works as before.
 *
 * tests/ldap-domains-differential.test.php compares the same with random
 * servers, people and accounts.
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
    list($one, $two, $three) = [$id('1'), $id('2'), $id('3')];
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
        $user = $authenticated = null;
        // The Directory sign-in page hands the chosen domain over. FOG 1.8 has none.
        (new LDAPPluginHook())->checkAddUser(
            ['username' => $name, 'password' => 'secret', 'user' => &$user, 'authenticated' => &$authenticated]
            + ('' === $chosen ? [] : ['domain' => $chosen])
        );
        if ($authenticated) {
            return $user->get('name');
        }
        return null === $user ? 'local' : 'refused';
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
        // A third value that is false: this server has no kim.
        foreach ($realms as $number => $row) {
            list($domain, $realm) = $row;
            $dcs[$number] = $dc($number, $domain, $row[2] ?? true ? ['kim' => $id($number)] : [], ['kerberos' => '1', 'kerberosRealms' => $realm]);
        }
        $given($dcs, json_decode($argv[3], true), ...json_decode($argv[4], true));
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
    $kerberos = static function (array $realms, array $names = [], array $links = []) {
        exec(
            implode(' ', array_map('escapeshellarg', [PHP_BINARY, __FILE__, 'kerberos', json_encode($realms), json_encode($names), json_encode($links)])) . ' 2>/dev/null',
            $out
        );
        return json_decode((string)end($out), true) ?: [null, null, null, null];
    };

    $pair = [1 => $dc(1, 'example1', ['kim' => $one]), 2 => $dc(2, 'example2', ['kim' => $two])];

    if ($old) {
        /*
         * FOG 1.6 looks for the account by the typed name again.
         */
        foreach (['kim@example1', 'kim@example2'] as $typed) {
            $given($pair, ['kim' => 'ldap'], [1, $one, 3]);
            $before = TableUser::$rows;
            $check("FOG 1.6 refuses $typed", 'refused' === $signIn($typed) && [] === $told() && $before === TableUser::$rows);
            $check("the log of FOG 1.6 says to update for $typed", $log('Update FOG'));
        }
        $given($pair, ['kim' => 'ldap'], [1, $one, 3]);
        $check('two domains and a bare name: as without domains on FOG 1.6', 'kim' === $signIn('kim') && ['dc1', 'dc2'] === $told());
        $given($pair, ['kim' => '']);
        $check('a local account signs in on FOG 1.6', 'local' === $signIn('kim') && [] === $asked());
        $given([1 => $dc(1, 'example1', ['kim' => $one]), 2 => $dc(2, null, [])]);
        $check('one domain and a bare name: as before on FOG 1.6', 'kim' === $signIn('kim') && ['dc1', 'dc2'] === $asked());
        $check('one domain and the domain typed: refused on FOG 1.6', 'refused' === $signIn('kim@example1') && [] === $told());

        // It would store a blank domain as text, and the key allows one.
        $savedRows = [];
        $given([1 => $dc(1, null, []), 2 => $dc(2, null, [])]);
        (new LDAP(1))->set('domain', 'example1')->save();
        (new LDAP(0))->set('name', 'new')->set('address', 'dc3')->set('searchDN', 'dc=new')->save();
        $check(
            'FOG 1.6 saves a server and writes no domain',
            2 === count($savedRows) && [] === array_filter(array_column($savedRows, 'domain')) && 3 === count($servers)
        );
        $check('FOG 1.6: every column of the domain is left alone', !array_key_exists('domain', $savedRows[0]) && !array_key_exists('domain', $savedRows[1]));
        $given([]);
        (new LDAP(0))->set('name', 'new')->set('address', 'dc3')->set('searchDN', 'dc=new')->save();
        $check('FOG 1.6 gives the only server no domain', 1 === count($servers) && [] === LDAP::domains());
        LDAP::setDomains();
        $check('FOG 1.6 sets no domains', [] === LDAP::domains());
        echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
        exit($fails ? 1 : 0);
    }

    /*
     * Which server is asked.
     */
    $given($pair);
    $check('kim@example2 signs in', 'kim' === $signIn('kim@example2'));
    $check('kim@example2: every server is asked, and server 1 has no such name', ['dc1', 'dc2'] === $asked() && ['dc2'] === $told());
    $check('kim@example2: the link is for server 2', [[2, $two, 10]] === $links());
    $check('the domain has no case', 'kim' === $signIn('kim@EXAMPLE2') && ['dc2'] === $told());
    $check('kim signs in with the bare name now, in the order of the servers', 'kim' === $signIn('kim') && ['dc1', 'dc2'] === $told());
    foreach (['kim' => 'example2', 'kim@example2' => ''] as $typed => $chosen) {
        $given($pair);
        $servers[2]['passwords']['uid=kim,dc=x'] = 'other';
        $check("$typed: server 2 refuses, so server 1 gets no password", 'refused' === $signIn($typed, $chosen) && ['dc2'] === $told() && [] === TableUser::$rows);
        $check("$typed: only a chosen domain keeps server 1 out", ('' === $chosen ? ['dc1', 'dc2'] : ['dc2']) === $asked());
    }
    $given($pair);
    $check('a chosen domain', 'kim' === $signIn('kim', 'example2') && ['dc2', 'dc1'] === $told());
    $check('a chosen domain that is typed too', 'kim' === $signIn('kim@example2', 'Example2') && 'dc2' === $told()[0]);
    $given([1 => $dc(1, 'example1', ['kim@example2' => $one]), 2 => $pair[2]]);
    $check(
        'a chosen domain wins, and the rest of the name is literal',
        'kim@example2' === $signIn('kim@example2', 'example1') && ['dc1'] === $told()
    );
    // The list on the Directory sign-in page shows from one domain on.
    $single = [1 => $dc(1, 'example1', ['kim' => $one])];
    foreach (['the only server' => $single, 'the only server with a domain' => $single + [2 => $dc(2, null, ['kim' => $two])]] as $label => $dcs) {
        $given($dcs, ['kim' => 'ldap'], [1, $one, 3]);
        $check("a chosen domain, $label", 'kim' === $signIn('kim', 'example1') && 'dc1' === $told()[0]);
        $check("a chosen domain that is typed too, $label", 'kim' === $signIn('kim@example1', 'example1') && 'dc1' === $told()[0]);
    }
    $given($single);
    $check('a chosen domain, the only server, a new account', 'kim' === $signIn('kim', 'example1') && [[1, $one, 10]] === $links());
    $given($single);
    $servers[1]['passwords']['uid=kim,dc=x'] = 'other';
    $check('a chosen domain, the only server, a wrong password', 'refused' === $signIn('kim', 'example1') && [] === TableUser::$rows);
    $given($pair);
    $check('a chosen domain that no server has', 'refused' === $signIn('kim', 'example3') && [] === $asked() && $log('chosen domain'));
    $given([1 => $dc(1, null, ['kim' => $one])]);
    $check('a chosen domain when no server has one', 'refused' === $signIn('kim', 'example1') && [] === $asked());
    $given([2 => $pair[2]]);
    $check('a chosen domain that is gone since the form was drawn', 'refused' === $signIn('kim', 'example1') && [] === $asked());
    // Never 'local': core would then compare the password of the local kim.
    foreach (['two domains' => $pair, 'one domain' => [2 => $pair[2]]] as $label => $dcs) {
        $given($dcs, ['kim' => '']);
        $check("$label, a local kim and an unknown domain", 'refused' === $signIn('kim', 'example3') && [] === $asked());
        $dcs[2]['passwords'] = ['cn=svc' => 'svc'];
        $given($dcs, ['kim' => '']);
        $check("$label, a local kim and a password that is wrong", 'refused' === $signIn('kim', 'example2'));
        $check("$label, a local kim: who is asked", ['dc2'] === $asked());
    }
    // The sign-in page for FOG accounts: 'local' is a call that left user and
    // authenticated alone.
    foreach (['two domains' => $pair, 'one domain' => [2 => $pair[2]], 'no domain' => [1 => $dc(1, null, ['kim' => $one])]] as $label => $dcs) {
        foreach (['no account' => [], 'a local kim' => ['kim' => ''], 'a kim of LDAP' => ['kim' => 'ldap']] as $who => $have) {
            $given($dcs, $have);
            $rows = TableUser::$rows;
            $check("the sign-in page for FOG accounts, $label, $who: core decides", 'local' === $signIn('kim', ':local') && $rows === TableUser::$rows);
            $check("the sign-in page for FOG accounts, $label, $who: nobody is asked", [] === $asked() && [] === $GLOBALS['errorLog']);
        }
    }

    $given($pair, ['kim' => 'ldap'], [1, $one, 3]);
    $check('a bare name with one link asks every server', 'kim' === $signIn('kim') && ['dc1', 'dc2'] === $told());
    $servers[1]['names']['KIM'] = $servers[1]['names']['kim'];
    $check('in another case too', 'KIM' === $signIn('KIM') && ['dc1'] === $told());
    // [the accounts and links, the result, who is asked, the links after it]
    foreach (
        [
            'no account' => [[[]], 'kim', ['dc1', 'dc2', 'dc3'], [[1, $one, 10], [2, $two, 10], [3, $three, 10]]],
            'an account that is linked to both' => [[['kim' => 'ldap'], [1, $one, 3], [2, $two, 3]], 'kim', ['dc1', 'dc2', 'dc3'], [[1, $one, 3], [2, $two, 3], [3, $three, 3]]],
            'an account that is linked to a server without a domain' => [[['kim' => 'ldap'], [3, $three, 3]], 'kim', ['dc1', 'dc2', 'dc3'], [[1, $one, 3], [2, $two, 3], [3, $three, 3]]],
            'an account whose name has an accent' => [[["k\u{E9}m" => 'ldap'], [1, $one, 3]], 'refused', ['dc1', 'dc2', 'dc3'], [[1, $one, 3]]]
        ] as $label => list($have, $wanted, $who, $after)
    ) {
        $given($pair + [3 => $dc(3, null, ['kim' => $three])], ...$have);
        $typed = 0 === strpos(key($have[0]) ?? '', "k\u{E9}") ? 'kem' : 'kim';
        $got = $signIn($typed);
        $check("a bare name and $label: $got", $wanted === $got);
        $check("a bare name and $label: who is asked: " . json_encode($asked()), $who === $asked());
        $check("a bare name and $label: the links: " . json_encode($links()), $after === $links());
    }
    $given([1 => $dc(1, 'example1', ['kim' => $three]), 2 => $pair[2]], ['kim' => 'ldap'], [1, $one, 3]);
    $check(
        'a bare name whose server now has another person: no server lets them in, as without domains',
        'local' === $signIn('kim') && [[1, $one, 3]] === $links() && ['kim'] === $names()
    );
    $given([1 => $dc(1, 'example1', ['kim' => '']), 2 => $pair[2]], ['kim' => 'ldap'], [1, $one, 3]);
    $check('a bare name whose server gives no ID now: the same', 'local' === $signIn('kim') && [[1, $one, 3]] === $links());

    foreach (
        [
            '', '@example1', 'kim@', "k\u{ED}m@example1", 'kim--x@example1', "kim\0@example1",
            str_repeat('k', 42) . '@example1', str_repeat('k', 51)
        ] as $typed
    ) {
        $given($pair);
        $rows = strlen($typed);
        $check("a name that FOG refuses ($typed, $rows bytes)", 'refused' === $signIn($typed) && [] === $asked() && [] === TableUser::$rows);
    }
    // FOG has no account with a name of two characters.
    foreach (['uid' => 'jd', 'mail' => 'jd@example1'] as $attribute => $known) {
        $given([1 => $dc(1, 'example1', [$known => $one], ['userNamAttr' => $attribute]), 2 => $pair[2]]);
        $check("two characters and the domain, $attribute", 'jd@example1' === $signIn('jd@example1') && 'jd@example1' === $signIn('jd@example1') && [[1, $one, 10]] === $links());
    }
    $given([1 => $dc(1, 'example1', ['jd' => '']), 2 => $pair[2]]);
    $check('two characters and the domain, no ID: refused', 'refused' === $signIn('jd@example1') && [] === TableUser::$rows && $log('not a valid FOG username'));
    $long = str_repeat('k', 41);
    $given([1 => $dc(1, 'example1', [$long => $one]), 2 => $pair[2]]);
    $check('50 characters are enough', $long === $signIn($long . '@example1'));
    $given([1 => $dc(1, 'example1', ['kim@x' => $one]), 2 => $pair[2]]);
    $check('two @: the last one has the domain', 'kim@x' === $signIn('kim@x@example1') && ['dc1'] === $told());
    $check('no domain after the last @: every server is asked for that name', 'refused' === $signIn('kim@example1@x') && ['dc1', 'dc2'] === $asked());

    /*
     * The names that a server is asked for.
     */
    $bound = static function ($number) {
        $dns = [];
        foreach ($GLOBALS['calls'] as $call) {
            if ("dc$number" === $call[0] && 'bind' === $call[1] && 0 === strpos($call[2][0] ?? '', 'uid=')) {
                $dns[] = strstr($call[2][0], ',', true);
            }
        }
        return array_values(array_unique($dns));
    };
    // Without a bind account the server does not say which name it has.
    $noBind = static function (array $people) use ($dc) {
        return ['anonymous' => 50] + $dc(1, 'example1', $people, ['bindDN' => '', 'bindPwd' => '']);
    };
    $alone = [1 => $noBind(['kim' => $one])];
    $given($alone);
    $check('no bind account: the typed name is first, and then the short one', 'kim' === $signIn('kim@example1') && ['uid=kim@example1', 'uid=kim'] === $bound(1));
    $given($alone, ['kim@example1' => 'ldap']);
    $signIn('kim@example1');
    $check('also when an account has the typed name', 'uid=kim@example1' === $bound(1)[0]);
    $whole = [1 => $noBind(['kim' => $two, 'kim@example1' => $one])];
    foreach (['' => 'typed', 'example1' => 'chosen'] as $chosen => $how) {
        $given($whole);
        $check("the server has the typed name: no second one, $how", 'kim@example1' === $signIn('kim@example1', $chosen) && ['uid=kim@example1'] === $bound(1));
        $given($whole);
        $servers[1]['row']['useGroupMatch'] = '1';
        $check("the password is right, but there is no group: no second name, $how", 'refused' === $signIn('kim@example1', $chosen) && ['uid=kim@example1'] === $bound(1));
        $given($whole);
        $servers[1]['passwords'] = [];
        // The server is busy, which says nothing about the name.
        $servers[1]['bindCodes'] = array_fill_keys(['uid=kim@example1,dc=x', 'kim@example1', 'kim@example1@x', 'x\\kim@example1'], 51);
        $check("the server gives no answer: no second name, $how", 'refused' === $signIn('kim@example1', $chosen) && ['uid=kim@example1'] === $bound(1));
    }

    // A linked server is asked for the typed name, and then for the other one.
    $given([1 => $dc(1, 'example1', ['kim' => $one]), 2 => $dc(2, 'example2', ['kim' => $one])], ['kim' => 'ldap'], [1, $one, 3], [2, $one, 3]);
    $check('a linked copy knows the short name', 'kim' === $signIn('kim@example1') && ['dc1', 'dc2'] === $told());
    $given([1 => $dc(1, 'example1', ['kim@example2' => $one]), 2 => $pair[2]], ['kim' => 'ldap'], [1, $one, 3], [2, $two, 3]);
    $check('a linked server knows the typed name', 'kim' === $signIn('kim@example2') && ['dc1'] === $told());
    $check('the domain chosen: the linked server gets it too', 'kim' === $signIn('kim@example2', 'example2') && ['dc2', 'dc1'] === $told());
    $given([1 => $dc(1, 'example1', ['kim@example2' => $one, 'kim' => $three]), 2 => $pair[2]], ['kim' => 'ldap'], [1, $one, 3], [2, $two, 3]);
    $check('and then it is not asked for the other one', 'kim' === $signIn('kim@example2') && ['uid=kim@example2'] === $bound(1) && 1 === count(TableUser::$rows));

    // Server 1 knows kim@example1, and server 2 knows kim. One password fits both.
    $mixed = static function ($first, array $people) use ($dc) {
        return [1 => $dc(1, 'example1', ['kim@example1' => $first], ['userNamAttr' => 'userPrincipalName']), 2 => $dc(2, 'example2', $people)];
    };
    $given($mixed($one, ['kim' => $two]));
    $check('the password fits under another name: no link', 'kim' === $signIn('kim', 'example1') && [[1, $one, 10]] === $links());
    $given($mixed($one, ['kim' => $one]));
    $check('another name with the same ID is the same person', 'kim' === $signIn('kim', 'example1') && [[1, $one, 10], [2, $one, 10]] === $links());
    $given($mixed($one, ['kim' => $two]), ['kim' => 'ldap'], [2, $two, 3]);
    $check('the password fits at the server that the account is linked to: no second account', 'refused' === $signIn('kim', 'example1') && ['kim'] === $names() && $log('the password fits at server2'));
    $given($mixed($one, ['kim' => $two, 'kim@example1' => $three]), ['kim@example1' => 'ldap']);
    $check('and the account can be the one of a third person: refused', 'refused' === $signIn('kim', 'example1') && [] === $links());
    $given($mixed($one, ['kim' => $two]), ['kim' => 'ldap'], [2, 'ad:' . substr($two, 5), 3]);
    $check('also when it gives another kind of ID now', 'refused' === $signIn('kim', 'example1') && ['kim'] === $names() && $log('the password fits at server2'));
    $given($mixed($one, ['kim' => '']), ['kim' => 'ldap'], [2, $two, 3]);
    $check('or none', 'refused' === $signIn('kim', 'example1') && ['kim'] === $names() && $log('no external ID'));
    $given($mixed($one, ['kim' => $three]), ['kim' => 'ldap'], [2, $two, 3]);
    $check('another ID of the same kind is another person', 'kim@example1' === $signIn('kim', 'example1') && [[1, $one, 11], [2, $two, 3]] === $links());
    // The entry of server 2 has a disabled account, with any name.
    foreach (['kim', 'boss'] as $name) {
        $given($mixed($one, ['kim' => $two]), [$name => 'ldap'], [2, $two, 3]);
        TableUser::$rows[3]['disabled'] = '1';
        $check("a disabled $name: no second account", 'refused' === $signIn('kim', 'example1') && [$name] === $names() && $log('If it is, enable that account. Only when it belongs to another person, rename it'));
    }
    $given($mixed($one, ['kim' => $two]), ['boss' => 'ldap'], [2, $two, 3]);
    TableUser::$rows[3]['disabled'] = '1';
    $servers[2]['row'] = ['bindDN' => '', 'bindPwd' => ''] + $servers[2]['row'];
    $servers[2]['anonymous'] = 50;
    $servers[2]['passwords']['uid=kim,dc=x'] = 'secret';
    $check('also when server 2 has no bind account, and the password fits', 'refused' === $signIn('kim', 'example1') && ['boss'] === $names() && $log('is disabled'));
    // The account has only a past link to the entry of server 2.
    $plain = $mixed($one, ['kim' => $two]);
    $plain[1]['row']['userNamAttr'] = 'uid';
    $plain[1]['names']['kim'] = $plain[1]['names']['kim@example1'];
    foreach (['by the address' => $mixed($one, ['kim' => $two]), 'by uid' => $plain] as $label => $dcs) {
        foreach (['1', '0'] as $disabled) {
            foreach (['secret', 'other'] as $password) {
                $given($dcs, ['boss' => 'ldap']);
                $servers[2]['passwords']['uid=kim,dc=x'] = $password;
                TableUser::$rows[3]['disabled'] = $disabled;
                TableDb::past(3, $two, 'example2');
                $result = $signIn('kim', 'example1');
                // The password under another name does not say who it is.
                $isTheirs = 'secret' === $password && !$disabled && 'by uid' === $label;
                if ('other' === $password && !$disabled) {
                    $check("a past link at server 2, $label: another password is another person", 'kim' === $result && ['boss', 'kim'] === $names());
                    continue;
                }
                $check(
                    "a past link at server 2, $label, disabled $disabled, password $password",
                    ['boss'] === $names() && ($isTheirs ? 'boss' === $result && [[2, $two, 3]] === $links() : 'refused' === $result
                    && [] === $links() && $log($disabled ? 'rename it and remove its links and its past links' : 'can remove the past link'))
                );
                $check('and the second time', ($isTheirs ? 'boss' : 'refused') === $signIn('kim', 'example1') && ['boss'] === $names());
            }
        }
    }
    // A read that fails and gives no rows must not hide the disabled account.
    // The database works again before the new account would be stored.
    foreach (['a link', 'a past link'] as $has) {
        foreach (['example1', ''] as $chosen) {
            foreach (
                [
                    'nothing' => null,
                    'which tables there are' => '/`information_schema`/',
                    'the links' => '/^SELECT.*`ldapIdentity`/s',
                    'the past links' => '/^SELECT.*`ldapPastLink`/s'
                ] as $what => $part
            ) {
                $given($plain + [3 => $dc(3, 'example3', [])], ['boss' => 'ldap'], 'a link' === $has ? [2, $two, 3] : [3, $three, 3]);
                TableUser::$rows[3]['disabled'] = '1';
                if ('a link' === $has) {
                    $servers[2]['passwords']['uid=kim,dc=x'] = 'other';
                } else {
                    TableDb::past(3, $two, 'example2');
                }
                $was = [TableUser::$rows, TableDb::$links, TableDb::$pasts];
                $unread = $part;
                $before = ['START TRANSACTION' => static function () {
                    $GLOBALS['unread'] = null;
                }];
                $result = $signIn('kim', $chosen);
                $unread = null;
                $before = [];
                $check(
                    "a disabled account with $has, chosen '$chosen', the read fails of $what: refused",
                    in_array($result, ['refused', 'local'], true) && $was === [TableUser::$rows, TableDb::$links, TableDb::$pasts]
                );
            }
        }
    }
    // boss is the account of kim, by a past link only. Core gives an account
    // that is not valid when it cannot read the row.
    foreach (['0', '1'] as $disabled) {
        foreach (['example1', ''] as $chosen) {
            foreach (['* FROM `users` WHERE `uId`', '`uName` FROM `users` WHERE `uId`'] as $read) {
                $given([1 => $dc(1, 'example1', ['kim' => $one])], ['boss' => 'ldap']);
                TableUser::$rows[3]['disabled'] = $disabled;
                TableDb::past(3, $one, 'example1');
                $unread = '/^SELECT ' . preg_quote($read, '/') . '/';
                $result = $signIn('kim', $chosen);
                $unread = null;
                $check(
                    "boss is kim's by a past link, disabled $disabled, chosen '$chosen', $read fails: refused",
                    'refused' === $result && ['boss'] === $names() && 1 === count(TableDb::$pasts) && $log('database error')
                );
                // Core refuses the disabled account itself.
                $check('and the next sign-in gets boss', 'boss' === $signIn('kim', $chosen) && ['boss'] === $names());
            }
        }
    }
    // Each read fails in turn: never an account that a working database would
    // not make, and never another account.
    $tried = 0;
    foreach (['0', '1'] as $disabled) {
        foreach (['link' => [[1, $one, 3]], 'link at server 2' => [[2, $two, 3]], 'past link' => [], 'nothing' => []] as $has => $rows) {
            foreach (['boss', 'kim'] as $name) {
                foreach ([['kim', 'example1'], ['kim', ''], ['kim@example1', '']] as list($typed, $chosen)) {
                    foreach ([$one => 'example1', $two => 'example2'] as $external => $domain) {
                        if ('past link' !== $has && $external === $two) {
                            continue;
                        }
                        $prepare = static function () use ($given, $plain, $name, $rows, $has, $disabled, $external, $domain) {
                            $given($plain, [$name => 'ldap', 'loc' => ''], ...$rows);
                            TableUser::$rows[3]['disabled'] = $disabled;
                            if ('past link' === $has) {
                                TableDb::past(3, $external, $domain);
                            }
                        };
                        $prepare();
                        $wanted = $signIn($typed, $chosen);
                        $most = count($names());
                        $wrong = [];
                        for ($at = 0; $at < 200; $at++) {
                            $prepare();
                            $failAfter = $at;
                            $result = $signIn($typed, $chosen);
                            $isHit = $failAfter < 0;
                            $failAfter = null;
                            if (!$isHit) {
                                break;
                            }
                            $tried++;
                            if (!in_array($result, [$wanted, 'refused', 'local'], true) || count($names()) > ('refused' === $wanted || 'local' === $wanted ? 2 : $most)) {
                                $wrong[] = "$at: $result";
                            }
                        }
                        $check("$name with $has, disabled $disabled, '$typed' at '$chosen', each read fails in turn: " . implode(', ', $wrong), !$wrong && $at < 200);
                    }
                }
            }
        }
    }
    $check('the reads of core were among them', $tried > 1000);
    // The fallback role, for a server without group matching. Somebody else is
    // an administrator.
    $admins = [99];
    foreach ([false, true] as $isUnread) {
        $given([1 => $dc(1, 'example1', ['kim' => $one])], ['kim' => 'ldap'], [1, $one, 3]);
        TableUser::$rows[3]['roles'] = ['1', '5'];
        TableDb::$grants = [3 => [['role', '1']]];
        $settings['FOG_PLUGIN_LDAP_NOMATCH_ROLE'] = $isUnread ? '1' : '';
        $unread = $isUnread ? '/`globalSettings`/' : null;
        $result = $signIn('kim');
        $unread = null;
        $check(
            $isUnread ? 'FOG cannot read the fallback role: refused, and the role stays' : 'a blank fallback role is no role',
            $isUnread ? 'refused' === $result && ['1', '5'] === TableUser::$rows[3]['roles'] && [['role', '1']] === TableDb::$grants[3] && $log('fallback role')
                : 'kim' === $result && ['5'] === TableUser::$rows[3]['roles']
        );
    }
    unset($settings['FOG_PLUGIN_LDAP_NOMATCH_ROLE']);
    TableDb::$grants = [];
    // Past links to the entry of server 1 itself. Another account has the name
    // in the second round.
    foreach ([[], ['kim' => '']] as $local) {
        $given($plain + [3 => $dc(3, 'example3', [])], ['boss' => 'ldap'] + $local, [3, $three, 3]);
        TableUser::$rows[3]['disabled'] = '1';
        TableDb::past(3, $one, 'example1');
        $check('a disabled account with a past link here and a link elsewhere refuses', 'refused' === $signIn('kim', 'example1') && 1 + count($local) === count($names()) && $log('is disabled'));
        foreach (['1', '0'] as $disabled) {
            $given([1 => $plain[1]], ['boss' => 'ldap', 'old' => 'ldap'] + $local);
            TableUser::$rows[4]['disabled'] = $disabled;
            TableDb::past(3, $one, 'example1');
            TableDb::past(4, $one, 'example1');
            $result = $signIn('kim', 'example1');
            $check(
                "two accounts with a past link to one entry, disabled $disabled",
                $disabled ? 'refused' === $result && 2 + count($local) === count($names()) && $log('is disabled') : ($local ? 'kim@example1' : 'kim') === $result
            );
        }
    }
    // Server 2 accepts the password and refuses the groups.
    $given($plain, ['boss' => 'ldap']);
    $servers[2]['row'] = ['useGroupMatch' => '1', 'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn', 'grpMemberAttr' => 'member', 'nestedGroups' => 'off'] + $servers[2]['row'];
    $servers[2]['groups'] = ['cn=staff,dc=x' => ['cn' => ['staff'], 'member' => ['uid=nobody']]];
    $mapped = [2 => ['staff']];
    TableUser::$rows[3]['disabled'] = '1';
    TableDb::past(3, $two, 'example2');
    $check('no group at server 2: a disabled account refuses', 'refused' === $signIn('kim', 'example1') && ['boss'] === $names() && $log('is disabled'));
    $mapped = [];
    // Server 2 has the entry of server 1 with another name.
    foreach ([[], ['kim' => '']] as $local) {
        $given([1 => $plain[1], 2 => $dc(2, 'example2', ['kimberly' => $one])], ['boss' => 'ldap'] + $local);
        TableUser::$rows[3]['disabled'] = '1';
        TableDb::past(3, $one, 'example2');
        $check('the same entry at server 2: a disabled account refuses', 'refused' === $signIn('kim', 'example1') && 1 + count($local) === count($names()) && $log('is disabled'));
    }
    $given($mixed($one, ['kim' => $one]), ['boss' => 'ldap']);
    TableDb::past(3, $one, 'example2');
    $check('and an enabled one is the account', 'boss' === $signIn('kim', 'example1') && ['boss'] === $names());
    // Server 2 knows the whole address, and a local account has the name.
    $given($plain, ['kim@example2' => 'ldap', 'kim' => ''], [2, $two, 3]);
    $servers[2]['row']['userNamAttr'] = 'mail';
    $servers[2]['names'] = ['kim@example2' => ['uid=kim,dc=x']];
    TableUser::$rows[3]['disabled'] = '1';
    $check('kim@example2 is disabled, and server 2 knows no kim', 'refused' === $signIn('kim', 'example1') && 2 === count($names()) && $log('is disabled'));
    // Without a choice: a disabled account that had an entry which accepts the
    // person. It has a link at a server that knows no kim, or none.
    foreach (['a link elsewhere' => [[3, $three, 3]], 'no link' => []] as $label => $rows) {
        foreach (['example1' => $one, 'example2' => $two] as $domain => $external) {
            $given($plain + [3 => $dc(3, 'example3', [])], ['boss' => 'ldap'], ...$rows);
            TableUser::$rows[3]['disabled'] = '1';
            TableDb::past(3, $external, $domain);
            $result = $signIn('kim');
            // 'local': core looks for a kim itself, and there is none. Without
            // a link the past link gives the account back, and core refuses
            // the disabled account.
            $check(
                "no choice, disabled with a past link of $domain and $label: no second account",
                ['boss'] === $names() && ($rows ? 'local' === $result && $log('is disabled') && 1 === count(TableDb::$pasts) : 'boss' === $result)
            );
        }
    }
    $given($plain, ['boss' => 'ldap'], [1, $one, 3]);
    TableUser::$rows[3]['disabled'] = '1';
    $check('no choice, disabled with a link: its own account, which core refuses', 'boss' === $signIn('kim') && ['boss'] === $names());
    foreach (['an enabled account' => ['0', $one, 'example1'], 'a past link without a domain' => ['1', $one, null], 'another entry' => ['1', $three, 'example1']] as $label => $row) {
        $given($plain + [3 => $dc(3, 'example3', [])], ['boss' => 'ldap'], [3, $three, 3]);
        TableUser::$rows[3]['disabled'] = $row[0];
        TableDb::past(3, $row[1], $row[2]);
        $check("no choice, $label: a new account, as before", 'kim' === $signIn('kim') && ['boss', 'kim'] === $names());
    }
    // An account with the name is the person's, as before.
    $given([1 => $plain[1], 3 => $dc(3, 'example3', [])], ['boss' => 'ldap', 'kim' => 'ldap'], [3, $three, 3]);
    TableUser::$rows[3]['disabled'] = '1';
    TableDb::past(3, $one, 'example1');
    $check('no choice, and the name has an account: as before', 'kim' === $signIn('kim') && [[1, $one, 4], [3, $three, 3]] === $links());
    // Server 1 knows the typed name, so it is as without a domain.
    $given($mixed($one, []));
    $check('a new account has the name that the server knows as typed', 'kim@example1' === $signIn('kim@example1', 'example1'));
    $given($mixed($one, ['kim@example1' => '']));
    // Another DN and no ID.
    $servers[2]['names']['kim@example1'] = ['uid=kim,dc=y'];
    $check('and the name must be the one of one person there too', 'refused' === $signIn('kim@example1', 'example1') && [] === $names());
    // Server 2 finds the entry, and is too busy for the password.
    $given($mixed($one, ['kim' => $two]));
    $servers[2]['passwords']['uid=kim,dc=x'] = 'other';
    $servers[2]['bindCodes'] = ['uid=kim,dc=x' => 51];
    $check('a server that is busy: refused', 'refused' === $signIn('kim', 'example1') && [] === $names() && $log('could not check server2'));
    $given($mixed('', ['kim' => '']));
    $check('nobody has an ID: refused', 'refused' === $signIn('kim', 'example1') && [] === $names() && $log('no external ID'));
    // Server 1 gives no ID.
    $given($mixed('', ['kim' => $two]));
    $servers[2]['row'] = ['useGroupMatch' => '1', 'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn', 'grpMemberAttr' => 'member', 'nestedGroups' => 'off'] + $servers[2]['row'];
    $servers[2]['groups'] = ['cn=staff,dc=x' => ['cn' => ['staff'], 'member' => ['uid=kim,dc=x']]];
    $mapped = [2 => ['staff']];
    $granted = [];
    $check('the account of kim@example1 gets no rights of the kim of server 2', 'kim@example1' === $signIn('kim', 'example1') && ['dc1', 'dc2'] === $told() && [] === $granted);
    $check('and kim gets them', 'kim' === $signIn('kim') && [2] === $granted);
    $mapped = [];

    // Servers without a domain.
    $three3 = $pair + [3 => $dc(3, null, ['kim' => $three, 'lee' => $three], ['name' => 'old one'])];
    $given($three3);
    $check('a server without a domain is asked too', 'lee' === $signIn('lee') && [[3, $three, 10]] === $links());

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
    $check('and a chosen domain means the directory', 'kim' === $signIn('kim@example1', 'example1') && ['dc1'] === $told());
    $given($pair, ['kim@example1' => 'oidc']);
    $check('also an account of another provider', 'local' === $signIn('kim@example1') && [] === $asked());

    $same = [1 => $dc(1, 'example1', ['kim' => $one]), 2 => $dc(2, 'example2', ['kim' => $one])];
    $given($same);
    $check('one ID at two servers: the first person', 'kim' === $signIn('kim@example1'));
    $check('one ID at two servers is one person: the same account', 'kim' === $signIn('kim@example2'));
    $check('one ID at two servers: two links', [[1, $one, 10], [2, $one, 10]] === $links());
    $given([1 => $same[1], 2 => $dc(2, 'example2', ['lee' => $one])], ['kim' => 'ldap'], [1, $one, 3]);
    $check('one ID and another name: the same account', 'kim' === $signIn('lee@example2') && [[1, $one, 3], [2, $one, 3]] === $links());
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
    foreach (['the same ID' => $same, 'no kim that the server tells about' => [1 => $pair[1], 2 => $dc(2, 'example2', [], ['bindDN' => '', 'bindPwd' => ''])]] as $label => $dcs) {
        $given($dcs, ['kim' => 'ldap']);
        $check("an account without a link, and the other server has $label", 'kim' === $signIn('kim@example1') && [[1, $one, 3]] === $links());
    }
    // The name at the server is the whole address, and not the one of kim.
    $given([1 => $pair[1], 2 => $dc(2, 'example2', ['kim@example2' => $two], ['userNamAttr' => 'mail'])], ['kim' => 'ldap']);
    $check('an account without a link, and another name at the server', 'kim@example2' === $signIn('kim@example2') && ['kim', 'kim@example2'] === $names());
    foreach (
        [
            'both servers have a kim' => $pair,
            'a server without a domain has a kim' => $none + [3 => $dc(3, null, ['kim' => $three])]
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
    $check('a new account waits for a server that is down, as without domains', 'refused' === $signIn('kim@example1') && [] === $names() && $log('could not check server2'));
    $down = [];
    $check('and is there when the server is back', 'kim' === $signIn('kim@example1'));
    $given($none, ["k\u{E9}m" => 'ldap']);
    $servers[1] = $dc(1, 'example1', ['kem' => $one]);
    $check('an account whose name differs by an accent', 'refused' === $signIn('kem@example1') && [] === $links());
    $given([1 => $dc(1, 'example1', ['kim' => $three]), 2 => $pair[2]], ['kim' => 'ldap'], [1, $one, 3]);
    $check('another entry of the same server has the name: refused', 'refused' === $signIn('kim@example1') && [[1, $one, 3]] === $links() && $log('An administrator can rename that account'));
    $given($pair, ['kim' => '', 'kim@example1' => '']);
    $check('both names are taken', 'refused' === $signIn('kim', 'example1') && 2 === count(TableUser::$rows) && $log('another account took the name'));
    $given([1 => $dc(1, 'example1', [$long . 'k' => $one]), 2 => $pair[2]], [$long . 'k' => '']);
    $check(
        'the name with the domain has 51 characters',
        'refused' === $signIn($long . 'k', 'example1') && ['dc1'] === $told() && 1 === count(TableUser::$rows) && $log('another account took the name')
    );

    // A directory that gives no ID.
    $noId = [1 => $dc(1, 'example1', ['kim' => '']), 2 => $dc(2, 'example2', [])];
    $given($noId);
    $check('no ID, and nobody else has the name', 'kim' === $signIn('kim@example1') && 'kim' === $signIn('kim@example1') && 1 === count(TableUser::$rows));
    $given([2 => $pair[2]] + $noId);
    $servers[2]['names']['kim'] = ['uid=kim,dc=y'];
    $check('no ID, and the other server has another kim', 'refused' === $signIn('kim@example1') && [] === TableUser::$rows);
    $check('the other server did not get the password', ['dc1'] === $told());
    $given([2 => $pair[2]] + $noId, ['kim' => 'ldap']);
    $check('no ID, and that can be the account of the other kim', 'refused' === $signIn('kim@example1') && ['kim'] === $names() && $log("another person's, at server2"));
    $given([2 => ['codes' => ['kim' => 1]] + $noId[2]] + $noId, ['kim' => 'ldap']);
    $check('no ID, and the other server does not say it', 'refused' === $signIn('kim@example1') && ['dc1'] === $told());
    $given([1 => $dc(1, 'example1', ['kim@example1' => ''], ['userNamAttr' => 'mail']), 2 => $dc(2, 'example2', ['kim@example1' => $two])], ['kim@example1' => 'ldap']);
    $servers[2]['passwords']['uid=kim@example1,dc=x'] = 'other';
    $check('no ID, and the whole name can be another person too', 'refused' === $signIn('kim', 'example1') && ['kim@example1'] === $names());
    $given([1 => $noId[1], 2 => $dc(2, 'example2', ['kim' => $two])], ['kim' => 'ldap'], [1, $one, 3]);
    $servers[2]['passwords']['uid=kim,dc=x'] = 'other';
    $check('no ID, and the account has a link: refused as with the bare name', 'refused' === $signIn('kim@example1') && 'local' === $signIn('kim') && [[1, $one, 3]] === $links());
    foreach (['a local account' => [['kim' => '']], 'an account of the other server' => [['kim' => 'ldap'], [2, $two, 3]]] as $label => $have) {
        $given($noId, ...$have);
        $check("no ID, and $label has the name", 'refused' === $signIn('kim@example1') && ['kim'] === $names());
    }
    $given([1 => $pair[1], 2 => $pair[2]], ['lee' => 'ldap'], [1, 'ad:' . substr($three, 5), 3]);
    $check('another kind of ID than the stored links: no new account', 'refused' === $signIn('kim@example1') && ['lee'] === $names());

    // The attribute is uid, and it holds the whole address of a person.
    $whole = [1 => $dc(1, 'company.com', ['kim@company.com' => $one]), 2 => $none[2]];
    foreach (['two domains' => $whole, 'one domain' => [1 => $whole[1]]] as $label => $dcs) {
        $given($dcs, ['kim@company.com' => 'ldap']);
        $check("uid has the whole name, $label: the old account", 'kim@company.com' === $signIn('kim@company.com') && [[1, $one, 3]] === $links() && ['dc1'] === $told());
        $check("uid has the whole name, $label: the domain chosen too", 'kim@company.com' === $signIn('kim@company.com', 'company.com') && [[1, $one, 3]] === $links());
        $given($dcs, ['kim@company.com' => 'ldap', 'kim' => '']);
        $check("uid has the whole name, $label: a local account has the short one", 'kim@company.com' === $signIn('kim@company.com') && [[1, $one, 3]] === $links());
        $given($dcs, ['kim@company.com' => '']);
        $check("uid has the whole name, $label: a local account has it", 'local' === $signIn('kim@company.com') && [] === $asked());
        $down = ['dc1'];
        $given($dcs, ['kim@company.com' => 'ldap']);
        $check("uid has the whole name, $label: no answer", 'refused' === $signIn('kim@company.com') && [] === $links());
        $down = [];
    }
    $given($whole);
    $check('uid has the whole name, two domains: a new account has it too', 'kim@company.com' === $signIn('kim@company.com') && [[1, $one, 10]] === $links());
    $given([1 => $whole[1]], ['kim@company.com' => 'ldap']);
    TableDb::past(3, $one, 'company.com');
    $check('uid has the whole name, one domain, and a past link decides', 'kim@company.com' === $signIn('kim@company.com') && [[1, $one, 3]] === $links());
    $given([1 => $whole[1]], ['kim@company.com' => 'ldap', 'kim' => 'ldap']);
    TableDb::past(3, $two, 'company.com');
    $check('and a past link keeps the whole name for another person: the account with the short name is not taken', 'kim@company.com@company.com' === $signIn('kim@company.com') && [[1, $one, 12]] === $links());
    $given([1 => $dc(1, 'company.com', ['kim' => $one]), 2 => $none[2]], ['kim' => 'ldap']);
    $check('uid has only the short name', 'kim' === $signIn('kim@company.com') && [[1, $one, 3]] === $links());
    $given([1 => $dc(1, 'company.com', ['kim' => $one], ['bindDN' => '', 'bindPwd' => '']), 2 => $none[2]]);
    $check('uid, and the server does not say it: the short name', 'kim' === $signIn('kim@company.com') && [[1, $one, 10]] === $links());
    $given([1 => $dc(1, 'company.com', ['kim' => $one, 'kim@company.com' => $three]), 2 => $none[2]]);
    $servers[1]['codes'] = ['kim@company.com' => 52];
    $check('uid, and the server gives an error for the typed name: no second name', 'refused' === $signIn('kim@company.com') && [] === $links());
    // One directory has kim and kim@company.com: two people, two accounts.
    foreach (['with IDs' => [$one, $three], 'without IDs' => ['', '']] as $label => list($short, $long2)) {
        foreach ([['kim', 'kim@company.com'], ['kim@company.com', 'kim']] as $order) {
            $given([1 => $dc(1, 'company.com', ['kim' => $short, 'kim@company.com' => $long2]), 2 => $none[2]]);
            $got = [];
            foreach (array_merge($order, $order) as $typed) {
                $got[] = $signIn($typed, 'company.com');
            }
            $check("uid, kim and kim@company.com $label, first $order[0]: " . implode(', ', $got), array_merge($order, $order) === $got && 2 === count($names()));
        }
    }
    $given($whole);
    $signIn('kim', 'company.com');
    $check('uid, and the domain is not typed: no whole name', [] === $links());

    // A server that knows people by a whole address.
    foreach (['userPrincipalName', 'mail'] as $attribute) {
        $upn = ['userNamAttr' => $attribute];
        $given([1 => $dc(1, 'company.com', ['kim@company.com' => $one], $upn), 2 => $pair[2]]);
        // The server knows the whole address, so that is the name without
        // domains too.
        $check("$attribute: the domain of the server is typed", 'kim@company.com' === $signIn('kim@company.com') && ['dc1'] === $told());
        $check("$attribute: the bare name is the kim of server 2", 'kim' === $signIn('kim') && [[1, $one, 10], [2, $two, 11]] === $links());
        $check("$attribute: the bare name and the chosen domain", 'kim@company.com' === $signIn('kim', 'company.com') && 'dc1' === $told()[0] && [[1, $one, 10], [2, $two, 11]] === $links());
        $given([1 => $dc(1, 'example1', ['kim@company.com' => $one], $upn), 2 => $pair[2]]);
        $check("$attribute: company.com is no domain, so every server is asked", 'kim@company.com' === $signIn('kim@company.com') && ['dc1', 'dc2'] === $asked());
        $given([1 => $dc(1, 'example1', ['kim@company.com' => $one], $upn), 2 => $pair[2]]);
        $check("$attribute: the address and the domain", 'kim@company.com' === $signIn('kim@company.com@example1') && ['dc1'] === $told());
        $check("$attribute: the address alone after that", 'kim@company.com' === $signIn('kim@company.com') && ['dc1'] === $told());
        $given([1 => $dc(1, 'company.com', ['k@company.com' => $one], $upn), 2 => $pair[2]]);
        $check("$attribute: a name of one character: the whole address", 'k@company.com' === $signIn('k@company.com') && [[1, $one, 10]] === $links());
        $given([1 => $dc(1, 'company.com', ['kim@company.com' => $one], $upn), 2 => $none[2]], ['kim' => 'ldap']);
        $check("$attribute: an old account that has only the short name is not taken", 'kim@company.com' === $signIn('kim@company.com') && [[1, $one, 11]] === $links());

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
            // Typed, the name is the one of the account. So every server is
            // asked, as without domains. Chosen, kim is another name.
            $isTyped = 'typed' === $how;
            $check("$label, and the other server has the address", $isTyped
                ? 'kim@company.com' === $signIn(...$typed) && [[1, $one, 3], [2, $two, 3]] === $links()
                : 'refused' === $signIn(...$typed) && [] === $links() && 1 === count($names()));
            $given($company, $whole);
            $down = ['dc2'];
            $got = $signIn(...$typed);
            $check("$label, and the other server is down: $got", ($isTyped ? 'local' : 'refused') === $got && [] === $links() && 1 === count($names()));
            $down = [];
            $given($company, $whole, [2, $two, 3]);
            $got = $signIn(...$typed);
            // Server 2 does not know the name now, so it is certain.
            $check("$label that another person has: $got", 'kim' === $got && [[1, $one, 11], [2, $two, 3]] === $links());
            $given($company, $whole);
            TableDb::past(3, $two, 'example2');
            $check("$label that lost its link", 'kim' === $signIn(...$typed) && [[1, $one, 11]] === $links());
        }
        $given($company, ['kim@company.com' => '']);
        $check("$attribute: a local account with the whole address", 'kim' === $signIn('kim', 'company.com') && [[1, $one, 11]] === $links());
        $given([1 => $dc(1, 'company.com', ['kem@company.com' => $one], $upn), 2 => $none[2]], ["k\u{E9}m@company.com" => 'ldap']);
        $check("$attribute: a whole address that differs by an accent", 'refused' === $signIn('kem', 'company.com') && [] === $links());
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
    $check('the same ID gets the account at the same time', 'kim' === $signIn('kim@example2') && [[1, $one, 3], [2, $one, 3]] === $links());
    $GLOBALS['before'] = [];

    /*
     * The rights end only when no server can have the person.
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
            'the only link, and server 2 has a kim' => [false, [1, $one, 3]],
            'a link to the other server too' => [false, [1, $one, 3], [2, $two, 3]],
            'a link to the other server only' => [false, [2, $one, 3]],
            'no link' => [false]
        ] as $label => $rows
    ) {
        $ends = array_shift($rows);
        $given([1 => $grouped(1, 'example1', $one), 2 => $ends ? $dc(2, 'example2', []) : $grouped(2, 'example2', $two)], ['kim' => 'ldap'], ...$rows);
        TableUser::$rows[3] += ['roles' => ['1', '5'], 'usergroups' => [], 'api' => '0'];
        TableDb::$grants = [3 => [['role', '1']]];
        $check("in no mapped group, $label: refused", 'refused' === $signIn('kim@example1') && ['dc1'] === $told());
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
        'local' === $signIn('kim') && ['1', '5'] === TableUser::$rows[4]['roles']
    );
    TableDb::$grants = $mapped = $admins = [];

    /*
     * Kerberos.
     */
    $corp = 'CORP.EXAMPLE';
    list($got, $have, $made) = $kerberos([1 => ['example1', $corp], 2 => ['example2', 'OTHER']], ['kim' => '']);
    $check('Kerberos: one domain has the realm', 'dc1' === $got[0] && ['kim', 'kim@example1'] === $have && 1 === count($made));
    list($got, $have, $made) = $kerberos([1 => ['example1', $corp, false], 2 => ['example2', $corp], 3 => ['example3', 'OTHER', false]]);
    $check('Kerberos: two domains have the realm, so both are asked', ['dc1', 'dc2'] === array_slice($got, 0, 2) && ['kim'] === $have && [2] === array_column($made, 0));
    list($got) = $kerberos([1 => ['example1', $corp], 2 => ['example2', $corp]], ['kim' => 'ldap'], [[1, $one, 3]]);
    $check('Kerberos: both are asked for an account with one link too', ['dc1', 'dc2'] === $got);
    foreach (['example1', null] as $domain) {
        list(, $have) = $kerberos([1 => [$domain, $corp], 2 => [$domain ? 'example2' : null, $corp]]);
        $check('Kerberos: two servers have a kim, so nobody gets in, with ' . ($domain ?: 'no') . ' domain', [] === $have);
    }
    list(, $have, $made) = $kerberos([1 => ['example1', 'OTHER', false], 2 => ['example2', 'OTHER', false], 3 => [null, $corp]]);
    $check('Kerberos: only a server without a domain has the realm', ['kim'] === $have && [3] === array_column($made, 0));
    list($got, $have) = $kerberos([1 => ['example1', $corp], 2 => ['example2', 'OTHER'], 3 => [null, $corp]]);
    $check('Kerberos: a server without a domain has it too', 'dc1' === $got[0] && ['kim'] === $have);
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
    $check('one domain, a bare name with a link: the same', 'kim' === $signIn('kim') && ['dc1', 'dc2'] === $asked());
    $check('one domain, typed: only that server gets the password', 'kim' === $signIn('kim@example1') && ['dc1'] === $told());
    $given($solo);
    $check('one domain, typed: a new account', 'kim' === $signIn('kim@example1') && ['dc1'] === $told() && [[1, $one, 10]] === $links());
    $given([1 => $solo[1], 2 => $dc(2, null, ['kim' => $two])]);
    $check('one domain, typed: another person at the other server', 'kim' === $signIn('kim@example1') && [[1, $one, 10]] === $links());
    $given($solo, ['kim' => '']);
    $check('one domain, typed: a local account has the name', 'kim@example1' === $signIn('kim@example1') && ['dc1'] === $told());

    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
    $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
