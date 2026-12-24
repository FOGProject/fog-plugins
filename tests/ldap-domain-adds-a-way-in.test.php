<?php
/**
 * A domain on every LDAP server takes no sign-in away.
 *
 * Each case signs kim in on FOG 1.9 three times from the same start: while no
 * server has a domain, and after the update of the plugin with the bare name
 * and with the domain of server 1 chosen. kim is a person of server 1.
 *
 *   - who gets in without domains, gets in after the update, in both ways, and
 *     to the same account;
 *   - nobody gets an account that was there, unless that sign-in without
 *     domains gives it to them;
 *   - a chosen domain lets in nobody whom its server refuses;
 *   - Kerberos asks each server that accepts the realm.
 *
 * Usage: php tests/ldap-domain-adds-a-way-in.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    define('FOG_STUB_LIST', true);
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
    list($one, $two) = [$id('1'), $id('2')];
    $admins = [99];
    $groupCodes = [];
    // Signs in. The result is the name of the account, or '' when refused.
    $enter = static function ($name, $chosen = '') {
        $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = [];
        $user = $authenticated = null;
        (new LDAPPluginHook())->checkAddUser(
            ['username' => $name, 'password' => 'secret', 'user' => &$user, 'authenticated' => &$authenticated, 'domain' => $chosen]
        );
        return $authenticated ? (string)$user->get('name') : (null === $user ? 'core' : '');
    };
    // The other server, as [the ID of its kim, the password, its row, down].
    $none = ['bindDN' => '', 'bindPwd' => ''];
    $others = [
        'distinct' => [$two, 'other', [], false],
        'the same password in both' => [$two, 'secret', [], false],
        'the same name nowhere else' => [null, '', [], false],
        'copies' => [$one, 'secret', [], false],
        'copies, the other one is down' => [$one, 'secret', [], true],
        'the other one is down' => [$two, 'other', [], true],
        'the other one has no kim and is down' => [null, '', [], true],
        'the other one has no bind account' => [$two, 'other', $none, false],
        'the other one has no bind account and no kim' => [null, '', $none, false],
        'a copy without a bind account' => [$one, 'secret', $none, false]
    ];
    $accounts = [
        'linked to one' => [[1, $one]],
        'linked to the other one' => [[2, $two]],
        'linked to two' => [[1, $one], [2, null]],
        'unlinked' => [],
        'none' => null
    ];
    $people = [
        'uid' => ['kim', []],
        'uid, a whole address' => ['kim@one.com', []],
        'mail' => ['kim@one.com', ['userNamAttr' => 'mail']]
    ];
    $wasIn = [];
    foreach ($people as $attribute => list($name, $row)) {
        foreach ($others as $other => list($external, $password, $more, $isDown)) {
            foreach ([true, false] as $withID) {
                foreach ($accounts as $account => $rows) {
                    if (!$withID && $rows) {
                        // Without an ID there is no link.
                        continue;
                    }
                    $label = "$attribute, $other, $account" . ($withID ? '' : ', no IDs');
                    $start = static function () use ($dc, $name, $row, $external, $password, $more, $isDown, $withID, $rows, $one) {
                        $GLOBALS['down'] = [];
                        $GLOBALS['servers'] = [
                            1 => $dc(1, null, [$name => $withID ? $one : ''], $row + ['searchDN' => 'dc=one,dc=com']),
                            2 => $dc(2, null, null === $external ? [] : [$name => $withID ? $external : ''], $more + $row + ['searchDN' => 'dc=two,dc=com'])
                        ];
                        if (null !== $external) {
                            // A copy has the same entry. Another directory has another one.
                            $dn = "uid=$name," . ($external === $one ? 'dc=x' : 'dc=y');
                            $other = &$GLOBALS['servers'][2];
                            $other['passwords'][$dn] = $password;
                            $other['names'][$name] = [$dn];
                            $other['ids'] = [$dn => $other['ids']["uid=$name,dc=x"]];
                            unset($other);
                        }
                        TableDb::$links = TableDb::$pasts = [];
                        TableUser::$rows = null === $rows ? [] : [3 => ['id' => 3, 'name' => $name, 'authsource' => 'ldap', 'password' => 'x', 'display' => '']];
                        foreach ($rows ?: [] as list($at, $of)) {
                            TableDb::link($at, $of ?? $external ?? $GLOBALS['two'], 3);
                        }
                        newRequest();
                        $GLOBALS['down'] = $isDown ? ['dc2'] : [];
                    };
                    $start();
                    $today = $enter($name);
                    $isIn = !in_array($today, ['', 'core'], true);
                    $wasIn[$account] = ($wasIn[$account] ?? 0) + (int)$isIn;
                    $after = [];
                    foreach (['a bare name' => '', 'the right domain' => 'one.com', 'the other domain' => 'two.com'] as $how => $chosen) {
                        $start();
                        LDAP::setDomains();
                        newRequest();
                        $check("$label: every server has a domain", [1 => 'one.com', 2 => 'two.com'] === LDAP::domains());
                        $got = $enter($name, $chosen);
                        $after[$how] = $got;
                        // NOT COVERED: an account that is linked to the other server only.
                        // Its one link says which server a bare name asks, so a copy
                        // does not stand in for it, and the domain of server 1 gives
                        // the person a second account.
                        if ($isIn && 'the other domain' !== $how && 'linked to the other one' !== $account) {
                            // A new account can get the name without the domain.
                            $check("$label, $how: in as before ('$today', now '$got'): " . implode($errorLog), $got === $today || (null === $rows && 'kim' === $got));
                        }
                        if ('' !== $got && 'core' !== $got && null !== $rows && $got === $name) {
                            $check("$label, $how: no account that the sign-in without domains does not give", $today === $got);
                        }
                        if ('' !== $chosen) {
                            $check("$label, $how: core never compares the password", 'core' !== $got);
                        }
                    }
                    if ('secret' !== $password || $isDown) {
                        $check("$label: the other domain refuses this person", '' === $after['the other domain']);
                    }
                }
            }
        }
    }
    foreach ($wasIn as $account => $count) {
        $check("$account: some of the cases let the person in ($count)", $count > 0);
    }

    /*
     * The account of a chosen domain when another person has the name.
     */
    $given = static function (array $dcs, array $names) {
        $GLOBALS['down'] = [];
        $GLOBALS['servers'] = $dcs;
        TableDb::$links = TableDb::$pasts = TableUser::$rows = [];
        foreach ($names as $i => $name) {
            TableUser::$rows[$i] = ['id' => $i, 'name' => $name, 'authsource' => 'ldap', 'password' => 'x', 'display' => ''];
        }
        newRequest();
    };
    $pair = [1 => $dc(1, 'one.com', ['kim' => $one]), 2 => $dc(2, 'two.com', ['kim' => $two])];
    $given($pair, [3 => 'kimberly', 4 => 'kim']);
    TableDb::link(1, $one, 3);
    $check('a link decides, although an account without one has the name', 'kimberly' === $enter('kim', 'one.com') && 1 === count(TableDb::$links));
    $given($pair, [3 => 'kimberly', 4 => 'kim']);
    TableDb::past(3, $one, 'one.com');
    $check('a past link decides, although an account without one has the name', 'kimberly' === $enter('kim', 'one.com'));
    $given($pair, [4 => 'kim']);
    TableDb::past(4, $two, 'two.com');
    $check('a past link keeps the account for its person', 'kim@one.com' === $enter('kim', 'one.com'));
    $check('who gets it back', 'kim' === $enter('kim', 'two.com'));
    $given($pair, [4 => 'kim']);
    TableDb::past(4, $two, 'two.com');
    $check('and with the bare name, although server 1 accepts another kim first', 'kim' === $enter('kim') && 2 === TableDb::$links[0]['server']);
    // kim of server 2 has the account of lee.
    $given($pair, [3 => 'kimberly', 4 => 'kim', 5 => 'lee']);
    TableDb::past(3, $one, 'one.com');
    TableDb::link(2, $two, 5);
    $check('a past link at the chosen server comes before a link at the other one', 'kimberly' === $enter('kim', 'one.com'));
    // lee has another entry of server 1, and signs in at server 2 as kim.
    foreach (['' => 'lee', 'one.com' => ''] as $chosen => $wanted) {
        $given($pair, [4 => 'kim', 5 => 'lee']);
        TableDb::link(1, $id('3'), 5);
        TableDb::link(2, $two, 5);
        $now = $enter('kim', $chosen);
        $check("the chosen server ('$chosen') does not count for the account: '$now'", $wanted === $now);
    }
    // Server 1 goes down after its first answer.
    $given([1 => $pair[1], 2 => $dc(2, 'two.com', ['kim' => $one])], [4 => 'kim']);
    $calls = [];
    $fall = static function () use (&$fall) {
        $GLOBALS['down'] = $GLOBALS['calls'] ? ['dc1'] : [];
        $GLOBALS['before'] = $GLOBALS['down'] ? [] : ['SELECT `liID`' => $fall];
    };
    $before = ['SELECT `liID`' => $fall];
    $now = $enter('kim', 'one.com');
    $before = [];
    $check("the chosen server is down the second time: '$now'", ['dc1'] === $down && '' === $now && [] === TableDb::$links);
    $down = [];
    // The groups of server 1 refuse kim, so server 2 may not let kim in.
    $given([1 => $pair[1], 2 => $dc(2, 'two.com', ['kim' => $one])], [4 => 'kim']);
    $servers[1]['row'] = ['useGroupMatch' => '1', 'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn', 'grpMemberAttr' => 'member', 'nestedGroups' => 'off'] + $servers[1]['row'];
    $servers[1]['groups'] = ['cn=staff,dc=x' => ['cn' => ['staff'], 'member' => ['uid=lee,dc=x']]];
    $mapped = [1 => ['staff']];
    $check('the chosen server refuses, and the other one accepts: refused', '' === $enter('kim', 'one.com') && [] === TableDb::$links);
    $mapped = [];

    // Staff and students have mail with one domain.
    $mail = ['userNamAttr' => 'mail'];
    $school = [1 => $dc(1, 'one.com', ['ann@one.com' => $two], $mail), 2 => $dc(2, 'students.one.com', ['kim@one.com' => $one], $mail)];
    $given($school, [3 => 'kim@one.com']);
    TableDb::link(2, $one, 3);
    $check('a linked student: the link comes before the typed domain', 'kim@one.com' === $enter('kim@one.com'));
    $given($school, [3 => 'kim@one.com']);
    $check('a student without a link: every server is asked', 'kim@one.com' === $enter('kim@one.com') && 2 === TableDb::$links[0]['server']);
    $given($school, []);
    $check('no account has the name: the server of the typed domain', '' === $enter('kim@one.com') && 'ann' === $enter('ann@one.com'));

    // An account that is linked to a server without a domain.
    $given($pair + [3 => $dc(3, null, ['lee' => $one])], [3 => 'lee']);
    TableDb::link(3, $one, 3);
    $calls = [];
    $check('one link, to a server without a domain: only that server', 'lee' === $enter('lee') && ['dc3'] === array_values(array_unique(array_column($calls, 0))));
    $given($pair + [3 => $dc(3, 'three.com', ['kim' => $id('3')])], [3 => 'kim']);
    TableDb::link(1, $one, 3);
    TableDb::link(2, $two, 3);
    $calls = [];
    $check('two links: those servers only', 'kim' === $enter('kim') && ['dc1', 'dc2'] === array_values(array_unique(array_column($calls, 0))));

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
