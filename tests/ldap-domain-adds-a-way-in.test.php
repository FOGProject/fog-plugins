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
        // The same person when the other server is a copy.
        'linked to the other one' => [[2, null]],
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
                        // In another directory the link is the one of another person.
                        if ($isIn && 'the other domain' !== $how && ('linked to the other one' !== $account || $external === $one)) {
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
    $check('a link decides, although an account without one has the name', 'kimberly' === $enter('kim', 'one.com') && !in_array(4, array_column(TableDb::$links, 'user')));
    $given($pair, [3 => 'kimberly', 4 => 'kim']);
    TableDb::past(3, $one, 'one.com');
    $check('a past link decides, although an account without one has the name', 'kimberly' === $enter('kim', 'one.com'));
    $given($pair, [4 => 'kim']);
    TableDb::past(4, $two, 'two.com');
    $servers[2]['passwords']['uid=kim,dc=x'] = 'other';
    $check('a past link keeps the account for its person', 'kim@one.com' === $enter('kim', 'one.com'));
    $given($pair, [4 => 'kim']);
    TableDb::past(4, $two, 'two.com');
    $check('who gets it back, also with the other domain', 'kim' === $enter('kim', 'one.com') && [2] === array_column(TableDb::$links, 'server'));
    $given($pair, [4 => 'kim']);
    TableDb::past(4, $two, 'two.com');
    $check('and with its own', 'kim' === $enter('kim', 'two.com'));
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
    $check("the chosen server is down after it accepted: '$now'", ['dc1'] === $down && 'kim' === $now && 4 === TableDb::$links[0]['user']);
    $down = [];
    // The groups of server 1 refuse kim, so server 2 may not let kim in.
    $given([1 => $pair[1], 2 => $dc(2, 'two.com', ['kim' => $one])], [4 => 'kim']);
    $servers[1]['row'] = ['useGroupMatch' => '1', 'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn', 'grpMemberAttr' => 'member', 'nestedGroups' => 'off'] + $servers[1]['row'];
    $servers[1]['groups'] = ['cn=staff,dc=x' => ['cn' => ['staff'], 'member' => ['uid=lee,dc=x']]];
    $mapped = [1 => ['staff']];
    $check('the chosen server refuses, and the other one accepts: refused', '' === $enter('kim', 'one.com') && [] === TableDb::$links);
    $mapped = [];

    /*
     * kim is linked to server 2 only, and server 1 accepts the password.
     */
    $told = static function () {
        $sent = array_filter($GLOBALS['calls'], static function ($call) {
            return 'bind' === $call[1] && 'secret' === ($call[2][1] ?? '');
        });
        return array_values(array_unique(array_column($sent, 0)));
    };
    // $at is the ID of kim at server 1.
    $linked = static function ($at, array $row = []) use ($given, $dc, $one) {
        $given([1 => $dc(1, 'one.com', ['kim' => $at], $row), 2 => $dc(2, 'two.com', ['kim' => $one])], [3 => 'kim', 4 => 'lee']);
        // The entry of server 1 is under another search base.
        $GLOBALS['servers'][1]['row']['searchDN'] = 'ou=staff,dc=z';
        $GLOBALS['servers'][1]['names']['kim'] = ['uid=kim,ou=staff,dc=z'];
        $GLOBALS['servers'][1]['ids'] = ['uid=kim,ou=staff,dc=z' => reset($GLOBALS['servers'][1]['ids'])];
        $GLOBALS['servers'][1]['passwords']['uid=kim,ou=staff,dc=z'] = 'secret';
        TableDb::link(2, $one, 3);
        $GLOBALS['calls'] = [];
    };
    $servedBy = static function () {
        $rows = array_column(TableDb::$links, 'user', 'server');
        ksort($rows);
        return $rows;
    };
    $linked($one);
    $check('a bare name: every server in its order, also when one is linked', 'kim' === $enter('kim') && ['dc1', 'dc2'] === $told() && [1 => 3, 2 => 3] === $servedBy());
    $linked($one);
    $servers[2]['passwords']['uid=kim,dc=x'] = 'other';
    $check('the linked server refuses the password: the copy lets the person in, as without domains', 'kim' === $enter('kim') && ['dc1', 'dc2'] === $told());
    $linked($one);
    $down = ['dc2'];
    $check('the linked server is down, the same ID under another search base', 'kim' === $enter('kim') && ['dc1'] === $told() && [1 => 3, 2 => 3] === $servedBy());
    $linked($one);
    $down = ['dc2'];
    $asks = [];
    LDAPPluginHook::provisionFromDirectory('kim', static function ($LDAP, $name) use (&$asks) {
        $asks[] = (int)$LDAP->get('id');
        return [
            'matched' => $LDAP->authLDAP($name, 'secret'),
            'display' => static function () {
                return 'Kim';
            },
            'refusal' => [$LDAP, 'otherNameRefusal'],
            'lists' => [$LDAP, 'listsController']
        ];
    });
    $check('each server is asked once: ' . json_encode($asks), [1, 2] === $asks);
    $down = [];
    $linked($one);
    $servers[3] = $dc(3, 'three.com', ['kim' => $one]);
    TableDb::link(3, $one, 3);
    $down = ['dc2', 'dc3'];
    $check('two links, and both servers are down: the copy lets the person in', 'kim' === $enter('kim') && ['dc1'] === $told());
    // Only what a sign-in turned off comes on. An off by an administrator stays.
    foreach (['signin' => '1', '' => '0'] as $offBy => $api) {
        $linked($one, ['allowapi' => '1']);
        $down = ['dc2'];
        TableUser::$rows[3] = ['api' => '0', 'apiOffBy' => $offBy] + TableUser::$rows[3];
        $check("the copy comes first, so it decides about API access that '$offBy' turned off", 'kim' === $enter('kim') && $api === TableUser::$rows[3]['api']);
    }
    foreach (['another ID' => $two, 'no ID' => ''] as $label => $at) {
        $linked($at);
        $down = ['dc2'];
        $now = $enter('kim');
        // As without domains, core compares the random password of the account.
        $check("the linked server is down, the same name with $label: '$now'", 'core' === $now && [2 => 3] === $servedBy());
    }
    $linked($two);
    TableDb::link(1, $two, 4);
    $down = ['dc2'];
    $now = $enter('kim');
    $check("the linked server is down, the entry of the other one is lee's: '$now'", 'lee' === $now && [1 => 4, 2 => 3] === $servedBy());

    $linked($one);
    $check('the domain of the copy, the same ID under another search base', 'kim' === $enter('kim', 'one.com') && [1 => 3, 2 => 3] === $servedBy() && 2 === count(TableUser::$rows));
    $linked($one);
    $down = ['dc2'];
    $check('also while the linked server is down', 'kim' === $enter('kim', 'one.com') && [1 => 3, 2 => 3] === $servedBy());
    $linked($two);
    $check('another ID, and the same password at both: one person', 'kim' === $enter('kim', 'one.com') && [1 => 3, 2 => 3] === $servedBy());
    $linked($two);
    $servers[2]['passwords']['uid=kim,dc=x'] = 'other';
    $check('the domain of a server that has the name with another ID: another person', 'kim@one.com' === $enter('kim', 'one.com') && 3 === $servedBy()[2] && 3 !== $servedBy()[1]);
    $linked($one);
    $servers[1]['row']['userNamAttr'] = 'mail';
    $servers[1]['names'] = ['kim@one.com' => $servers[1]['names']['kim']];
    $check('a copy that knows kim by the mail address only', 'kim' === $enter('kim', 'one.com') && 2 === count(TableUser::$rows) && [1 => 3, 2 => 3] === $servedBy());
    $linked($one);
    $down = ['dc1'];
    $check('the chosen server is down: refused, and nobody else is asked', '' === $enter('kim', 'one.com') && [] === $told() && [2 => 3] === $servedBy());
    $down = [];

    // Staff and students have mail with one domain.
    $mail = ['userNamAttr' => 'mail'];
    $school = [1 => $dc(1, 'one.com', ['ann@one.com' => $two], $mail), 2 => $dc(2, 'students.one.com', ['kim@one.com' => $one], $mail)];
    $given($school, [3 => 'kim@one.com']);
    TableDb::link(2, $one, 3);
    $check('a linked student signs in with the mail address', 'kim@one.com' === $enter('kim@one.com'));
    $given($school, [3 => 'kim@one.com']);
    $check('a student without a link too, as without domains', 'kim@one.com' === $enter('kim@one.com') && 2 === TableDb::$links[0]['server']);
    $given($school, [3 => 'kim@one.com']);
    $check('the domain of the staff chosen: refused', '' === $enter('kim@one.com', 'one.com') && [] === TableDb::$links);
    $check('and with the own domain chosen', 'kim@one.com' === $enter('kim@one.com', 'students.one.com') && 2 === TableDb::$links[0]['server']);
    $given($school, []);
    $check('no account has the name: both get one, as without domains', 'kim@one.com' === $enter('kim@one.com') && 'ann@one.com' === $enter('ann@one.com'));

    // An account that is linked to a server without a domain.
    $given($pair + [3 => $dc(3, null, ['lee' => $one])], [3 => 'lee']);
    TableDb::link(3, $one, 3);
    $calls = [];
    $check('one link, to a server without a domain: every server', 'lee' === $enter('lee') && ['dc1', 'dc2', 'dc3'] === array_values(array_unique(array_column($calls, 0))));
    $given($pair + [3 => $dc(3, 'three.com', ['kim' => $id('3')])], [3 => 'kim']);
    TableDb::link(1, $one, 3);
    TableDb::link(2, $two, 3);
    $calls = [];
    $check('two links: every server', 'kim' === $enter('kim') && ['dc1', 'dc2', 'dc3'] === array_values(array_unique(array_column($calls, 0))));

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
