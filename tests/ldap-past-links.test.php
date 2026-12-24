<?php
/**
 * An account that lost its link to a directory still belongs to one person.
 *
 * Runs the real LDAPPluginHook, LDAPDeleteMassItems, LDAP, LDAPIdentity and
 * LDAPPastLink on the stand-ins of tests/stubs/ldap-sign-in.php:
 *
 *   - a person with the same name in another domain does not get the account;
 *   - the same entry of the same domain gets it back;
 *   - each way to remove a link keeps it as a past link, or is refused;
 *   - an account that is deleted leaves no past link;
 *   - with fewer than two domains a sign-in works as before;
 *   - a link counts for the last administrator only when it lets them in.
 *
 * Usage: php tests/ldap-past-links.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    require __DIR__ . '/stubs/ldap-sign-in.php';
    require dirname(__DIR__) . '/ldap/src/Hooks/LDAPDeleteMassItems.php';

    use FOG\Plugins\LDAP\Hooks\LDAPDeleteMassItems;
    use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;
    use FOG\Plugins\LDAP\Items\LDAP;
    use FOG\Plugins\LDAP\Items\LDAPIdentity;
    use FOG\Router\Route;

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
    list($one, $two, $three, $new) = [$id('1'), $id('2'), $id('3'), $id('4')];
    // A server at dc<number>, where each username has one entry with this ID.
    $dc = static function ($number, $domain, array $people) use ($server) {
        $of = $server;
        $of['row'] = [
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
    $deleteHook = (new ReflectionClass(LDAPDeleteMassItems::class))->newInstanceWithoutConstructor();
    // Account 3 is kim. 1 is the administrator role, given by hand.
    $given = static function (array $dcs, array ...$rows) {
        $GLOBALS['servers'] = $dcs;
        TableUser::$rows = [3 => [
            'id' => 3, 'name' => 'kim', 'authsource' => 'ldap', 'password' => 'x', 'display' => '',
            'roles' => ['1'], 'usergroups' => [], 'api' => '0'
        ]];
        TableDb::$links = TableDb::$pasts = $GLOBALS['deleting'] = [];
        foreach ($rows as $row) {
            TableDb::link(...$row);
        }
        newRequest();
    };
    $links = static function () {
        return array_map(static function ($row) {
            return [$row['server'], $row['external'], $row['user']];
        }, TableDb::$links);
    };
    $pasts = static function () {
        return array_map(static function ($row) {
            return [$row['user'], $row['external'], $row['domain']];
        }, TableDb::$pasts);
    };
    // The id of the account, or 0.
    $signIn = static function ($name) {
        $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = [];
        $user = $authenticated = null;
        (new LDAPPluginHook())->checkAddUser(
            ['username' => $name, 'password' => 'secret', 'user' => &$user, 'authenticated' => &$authenticated]
        );
        return $authenticated ? (int)$user->get('id') : 0;
    };
    $named = static function ($userId) {
        return TableUser::$rows[$userId]['name'] ?? null;
    };
    // The text of the refusal, or ''.
    $refusal = static function (callable $work) {
        try {
            $work();
        } catch (Exception $e) {
            return $e->getMessage();
        }
        return '';
    };
    $before = [];

    // Nobody at server 3 has the name, so it is no reason to refuse.
    $dcs = [1 => $dc(1, 'example1', ['kim' => $one]), 2 => $dc(2, 'example2', ['kim' => $two]), 3 => $dc(3, 'example3', [])];
    $kim = [1, $one, 3];

    /*
     * A server is deleted.
     */
    $goes = static function ($server = 1) {
        Route::deletemass('ldap', ['id' => [$server]]);
    };
    $given($dcs, $kim);
    $goes();
    $check('the server and its link are gone', [2, 3] === array_keys($servers) && [] === $links());
    $account = $signIn('kim@example2');
    $check('kim of another domain does not get the account', 3 !== $account);
    $check('kim of another domain gets an own account', 10 < $account && 'kim@example2' === $named($account));
    $check('the account keeps its rights and has no link', ['1'] === TableUser::$rows[3]['roles'] && [[2, $two, $account]] === $links());
    $servers[3] = $dc(3, 'example3', ['kim' => $three]);
    $check('nor does kim of the third domain', 'kim@example3' === $named($signIn('kim@example3')) && 3 === count(TableUser::$rows));
    $check('the bare name asks nobody', 0 === $signIn('kim'));
    $check('the past link says whose it is', [[3, $one, 'example1']] === $pasts());
    $servers[5] = $dc(5, 'example1', ['kim' => $one]);
    $check('the server comes back: the person gets the account back', 3 === $signIn('kim@example1'));
    $check('and has a link, and no past link', in_array([5, $one, 3], $links(), true) && [] === $pasts());
    $check('the other person keeps the own account', $account === $signIn('kim@example2'));

    foreach (
        [
            'the server comes back with another ID for the name' => ['example1', ['kim' => $new], 'kim', 'kim@example1'],
            'another domain gives the same ID' => ['example5', ['kim' => $one], 'kim', 'kim@example5'],
            'the server comes back and gives no ID' => ['example1', ['kim' => ''], 'kim', null],
            'the server comes back with another name for the ID' => ['example1', ['kimberly' => $one], 'kimberly', 'kim']
        ] as $label => list($domain, $people, $typed, $wanted)
    ) {
        $given($dcs, $kim);
        $goes();
        $servers[5] = $dc(5, $domain, $people);
        $account = $signIn("$typed@$domain");
        $check($label, $wanted === $named($account) && ('kim' === $wanted) === (3 === $account));
    }

    $given([2 => $dc(2, 'example2', []), 3 => $dc(3, ' ', ['kim' => $three])] + $dcs, [3, $three, 3]);
    $goes(3);
    $check('a server without a domain: the past link has none', [[3, $three, null]] === $pasts());
    $check('a server without a domain: kim of another domain', 'kim@example1' === $named($signIn('kim@example1')));
    $servers[5] = $dc(5, 'example3', ['kim' => $three]);
    $check('a server without a domain: it comes back with one', 'kim@example3' === $named($signIn('kim@example3')));
    $check('a server without a domain: the account has no link', !in_array(3, array_column($links(), 2), true));

    // Recently Deleted puts the server and the link back, not through link().
    $given($dcs, $kim);
    $goes();
    $account = $signIn('kim@example2');
    $servers[1] = $dcs[1];
    TableDb::link(...$kim);
    $check('a restored server: each person has the own account', 3 === $signIn('kim@example1') && $account === $signIn('kim@example2') && 2 === count(TableUser::$rows));

    // The path of an older core, which asks nobody before it deletes.
    $given($dcs, $kim);
    (new LDAP(1))->destroy();
    $check('an older core deletes the server', [2, 3] === array_keys($servers) && [] === $links() && [[3, $one, 'example1']] === $pasts());

    /*
     * A link is removed.
     */
    $admins = [99];
    $ways = [
        'through the API' => static function () {
            Route::deletemass('ldapidentity', ['id' => array_column(TableDb::$links, 'id')]);
        },
        'on the page' => static function () {
            (new LDAPIdentity(TableDb::$links[0]['id']))->removeLink();
        }
    ];
    foreach ($ways as $way => $remove) {
        $given($dcs, $kim);
        $remove();
        $check("a link removed $way", [] === $links() && [[3, $one, 'example1']] === $pasts());
        $check("a link removed $way: kim of another domain", 'kim@example2' === $named($signIn('kim@example2')));
        $check("a link removed $way: the same person", 3 === $signIn('kim@example1') && [] === $pasts());
    }

    /*
     * The account is deleted.
     */
    $given($dcs, $kim);
    TableUser::$rows[4] = ['id' => 4, 'name' => 'lee'] + TableUser::$rows[3];
    TableDb::link(2, $new, 4);
    TableDb::past(3, $two, 'example2');
    TableDb::past(4, $three, 'example3');
    Route::deletemass('user', ['id' => [3]]);
    $check('an account goes with its links and its past links', [4] === array_keys(TableUser::$rows) && [[2, $new, 4]] === $links() && [[4, $three, 'example3']] === $pasts());
    // A name that is free again is for everybody.
    $check('the name is free', 'kim' === $named($signIn('kim@example2')));
    Route::deletemass('ldapidentity', ['userID' => 4]);
    $check('a link that is removed after that is kept', in_array([4, $new, 'example2'], $pasts(), true));
    // Core stopped after it asked about the account.
    $asks = static function () use ($deleteHook) {
        $items = [];
        $deleteHook->deletemassitems(['classname' => 'user', 'itemIDs' => [3], 'removeItems' => &$items]);
    };
    $given($dcs, $kim);
    $asks();
    $goes();
    $check('an account that was not deleted after all', [[3, $one, 'example1']] === $pasts());
    $given($dcs, $kim);
    $asks();
    Route::deletemass('ldapidentity', ['userID' => [3]]);
    $check('the links of an account that is being deleted are not kept', [] === $links() && [] === $pasts());

    /*
     * The past link cannot be stored, or cannot be read.
     */
    $ways += ['with its server' => $goes, 'with its server on an older core' => static function () {
        (new LDAP(1))->destroy();
    }];
    $pastsFail = 'INSERT';
    foreach ($ways as $way => $remove) {
        $given($dcs, $kim);
        $text = $refusal($remove);
        $check("no past link, removed $way: $text", '' !== $text);
        $check("no past link, removed $way: nothing is gone", [$kim] === $links() && [1, 2, 3] === array_keys($servers) && !in_array('ldapgroup', $deleting, true));
    }
    $pastsFail = 'SELECT';
    $given($dcs, $kim);
    $check('past links that cannot be read: a link still works', 3 === $signIn('kim@example1'));
    foreach (['kim@example1', 'kim@example2'] as $typed) {
        $given($dcs);
        $check("past links that cannot be read: $typed without a link is refused", 0 === $signIn($typed) && [] === $links() && 1 === count(TableUser::$rows));
    }
    unset($pastsFail);

    // The files are new, and the update of the plugin did not run yet.
    $noPasts = true;
    foreach ($ways as $way => $remove) {
        $given($dcs, $kim);
        $check("before the update of the plugin, removed $way: refused", false !== strpos($refusal($remove), 'Update the LDAP plugin') && [$kim] === $links());
    }
    $given($dcs, $kim, [2, $new, 4]);
    Route::deletemass('user', ['id' => [3]]);
    $check(
        'before the update of the plugin an account can be deleted',
        [] === TableUser::$rows && [[2, $new, 4]] === $links() && !in_array('ldappastlink', $deleting, true)
    );
    $check('and the link of another account still cannot be removed', '' !== $refusal(static function () {
        Route::deletemass('ldapidentity', ['userID' => [4]]);
    }) && [[2, $new, 4]] === $links());
    $given([1 => $dc(1, null, ['kim' => $one])]);
    $check('before the update of the plugin a person signs in', 3 === $signIn('kim') && [$kim] === $links());
    $check('before the update of the plugin the accounts are counted', 0 === LDAPIdentity::withoutLink());
    $noPasts = false;

    /*
     * Which account a past link finds.
     */
    $given($dcs);
    TableDb::past(3, $one, 'example1');
    $check('an account that lost its link is not one that never had one', 0 === LDAPIdentity::withoutLink());
    TableUser::$rows[4] = ['id' => 4, 'name' => 'lee'] + TableUser::$rows[3];
    $check('one that never had a link is', 1 === LDAPIdentity::withoutLink());
    TableDb::past(4, $one, 'example1');
    $check('two accounts of one entry: refused', 0 === $signIn('kim@example1') && [] === $links());
    TableUser::$rows[4]['authsource'] = '';
    $check('a local account does not count', 3 === $signIn('kim@example1'));
    $given($dcs);
    TableUser::$rows[4] = ['id' => 4, 'name' => 'lee'] + TableUser::$rows[3];
    TableDb::past(4, $one, 'example1');
    TableDb::link(2, $new, 4);
    $servers[2] = $dc(2, 'example2', []);
    $servers[3] = $dc(3, 'example3', []);
    $check('an account that has a link again does not count', 3 === $signIn('kim@example1'));

    /*
     * Fewer than two domains.
     */
    foreach (['no domain' => null, 'one domain' => 'example1'] as $label => $domain) {
        $given([1 => $dc(1, $domain, ['kim' => $one]), 2 => $dc(2, null, ['kim' => $two])], $kim);
        $goes();
        $check("$label: the past link", [[3, $one, $domain]] === $pasts());
        $check("$label: the name decides, as before", 3 === $signIn('kim') && [[2, $two, 3]] === $links() && [] === $pasts());
        $given([1 => $dc(1, $domain, ['kim' => $one]), 2 => $dc(2, null, ['kim' => $two])], $kim);
        $goes();
        $servers = [2 => $dcs[2], 3 => $dcs[3]];
        $check("$label, and two later: kim of another domain", 'kim@example2' === $named($signIn('kim@example2')));
    }

    /*
     * The last administrator. Server 5 has no domain. Account 3 is kim, 4 is
     * lee, and 9 is local.
     */
    $judged = new ReflectionProperty(LDAPIdentity::class, '_judged');
    $judged->setAccessible(true);
    $atFive = [5, $id('5'), 3];
    $lee = [1, $new, 4];
    foreach (
        [
            'the other link is at a server without a domain' => [[$kim, $atFive], [3], 'ldap', 1, true],
            'the other link is at a server with a domain' => [[$kim, [2, $two, 3]], [3], 'ldap', 1, false],
            'one domain stays, so the server without one works again' => [[$kim, $atFive], [3], 'ldap', [1, 3, 6], false],
            'a server without a domain goes' => [[$kim, $atFive], [3], 'ldap', 5, false],
            'the other administrator has no way in, and the server goes' => [[$atFive, $lee], [3, 4], 'ldap', 1, true],
            'the other administrator has no way in, and the account goes' => [[$atFive, $lee], [3, 4], 'user', 4, true],
            'the other administrator has no way in, and the link goes' => [[$atFive, $lee], [3, 4], 'ldapidentity', null, true],
            'a local administrator stays' => [[$atFive, $lee], [3, 4, 9], 'user', 4, false],
            'no administrator has a way in' => [[$atFive, $lee], [3], 'user', 4, false]
        ] as $label => list($rows, $admins, $class, $what, $refuses)
    ) {
        $given($dcs + [5 => $dc(5, null, []), 6 => $dc(6, 'example6', [])], ...$rows);
        TableUser::$rows += [4 => ['id' => 4, 'name' => 'lee'] + TableUser::$rows[3], 9 => ['id' => 9, 'name' => 'loc', 'authsource' => ''] + TableUser::$rows[3]];
        FOG\Base\FOGBase::$FOGUser = new TableUser(9);
        $judged->setValue(null, []);
        $text = $refusal(static function () use ($class, $what) {
            Route::deletemass($class, ['id' => $what ?? TableDb::$links[1]['id']]);
        });
        $check("the last administrator: $label: $text", $refuses === (false !== strpos($text, 'no administrator who can sign in')) && $refuses === ('' !== $text));
    }

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
