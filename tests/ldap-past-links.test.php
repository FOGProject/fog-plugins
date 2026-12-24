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
 *   - the same holds when one domain is left, or none;
 *   - a past link without a domain changes nothing while fewer than two
 *     servers have one;
 *   - a link counts for the last administrator only when it lets them in.
 *
 * Usage: php tests/ldap-past-links.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    require __DIR__ . '/stubs/ldap-sign-in.php';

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
    list($one, $two, $three, $new) = [$id('1'), $id('2'), $id('3'), $id('4')];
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
    $before = $groupCodes = [];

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
     * FOG 1.8 reads the ids of the links and deletes by the server.
     */
    $withServer = ['with its server' => $goes, 'with its server on an older core' => static function () {
        (new LDAP(1))->destroy();
    }];
    foreach ($withServer as $way => $remove) {
        $given($dcs, $kim);
        $GLOBALS['before'] = ['INSERT INTO `ldapPastLink`' => static function () use ($new) {
            TableDb::link(1, $new, 4);
        }];
        $remove();
        $check("a link that a sign-in makes while one is removed $way", [] === $links() && [[3, $one, 'example1'], [4, $new, 'example1']] === $pasts());
        $given($dcs, $kim);
        $idsFail = 'ldapidentity';
        $remove();
        $check("the ids of the links cannot be read, removed $way", [] === $links() && [[3, $one, 'example1']] === $pasts());
        // The next delete is of one link only.
        $idsFail = '';
        TableDb::link(2, $two, 3);
        TableDb::link(1, $new, 4);
        Route::deletemass('ldapidentity', ['serverID' => [2]]);
        $check("the next link that is removed $way", [[3, $one, 'example1'], [3, $two, 'example2']] === $pasts());
    }
    $GLOBALS['before'] = [];
    foreach (['ldap' => [['id' => [1]], 'no LDAP server'], 'ldapidentity' => [['serverID' => [1]], 'no link']] as $class => list($filter, $says)) {
        $given($dcs, $kim);
        $idsFail = $class;
        $text = $refusal(static function () use ($class, $filter) {
            Route::deletemass($class, $filter);
        });
        $check("the ids of $class cannot be read: $text", false !== strpos($text, $says) && [$kim] === $links() && isset($servers[1]));
    }
    $idsFail = '';
    $given($dcs, $kim);
    TableUser::$rows[4] = ['id' => 4, 'name' => 'lee'] + TableUser::$rows[3];
    Route::deletemass('user', ['id' => [4]]);
    $check('an account without a link can go', [3] === array_keys(TableUser::$rows) && [$kim] === $links());
    // Core stopped after it asked about the server.
    $items = [];
    $deleteHook->deletemassitems(['classname' => 'ldap', 'itemIDs' => [2], 'removeItems' => &$items]);
    TableDb::link(2, $two, 3);
    Route::deletemass('user', ['id' => [9]]);
    $check('a server that was not deleted after all', [] === $pasts() && 2 === count($links()));

    /*
     * The past link cannot be stored, or cannot be read.
     */
    $ways += $withServer;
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
    TableDb::past(4, $new, null);
    $check('nor does a past link without a domain say whose it is', 1 === LDAPIdentity::withoutLink());
    TableDb::$pasts = array_slice(TableDb::$pasts, 0, 1);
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
     * Fewer than two domains. A past link without a domain does not count.
     */
    $lost = 'the account is reserved by a removed link. An administrator can remove the past link on the Directory Links tab';
    $says = static function ($reason) {
        return 1 === count($GLOBALS['errorLog']) && false !== strpos($GLOBALS['errorLog'][0], $reason);
    };
    $plain = [1 => $dc(1, null, ['kim' => $one]), 2 => $dc(2, null, ['kim' => $two])];
    $given($plain, $kim);
    $goes();
    $check('no domain: the past link has none', [[3, $one, null]] === $pasts());
    $check('no domain: the name decides, as before', 3 === $signIn('kim') && [[2, $two, 3]] === $links() && [] === $pasts());
    $given($plain, $kim);
    $goes();
    $servers = [2 => $dcs[2]];
    $check('no domain, and one later: the name decides', 3 === $signIn('kim@example2'));
    $given($plain, $kim);
    $goes();
    $servers = [2 => $dcs[2], 3 => $dcs[3]];
    $check('no domain, and two later: kim of another domain', 'kim@example2' === $named($signIn('kim@example2')));

    // Two domains, and then one.
    $mine = [[3, $one, 'example1']];
    $two2 = [1 => $dcs[1], 2 => $dcs[2]];
    foreach (['kim', 'kim@example2'] as $typed) {
        $given($two2, $kim);
        $goes();
        $account = $signIn($typed);
        $check("one domain stays, $typed: an own account", 'kim@example2' === $named($account) && [[2, $two, $account]] === $links());
        $check("one domain stays, $typed: the old account keeps its past link", $mine === $pasts() && ['1'] === TableUser::$rows[3]['roles']);
        $check("one domain stays, $typed: the same account the next time", $account === $signIn('kim') && $account === $signIn('kim@example2') && $mine === $pasts());
    }
    // Server 3 has no domain, and accepts the same name and password.
    $given($two2 + [3 => $dc(3, null, ['kim' => $three])], $kim);
    $goes();
    $account = $signIn('kim');
    $check('only the server with the domain counts', 'kim@example2' === $named($account) && [[2, $two, $account]] === $links() && $mine === $pasts());
    $given($two2, $kim);
    $goes();
    $servers[2] = $dc(2, 'example2', ['kim' => '']);
    $check('one domain stays, and gives no ID: refused', 0 === $signIn('kim') && $says('another account has the name') && 1 === count(TableUser::$rows));
    $given($two2, $kim);
    $goes();
    TableUser::$rows[4] = ['id' => 4, 'name' => 'kim@example2', 'authsource' => ''] + TableUser::$rows[3];
    $check('one domain stays, and both names are taken: refused', 0 === $signIn('kim') && $says('other accounts have the name') && $mine === $pasts());
    $given($two2, $kim);
    $goes();
    $GLOBALS['before'] = ['START TRANSACTION' => static function () use ($two) {
        TableUser::$rows[11] = ['id' => 11, 'name' => 'kim@example2'] + TableUser::$rows[3];
        TableDb::link(2, $two, 11);
    }];
    $check('one domain stays, and the person signs in twice at once', 11 === $signIn('kim') && 2 === count(TableUser::$rows) && $mine === $pasts());
    $GLOBALS['before'] = [];

    // No domain is left.
    $none = [2 => $dc(2, null, ['kim' => $two]), 3 => $dc(3, null, ['kim' => $three])];
    foreach (['one server' => [2 => $none[2]], 'two servers' => $none] as $label => $left) {
        $given($two2, $kim);
        $goes();
        $servers = $left;
        $check("no domain stays, $label: refused, and the log says why", 0 === $signIn('kim') && $says($lost));
        $check("no domain stays, $label: nothing changes", [] === $links() && $mine === $pasts() && 1 === count(TableUser::$rows));
    }
    $given([2 => $none[2]]);
    $loses = ['START TRANSACTION' => static function () use ($one) {
        TableDb::past(3, $one, 'example1');
    }];
    $GLOBALS['before'] = $loses;
    $check('the link is lost during the sign-in: refused', 0 === $signIn('kim') && $says($lost) && [] === $links() && $mine === $pasts());
    $given([5 => $dc(5, 'example1', ['kim' => $new])]);
    $GLOBALS['before'] = $loses;
    $check('the link is lost during the sign-in, same domain, another ID: refused', 0 === $signIn('kim') && $says($lost) && [] === $links() && $mine === $pasts());
    $GLOBALS['before'] = [];
    // Another server has the name with another password.
    $given($none);
    $servers[3]['passwords']['uid=kim,dc=x'] = 'other';
    TableDb::past(3, $one, 'example1');
    $check('no domain stays, and another server has a kim: the log says why', 0 === $signIn('kim') && $says($lost));
    // Account 4 can be the one of the person at server 3, who signs in too.
    $given([2 => $dcs[2], 3 => $dc(3, null, ['kim' => $three, 'kim@example2' => $three])]);
    $servers[2]['row']['userNamAttr'] = 'mail';
    TableUser::$rows[4] = ['id' => 4, 'name' => 'kim@example2'] + TableUser::$rows[3];
    TableDb::past(3, $one, 'example1');
    $check('an old account with the whole address, and two servers have it: refused', 0 === $signIn('kim') && $says('has a person with it too') && [] === $links());
    // A half-done update of the plugin.
    $given([1 => $dcs[1]]);
    $noPasts = true;
    $check('one domain, and no table for past links yet', 3 === $signIn('kim'));
    $noPasts = false;

    // example1 comes back.
    foreach (
        [
            'the only domain' => [],
            'with a server without a domain' => [2 => $dc(2, null, [])],
            'with one other domain' => [2 => $dcs[2]]
        ] as $label => $more
    ) {
        foreach (['kim', 'kim@example1'] as $typed) {
            // With two domains only a link says what a bare name means.
            $asks = 'kim' !== $typed || 'with one other domain' !== $label;
            $given($two2, $kim);
            $servers = [5 => $dc(5, 'example1', ['kim' => $one])] + $more;
            TableDb::$links = [];
            TableDb::past(3, $one, 'example1');
            $check("example1 is back, $label, $typed: the account is back", ($asks ? 3 : 0) === $signIn($typed));
            $check("example1 is back, $label, $typed: the links", $asks ? [[5, $one, 3]] === $links() && [] === $pasts() : $mine === $pasts());
            $given([5 => $dc(5, 'example1', ['kim' => $new])] + $more);
            TableDb::past(3, $one, 'example1');
            $check(
                "example1 is back, $label, $typed: another ID does not get it",
                ($asks ? 'kim@example1' : null) === $named($signIn($typed)) && $mine === $pasts() && !in_array(3, array_column($links(), 2), true)
            );
        }
    }
    $given([5 => $dc(5, 'example1', ['kimberly' => $one])]);
    TableDb::past(3, $one, 'example1');
    $check('example1 is back, and the person has another name', 3 === $signIn('kimberly') && 'kim' === TableUser::$rows[3]['name'] && [] === $pasts());
    $given([5 => $dc(5, null, ['kim' => $one])]);
    TableDb::past(3, $one, 'example1');
    $check('the server is back without its domain: refused', 0 === $signIn('kim') && $says($lost));

    // A person whom the groups of the server refuse ends no rights of others.
    foreach (['a past link' => true, 'no past link' => false] as $label => $isPast) {
        $grouped = $dc(2, 'example2', ['kim' => $two]);
        $grouped['row'] = ['useGroupMatch' => '1', 'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn', 'grpMemberAttr' => 'member', 'nestedGroups' => 'off'] + $grouped['row'];
        $grouped['groups'] = ['cn=staff,dc=x' => ['cn' => ['staff'], 'member' => ['uid=lee,dc=x']]];
        $given([2 => $grouped]);
        $mapped = [2 => ['staff']];
        TableDb::$grants = [3 => [['role', '1']]];
        $isPast && TableDb::past(3, $one, 'example1');
        $check("in no mapped group, and the name has $label", 0 === $signIn('kim') && ($isPast ? ['1'] : []) === TableUser::$rows[3]['roles']);
        TableDb::$grants = $mapped = [];
    }

    // Kerberos proves a name, and no password.
    $kerberos = static function ($name, $chosen = '') {
        $GLOBALS['errorLog'] = [];
        $foreign = false;
        $user = LDAPPluginHook::provisionFromDirectory($name, static function ($LDAP, $sent) {
            return [
                'matched' => $LDAP->kerberosLookup($sent),
                'display' => static function () {
                    return 'Kim';
                },
                'refusal' => [$LDAP, 'otherNameRefusal'],
                'lists' => [$LDAP, 'listsController']
            ];
        }, $foreign, $chosen);
        return $user ? (int)$user->get('id') : 0;
    };
    $given($two2, $kim);
    $goes();
    $account = $kerberos('kim');
    $check('Kerberos, one domain stays: an own account', 'kim@example2' === $named($account) && $account === $kerberos('kim') && $mine === $pasts());
    $given([2 => $none[2]]);
    TableDb::past(3, $one, 'example1');
    $check('Kerberos, no domain stays: refused', 0 === $kerberos('kim') && $says($lost) && $mine === $pasts());
    $given([5 => $dc(5, 'example1', ['kim' => $one])]);
    TableDb::past(3, $one, 'example1');
    $check('Kerberos, example1 is back: the account is back', 3 === $kerberos('kim') && [] === $pasts());
    $given([5 => $dc(5, 'example1', ['kim' => $new])]);
    TableDb::past(3, $one, 'example1');
    $check('Kerberos, example1 is back: another ID', 'kim@example1' === $named($kerberos('kim')) && $mine === $pasts());
    $given([5 => $dc(5, 'example1', ['kim' => $one]), 2 => $dcs[2]]);
    TableDb::past(3, $one, 'example1');
    $check('Kerberos, example1 is back with another domain', 3 === $kerberos('kim', 'example1') && 'kim@example2' === $named($kerberos('kim', 'example2')));
    $given([5 => $dc(5, 'example1', ['kim' => $one]), 2 => $none[2]]);
    TableDb::past(3, $one, 'example1');
    $check('Kerberos, and another server has another kim: refused', 0 === $kerberos('kim') && $mine === $pasts());

    // A whole address, as for userPrincipalName and mail.
    $mail = static function ($external) use ($dc) {
        $of = $dc(5, 'example1', ['kim@example1' => $external]);
        $of['row']['userNamAttr'] = 'mail';
        return [5 => $of];
    };
    foreach (['the same ID' => [$one, 3, []], 'another ID' => [$new, 11, $mine]] as $label => list($external, $wanted, $left)) {
        $given($mail($external));
        TableUser::$rows = [3 => ['name' => 'kim@example1'] + TableUser::$rows[3]];
        TableDb::past(3, $one, 'example1');
        $check("a whole address and $label", $wanted === $signIn('kim@example1') && $left === $pasts() && ['kim@example1', 'kim'][$wanted > 3] === $named($wanted));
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

    // kim has only a past link, and the link of lee goes.
    foreach (
        [
            'one domain, and a past link with a domain' => [[2 => $dcs[2]], 'example1', true],
            'two domains, and a past link with a domain' => [[2 => $dcs[2], 3 => $dcs[3]], 'example1', true],
            'two domains, and a past link without one' => [[2 => $dcs[2], 3 => $dcs[3]], null, true],
            'one domain, and a past link without one' => [[2 => $dcs[2]], null, false]
        ] as $label => list($left, $domain, $refuses)
    ) {
        $given($left, [2, $two, 4]);
        TableUser::$rows += [4 => ['id' => 4, 'name' => 'lee'] + TableUser::$rows[3], 9 => ['id' => 9, 'name' => 'loc', 'authsource' => ''] + TableUser::$rows[3]];
        TableDb::past(3, $one, $domain);
        $admins = [3, 4];
        FOG\Base\FOGBase::$FOGUser = new TableUser(9);
        $judged->setValue(null, []);
        $text = $refusal(static function () {
            Route::deletemass('ldapidentity', ['id' => TableDb::$links[0]['id']]);
        });
        $check("the last administrator: $label: $text", $refuses === (false !== strpos($text, 'no administrator who can sign in')) && $refuses === ('' !== $text));
    }

    // Server 3 has no links, so there is nothing to keep.
    $given([2 => $dcs[2], 3 => $dcs[3]], [2, $two, 4]);
    $noPasts = true;
    $judged->setValue(null, []);
    $check('before the update of the plugin a server without links can go', '' === $refusal(static function () {
        Route::deletemass('ldap', ['id' => 3]);
    }));
    $noPasts = false;

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
