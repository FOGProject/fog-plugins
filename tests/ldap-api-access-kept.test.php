<?php
/**
 * API access that an administrator turned off stays off after an LDAP sign-in.
 *
 * "Allow API" of the server is the upper limit and the start value. Core
 * remembers in apiOffBy when a sign-in turned API access off, and only that
 * off comes on again (fog-plugins#105).
 *
 * Runs whole sign-ins through the real LDAP and LDAPPluginHook on the stand-ins
 * of tests/stubs/ldap-sign-in.php, with a password and with Kerberos:
 *
 *   - each case of the design, on a FOG that has the record;
 *   - the same cases on a FOG without it, and on FOG 1.6: the setting of the
 *     server wins at each sign-in, as before;
 *   - a failure refuses the sign-in, and never turns API access on;
 *   - what an administrator reads who turns API access on above the limit.
 *
 * Usage: php tests/ldap-api-access-kept.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace FOG\Base {
    class FOGPage
    {
    }
}

namespace {
    require __DIR__ . '/stubs/ldap-sign-in.php';
    require dirname(__DIR__) . '/ldap/src/Hooks/AddLDAPUserTab.php';
    require dirname(__DIR__) . '/ldap/src/Pages/LDAPManagement.php';

    use FOG\Plugins\LDAP\Hooks\AddLDAPUserTab;
    use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;
    use FOG\Plugins\LDAP\Items\LDAP;
    use FOG\Plugins\LDAP\Pages\LDAPManagement;

    // Whether this core knows who turned API access off.
    $knows = !isset($argv[1]);
    $fails = 0;
    $n = 0;
    $check = static function ($label, $ok) use (&$fails, &$n) {
        $n++;
        if (!$ok) {
            $fails++;
            echo "FAIL: $label\n";
        }
    };
    $both = 'cn=staff,dc=x';
    $admins = [99];
    $roleRows = [['target' => '2']];

    // The servers of kim, as number => "Allow API". Each one maps two groups,
    // and kim is in both.
    $given = static function (array $allow, $api, $offBy) use ($dc, $id) {
        $GLOBALS['servers'] = $GLOBALS['mapped'] = $GLOBALS['down'] = $GLOBALS['groupCodes'] = [];
        unset($GLOBALS['saveFails'], $GLOBALS['apiFails']);
        foreach ($allow as $number => $allowed) {
            $GLOBALS['servers'][$number] = $dc($number, null, ['kim' => $id('1')], [
                'allowapi' => $allowed, 'useGroupMatch' => '1', 'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn',
                'grpMemberAttr' => 'member', 'nestedGroups' => 'off'
            ]) + ['groups' => [
                'cn=staff,dc=x' => ['cn' => ['staff'], 'member' => ['uid=kim,dc=x', 'uid=lee,dc=x']],
                'cn=other,dc=x' => ['cn' => ['other'], 'member' => ['uid=kim,dc=x', 'uid=lee,dc=x']]
            ]];
            // Domain controllers that list each other, so that kim gets in
            // while one of them is down.
            $GLOBALS['servers'][$number]['root'] = ['supportedcapabilities' => LDAP::AD_CAPABILITIES];
            $GLOBALS['servers'][$number]['controllers'] = ['dc1', 'dc2'];
            $GLOBALS['servers'][$number]['ids'] = ['uid=kim,dc=x' => ['objectguid' => ['count' => 1, 0 => str_repeat('a', 16)]]];
            $GLOBALS['mapped'][$number] = ['staff', 'other'];
        }
        TableUser::$rows = null === $api ? [] : [3 => [
            'id' => 3, 'name' => 'kim', 'authsource' => 'ldap', 'password' => 'x', 'display' => '',
            'api' => $api, 'apiOffBy' => $offBy, 'roles' => ['1', '2', '5'], 'usergroups' => []
        ]];
        TableDb::$links = TableDb::$pasts = TableDb::$credentials = [];
        // Role 5 is given by hand.
        TableDb::$grants = [3 => [['role', '2']]];
        newRequest();
    };
    // What an administrator does on the API tab.
    $admin = static function ($api) {
        (new \FOG\Items\User(3))->set('api', $api)->save();
    };
    // API access as the table has it, and who turned it off.
    $api = static function ($account = 3) use ($knows) {
        $row = TableUser::$rows[$account];
        return $row['api'] . ($knows ? $row['apiOffBy'] : '');
    };
    // What to expect: with the record, and without it.
    $want = static function ($with, $without) use ($knows) {
        return $knows ? $with : $without;
    };
    $kerberos = static function ($name) {
        $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = [];
        $account = LDAPPluginHook::provisionFromDirectory($name, static function ($LDAP) use ($name) {
            return [
                'matched' => $LDAP->kerberosLookup($name),
                'display' => static function () {
                    return 'Kim';
                },
                'refusal' => [$LDAP, 'otherNameRefusal'],
                'lists' => [$LDAP, 'listsController']
            ];
        });
        return $account ? (int)$account->get('id') : 0;
    };
    // Takes kim out of the groups of a server, and puts kim back.
    $leaves = static function (array $groups, $number = 1) {
        foreach ($groups as $group) {
            $GLOBALS['servers'][$number]['groups']["cn=$group,dc=x"]['member'] = ['uid=lee,dc=x'];
        }
    };
    $returns = static function ($number = 1) {
        $GLOBALS['servers'][$number]['groups']['cn=staff,dc=x']['member'][] = 'uid=kim,dc=x';
    };

    foreach (['password' => $signIn, 'Kerberos' => $kerberos] as $how => $enter) {
        $is = static function ($label, $ok) use ($check, $how, $api) {
            $check("$how: $label (" . (isset(TableUser::$rows[3]) ? $api() : 'no account') . ')', $ok);
        };

        $given([1 => '1'], '1', '');
        $admin('0');
        $is('an administrator turns it off, and it stays off', 3 === $enter('kim') && $want('0', '1') === $api());
        $is('also at the next sign-in', 3 === $enter('kim') && $want('0', '1') === $api());

        $given([1 => '0'], '1', '');
        $is('"Allow API" goes off', 3 === $enter('kim') && $want('0signin', '0') === $api());
        $is('a second sign-in changes nothing', 3 === $enter('kim') && $want('0signin', '0') === $api());
        $servers[1]['row']['allowapi'] = '1';
        $is('"Allow API" goes on again', 3 === $enter('kim') && '1' === $api());

        $given([1 => '0'], '0', '');
        $is('an off by an administrator, and "Allow API" is off', 3 === $enter('kim') && '0' === $api());
        $servers[1]['row']['allowapi'] = '1';
        $is('"Allow API" goes on: the off by an administrator stays', 3 === $enter('kim') && $want('0', '1') === $api());

        $given([1 => '0'], '1', '');
        $enter('kim');
        $admin('0');
        $servers[1]['row']['allowapi'] = '1';
        $is('also an off made while "Allow API" was off', 3 === $enter('kim') && $want('0', '1') === $api());

        // The first server does not answer, and the second one accepts.
        foreach (['1' => '1', '0signin' => '0signin', '0' => '0'] as $was => $stays) {
            $given([1 => '1', 2 => '1'], substr($was, 0, 1), (string)substr($was, 1));
            $down = ['dc1'];
            $is("server 1 is down, server 2 allows it: $was stays", 3 === $enter('kim') && $want((string)$stays, substr($was, 0, 1)) === $api());
        }
        $given([1 => '1', 2 => '0'], '1', '');
        $down = ['dc1'];
        $is('server 1 is down, server 2 does not allow it', 3 === $enter('kim') && $want('0signin', '0') === $api());
        $down = [];
        $is('the next sure sign-in decides', 3 === $enter('kim') && '1' === $api());

        // One of two groups goes. The role that it gave goes too.
        foreach (['1' => '0signin', '0' => '0'] as $was => $then) {
            $given([1 => '0'], (string)$was, '');
            TableDb::$grants = [3 => [['role', '1'], ['role', '2']]];
            $leaves(['other']);
            $is(
                "one group is lost, and \"Allow API\" is off, from $was",
                3 === $enter('kim') && $want($then, '0') === $api() && ['5', '2'] === array_values(TableUser::$rows[3]['roles'])
            );
        }
        $given([1 => '1'], '0', '');
        TableDb::$grants = [3 => [['role', '1'], ['role', '2']]];
        $leaves(['other']);
        $is(
            'one group is lost, and an off by an administrator stays',
            3 === $enter('kim') && $want('0', '1') === $api() && ['5', '2'] === array_values(TableUser::$rows[3]['roles'])
        );

        // All groups go, and the person comes back.
        foreach (['1' => ['0signin', '1'], '0' => ['0', '0']] as $was => list($gone, $back)) {
            $given([1 => '1'], (string)$was, '');
            $leaves(['staff', 'other']);
            $is("in no mapped group, from $was", 0 === $enter('kim') && $want($gone, '0') === $api());
            $returns();
            $is("back in a group, from $was", 3 === $enter('kim') && $want($back, '1') === $api());
        }

        $given([1 => '0'], '1', '');
        $enter('kim');
        $admin('1');
        $is('an administrator turns it on while "Allow API" is off', '1' === $api());
        $is('the next sign-in turns it off', 3 === $enter('kim') && $want('0signin', '0') === $api());
        $servers[1]['row']['allowapi'] = '1';
        $is('and it comes back with "Allow API"', 3 === $enter('kim') && '1' === $api());

        $given([1 => '0'], '1', '');
        $enter('kim');
        $admin('1');
        $admin('0');
        $servers[1]['row']['allowapi'] = '1';
        $is('off by a sign-in, on and off by an administrator: it stays off', 3 === $enter('kim') && $want('0', '1') === $api());

        // A new person.
        foreach (['1' => '1', '0' => '0signin'] as $allowed => $then) {
            $given([1 => (string)$allowed], null, '');
            $made = null;
            $before = ['INSERT INTO `ldapIdentity`' => static function () use (&$made) {
                $made = reset(TableUser::$rows);
            }];
            $new = $enter('kim');
            $check("$how: a new person, allowed $allowed", $new > 0 && $want((string)$then, (string)$allowed) === $api($new));
            $check(
                "$how: a new account starts off, allowed $allowed",
                '0' === (string)$made['api'] && (!$knows || 'signin' === $made['apiOffBy'])
            );
        }
        // The first answer is not sure, so the next one gives the start value.
        $given([1 => '1', 2 => '1'], null, '');
        $down = ['dc1'];
        $new = $enter('kim');
        $check("$how: a new person, server 1 is down: off", $new > 0 && $want('0signin', '0') === $api($new));
        $down = [];
        $check("$how: and on from the first sure answer", $new === $enter('kim') && '1' === $api($new));

        if (!$knows) {
            continue;
        }
        // directoryApi() is asked once in each sign-in, also when it has
        // nothing to do, and never sets anything itself.
        $given([1 => '1', 2 => '0'], '1', '');
        $apiAsked = [];
        $enter('kim');
        $is('the first server that counts decides, once', [[true, true]] === $apiAsked);
        $given([1 => '0', 2 => '1'], '1', '');
        $down = ['dc1'];
        $apiAsked = [];
        $enter('kim');
        $is('and a server that gave no answer makes it not sure', [[true, false]] === $apiAsked);

        // Both ways out: kim gets role 2, and in the second case loses role 1.
        foreach (['nothing goes' => [], 'a role goes' => [['role', '1']]] as $label => $prior) {
            foreach (['1', '0'] as $allowed) {
                $start = static function () use ($given, $allowed, $prior) {
                    $given([1 => $allowed], '0' === $allowed ? '1' : '0', '0' === $allowed ? '' : 'signin');
                    TableUser::$rows[3]['roles'] = $prior ? ['1', '5'] : ['5'];
                    TableDb::$grants = [3 => $prior];
                    $GLOBALS['storedStates'] = $GLOBALS['apiAsked'] = [];
                };
                // Off first and on last: no stored row has API access and a
                // role that comes now, or one that goes now.
                $start();
                $is("$label, allowed $allowed: signs in", 3 === $enter('kim') && ('1' === $allowed ? '1' : '0signin') === $api());
                $is("$label, allowed $allowed: directoryApi() is asked once", [['1' === $allowed, true]] === $apiAsked);
                $bad = array_filter($storedStates, static function ($row) use ($allowed) {
                    return $row['api'] && ('1' === $allowed ? in_array('1', $row['roles'], true) || !in_array('2', $row['roles'], true) : true);
                });
                $is("$label, allowed $allowed: API access goes off before the grants and on after them", count($storedStates) > 1 && [] === $bad);
                if ('0' === $allowed) {
                    $first = $storedStates[0];
                    $is(
                        "$label: the off stores nothing else",
                        ['0', 'signin', '', $prior ? ['1', '5'] : ['5']] === [$first['api'], $first['apiOffBy'], $first['display'], $first['roles']]
                    );
                }

                // A failure refuses. Before the grants, nothing changes. The
                // link of the entry is stored before, and it gives no right.
                $start();
                $rows = [TableUser::$rows, TableDb::$grants];
                $after = static function () use ($allowed, $rows) {
                    return '0' === $allowed
                        ? $rows === [TableUser::$rows, TableDb::$grants]
                        : '0signin' === TableUser::$rows[3]['api'] . TableUser::$rows[3]['apiOffBy'] && in_array('2', TableUser::$rows[3]['roles'], true);
                };
                $what = '0' === $allowed ? 'nothing changes' : 'the grants are stored, and API access stays off';
                $apiFails = true;
                $is("$label, the account cannot be read, allowed $allowed: refused, $what", 0 === $enter('kim') && $after());
                $is("$label, allowed $allowed: the log says it", ['FOG LDAP: a directory user was refused: The account could not be read.'] === $errorLog);
                $start();
                // The saves of the grants come first when it is on.
                $saveFails = '0' === $allowed ? 1 : ($prior ? 3 : 2);
                $is("$label, API access cannot be stored, allowed $allowed: refused, $what", 0 === $enter('kim') && $after() && 0 === $saveFails);
                unset($GLOBALS['saveFails']);
                $is("$label, allowed $allowed: the next sign-in stores it", 3 === $enter('kim') && ('1' === $allowed ? '1' : '0signin') === $api());
            }
        }
    }

    if ($knows) {
        /*
         * What an administrator reads after turning API access on.
         */
        $page = (new ReflectionClass(AddLDAPUserTab::class))->newInstanceWithoutConstructor();
        $listeners = [];
        $pluginsinstalled = ['ldap'];
        $page->__construct();
        $check('the plugin listens to USER_API_LIMIT', [[$page, 'apiLimit']] === ($listeners['USER_API_LIMIT'] ?? null));
        $notes = static function () use ($page) {
            $GLOBALS['errorLog'] = [];
            $user = new \FOG\Items\User(3);
            $notes = ['another plugin'];
            $page->apiLimit(['User' => &$user, 'notes' => &$notes]);
            return array_slice($notes, 1);
        };
        $on = 'API access is on now. "Allow API" is off on the ';
        $next = ', so the next sign-in of this user turns it off again.';
        $some = ', so a sign-in through it can turn it off again.';
        foreach (
            [
                // The servers, those with a link, and the text for each caller.
                'one server, on' => [[1 => '1'], [], null, null],
                'one server, off' => [[1 => '0'], [], "LDAP server server1$next", "sign-in server$next"],
                'one server, never set' => [[1 => null], [], "LDAP server server1$next", "sign-in server$next"],
                'both off' => [[1 => '0', 2 => '0'], [], "LDAP servers server1, server2$next", "sign-in server$next"],
                'one of two off' => [[1 => '1', 2 => '0'], [], "LDAP server server2$some", "sign-in server$some"],
                'two of three off' => [
                    [1 => '0', 2 => '1', 3 => '0'], [],
                    'LDAP servers server1, server3, so a sign-in through one of them can turn it off again.', "sign-in server$some"
                ],
                'the linked one is off' => [[1 => '1', 2 => '0'], [2], "LDAP server server2$next", "sign-in server$next"],
                'the linked one is on' => [[1 => '1', 2 => '0'], [1], null, null],
                'one of the linked ones is off' => [[1 => '1', 2 => '0', 3 => '0'], [1, 2], "LDAP server server2$some", "sign-in server$some"]
            ] as $label => list($allow, $linked, $named, $hidden)
        ) {
            foreach (['ldap.view' => $hidden, 'user.view' => $named] as $lacks => $text) {
                $given($allow, '1', '');
                foreach ($linked as $number) {
                    TableDb::link($number, "uuid:$number", 3);
                }
                $GLOBALS['cannot'] = [$lacks];
                $got = $notes();
                $check("the note, $label, without $lacks: " . json_encode($got), (null === $text ? [] : [$on . $text]) === $got);
            }
        }
        $GLOBALS['cannot'] = [];
        foreach (['', 'oidc'] as $source) {
            $given([1 => '0'], '1', '');
            TableUser::$rows[3]['authsource'] = $source;
            $check("no note for an account of '$source'", [] === $notes());
        }
        // A name can hold a sign that sprintf() or HTML reads. The page shows text.
        $given([1 => '0'], '1', '');
        $servers[1]['row']['name'] = 'HQ 100% <b>';
        $check('the name stays as it is', [$on . "LDAP server HQ 100% <b>$next"] === $notes());
        foreach (['/`ldapIdentity`/', '/FROM `LDAPServers` ORDER/'] as $unread) {
            $given([1 => '0'], '1', '');
            $GLOBALS['unread'] = $unread;
            $check("a failed read gives no note: $unread", [] === $notes() && 1 === count(preg_grep('/no note about API access/', $errorLog)));
        }
        $GLOBALS['unread'] = '';

        // One process holds one core.
        foreach (['no-api-record' => 'a FOG without the record', 'old-core' => 'FOG 1.6'] as $core => $label) {
            $out = [];
            exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . " $core 2>&1", $out, $status);
            $check("as before on $label: " . implode("\n", $out), 0 === $status);
        }
    }
    $help = new ReflectionMethod(LDAPManagement::class, '_allowApiHelp');
    if (PHP_VERSION_ID < 80100) {
        $help->setAccessible(true);
    }
    $text = $help->invoke(null);
    $check('the help below "Allow API" shows only where it is true', $knows ? false !== strpos($text, 'an administrator can turn it off for one person') : '' === $text);

    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
