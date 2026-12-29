<?php
/**
 * A sign-in with domains against the same sign-in without them.
 *
 * Builds small worlds from a seed: servers, directories, people, accounts and
 * links. Every person signs in twice from the same start: while no server has
 * a domain (the reference), and after FOG set the domains.
 *
 *   1. Who got in without a choice still gets in, to the same account, with two
 *      exceptions. A new account beside a disabled one that has a past link,
 *      with a domain, to an entry that accepted the sign-in. And two accounts
 *      that have a past link to one entry, so FOG cannot say whose it is. With
 *      a chosen domain the rule holds when its server accepts the typed name,
 *      and counted for the account in the reference.
 *   2. Who gets in has the account that they had, or a new one. Nobody gets
 *      the account of another person, unless the reference gives it too. A
 *      new account in place of a refusal never stands beside a disabled one
 *      with the name. Every other server answered, and an entry with the typed
 *      name there, or the short name in its domain, has an ID that no disabled
 *      account is linked to. An enabled account with a past link to such an
 *      entry is the person's when the password fits there. A disabled one
 *      refuses, also at the server of the domain, and also who got in
 *      without a domain. No new account stands beside a disabled one that has
 *      or had an entry which accepted the sign-in, with a choice or without.
 *   3. Nobody gets in when the server of the chosen domain refuses them.
 *   4. No server gets a password that it did not get before, except the
 *      server of the domain.
 *   5. API access and rights are as before. A refusal ends no right that the
 *      reference keeps. No sign-in turns on API access that an administrator
 *      turned off.
 *   6. No account gets a link to an entry of another person, unless the
 *      reference does the same.
 *
 * tests/fixtures/ldap-domains-reference.txt holds what the reference did in
 * the first worlds before FOG set domains by itself. So a change of the
 * reference fails too. "reference" as the first argument prints that file. It
 * is made with ldap/ of commit 0a84053f7487a403b965cd6515d970cd9318c518 of main.
 * Use that code again after a change of the worlds, and never the code of today.
 *
 * Usage: php tests/ldap-domains-differential.test.php [worlds [first seed]]
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    define('FOG_STUB_LIST', true);
    require __DIR__ . '/stubs/ldap-sign-in.php';

    use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;
    use FOG\Plugins\LDAP\Items\LDAP;

    $record = 'reference' === ($argv[1] ?? '');
    $worlds = $record ? 300 : (int)($argv[1] ?? 1500);
    $first = (int)($argv[2] ?? 1);
    $admins = [99];
    $groupCodes = [];

    $pick = static function (array $from) {
        return $from[mt_rand(0, count($from) - 1)];
    };
    $chance = static function ($percent) {
        return mt_rand(1, 100) <= $percent;
    };

    /*
     * One world. A directory has people, and one or two servers show it.
     */
    $make = static function ($seed) use ($pick, $chance, $server) {
        mt_srand($seed);
        $world = ['servers' => [], 'people' => [], 'users' => [], 'links' => [], 'pasts' => [], 'down' => []];
        $directories = [];
        $ids = 0;
        foreach (range(1, mt_rand(1, 3)) as $number) {
            $of = $directories && $chance(40) ? $pick(array_keys($directories)) : count($directories);
            $directories += [$of => ['suffix' => ['a.com', 'b.com', 'c.com'][$of], 'hasIDs' => $chance(85)]];
            $base = 'dc=' . $directories[$of]['suffix'][0] . ',dc=com';
            $world['servers'][$number] = [
                'directory' => $of,
                'attribute' => $pick(['uid', 'uid', 'userPrincipalName', 'mail']),
                'base' => $chance(30) ? 'ou=staff,' . $base : $base,
                'bind' => $chance(75),
                'groups' => $chance(35),
                'api' => $chance(50) ? '1' : '0',
                // A copy can hide the ID that the other one gives.
                'hasIDs' => $chance(90)
            ];
            if ($chance(15)) {
                $world['down'][] = 'dc' . $number;
            }
        }
        // Two people can have one password, such as the one for new people.
        $shared = $chance(30);
        foreach (range(1, mt_rand(1, 3)) as $person) {
            $short = $pick(['kim', 'kim', 'lee', 'jd']);
            $same = $chance(60);
            $entries = [];
            foreach ($directories as $of => $directory) {
                if ($entries && !$chance(50)) {
                    continue;
                }
                $address = $short . '@' . ($chance(75) ? $directory['suffix'] : $pick(['corp.com', 'a.com', 'b.com']));
                $entries[$of] = [
                    'id' => $directory['hasIDs'] ? sprintf('uuid:%08d-0000-4000-8000-000000000000', ++$ids) : '',
                    'uid' => $chance(25) ? $address : $short,
                    'mail' => $address,
                    'dn' => 'uid=' . $person . ',ou=staff,dc=' . $directory['suffix'][0] . ',dc=com',
                    'password' => 'pw' . ($shared ? '' : $person) . ($same ? '' : 'd' . $of),
                    'inGroup' => $chance(70)
                ];
            }
            // Two people of one directory never share a name.
            foreach ($world['people'] as $other) {
                foreach (array_intersect_key($entries, $other['entries']) as $of => $entry) {
                    $entries[$of]['uid'] = $entry['uid'] === $other['entries'][$of]['uid'] ? $short . $person : $entries[$of]['uid'];
                    $entries[$of]['mail'] = $entry['mail'] === $other['entries'][$of]['mail']
                        ? $short . $person . strstr($entry['mail'], '@') : $entries[$of]['mail'];
                }
            }
            $world['people'][$person] = ['entries' => $entries];
            if (!$chance(70)) {
                continue;
            }
            // The account: named as at one of the servers, or renamed.
            $entry = $entries[$pick(array_keys($entries))];
            $name = $pick([$entry['uid'], $entry['uid'], $entry['mail'], strstr($entry['mail'], '@', true), 'boss' . $person]);
            $name = strlen($name) < 3 ? $entry['mail'] : $name;
            if (in_array($name, array_column($world['users'], 'name'), true)) {
                continue;
            }
            $id = 2 + $person;
            $world['users'][$id] = [
                'id' => $id, 'name' => $name, 'authsource' => 'ldap', 'password' => 'x', 'display' => '',
                'api' => $chance(50) ? '1' : '0', 'roles' => ['50'], 'usergroups' => [], 'disabled' => $chance(20) ? '1' : '0'
            ];
            $links = $pick(['none', 'one', 'some', 'all', 'past']);
            $linked = [];
            // The entry of the person was made again, so it has a new ID.
            $isRemade = $chance(15);
            foreach ($world['servers'] as $number => $one) {
                $external = $one['hasIDs'] ? $entries[$one['directory']]['id'] ?? '' : '';
                $external = $isRemade && '' !== $external ? substr_replace($external, '9', 5, 1) : $external;
                if ('' === $external || 'none' === $links || ('one' === $links && $linked) || ('all' !== $links && !$chance(60))) {
                    continue;
                }
                $linked[] = $number;
                if ('past' === $links) {
                    $world['pasts'][] = [$id, $external, $pick([null, $number, 'gone.com'])];
                } else {
                    $world['links'][] = [$number, $external, $id];
                }
            }
        }
        if ($chance(15) && !in_array('kim', array_column($world['users'], 'name'), true)) {
            $world['users'][9] = [
                'id' => 9, 'name' => 'kim', 'authsource' => '', 'password' => 'x', 'display' => '',
                'api' => '1', 'roles' => ['60'], 'usergroups' => [], 'disabled' => $chance(20) ? '1' : '0'
            ];
        }
        // An account with a past link can have a link too, of an entry that
        // is gone. The first 300 worlds are recorded without it.
        foreach ($seed > 300 ? array_unique(array_column($world['pasts'], 0)) : [] as $id) {
            if ($chance(50)) {
                $world['links'][] = [$pick(array_keys($world['servers'])), sprintf('uuid:%08d-0000-4000-8000-000000000000', 900 + $id), $id];
            }
        }
        return $world;
    };

    /*
     * Worlds that a review found.
     */
    $dcOf = static function ($directory, $attribute, $base, $bind = true) {
        return ['directory' => $directory, 'attribute' => $attribute, 'base' => $base, 'bind' => $bind, 'groups' => false, 'api' => '0', 'hasIDs' => true];
    };
    $entryOf = static function ($number, $uid, $mail, $password, $suffix = 'a') use ($id) {
        return ['id' => $id((string)$number), 'uid' => $uid, 'mail' => $mail, 'dn' => "uid=$number,dc=$suffix,dc=com", 'password' => $password, 'inGroup' => true];
    };
    $userOf = static function ($userId, $name, $disabled = '0', $source = 'ldap') {
        return [$userId => [
            'id' => $userId, 'name' => $name, 'authsource' => $source, 'password' => 'x', 'display' => '', 'api' => '0',
            'roles' => ['50'], 'usergroups' => [], 'disabled' => $disabled
        ]];
    };
    $two = [1 => $dcOf(0, 'uid', 'dc=a,dc=com'), 2 => $dcOf(1, 'uid', 'dc=b,dc=com')];
    $mixed = [1 => $dcOf(0, 'userPrincipalName', 'dc=a,dc=com')] + $two;
    $alone = [1 => $dcOf(0, 'uid', 'dc=a,dc=com', false)];
    $kim = static function ($atA, $atB) use ($entryOf) {
        return [1 => ['entries' => [$entryOf(1, 'kim', 'kim@a.com', $atA), $entryOf(2, 'kim', 'kim@b.com', $atB, 'b')]]];
    };
    $twoKims = [1 => ['entries' => [$entryOf(1, 'kim', 'kim@a.com', 'pw')]], 2 => ['entries' => [1 => $entryOf(2, 'kim', 'kim@b.com', 'pw', 'b')]]];
    $wholeName = static function ($short) use ($entryOf) {
        return [1 => ['entries' => [$entryOf(1, $short, 'one@a.com', 'pw')]], 2 => ['entries' => [$entryOf(2, "$short@a.com", 'two@a.com', 'pw')]]];
    };
    $atB = [[2, $id('2'), 3]];
    $found = [
        'disabled, linked at b' => ['servers' => $two, 'people' => $kim('pw', 'pw'), 'users' => $userOf(3, 'kim', '1'), 'links' => $atB],
        'disabled, linked at b, b is down' => ['servers' => $two, 'people' => $kim('pw', 'pw'), 'users' => $userOf(3, 'kim', '1'), 'links' => $atB, 'down' => ['dc2']],
        'linked at b, b is down' => ['servers' => $two, 'people' => $kim('pw', 'pw'), 'users' => $userOf(3, 'kim'), 'links' => $atB, 'down' => ['dc2']],
        'disabled, linked at b, a new password at a' => ['servers' => $two, 'people' => $kim('new', 'pw'), 'users' => $userOf(3, 'kim', '1'), 'links' => $atB],
        'disabled, the entry has a new ID' => ['servers' => [1 => $two[1]], 'people' => [1 => ['entries' => [$entryOf(5, 'kim', 'kim@a.com', 'pw')]]], 'users' => $userOf(3, 'kim', '1'), 'links' => [[1, $id('1'), 3]]],
        'a disabled local account' => ['servers' => $two, 'people' => $kim('pw', 'pw'), 'users' => $userOf(9, 'kim', '1', '')],
        'two people, one password, the first has an account' => ['servers' => $mixed, 'people' => $twoKims, 'users' => $userOf(3, 'kim@a.com'), 'links' => [[1, $id('1'), 3]]],
        'two people, one password, the second has an account' => ['servers' => $mixed, 'people' => $twoKims, 'users' => $userOf(4, 'kim'), 'links' => [[2, $id('2'), 4]]],
        'the mail address has the domain of another server' => [
            'servers' => [1 => $two[1], 2 => $dcOf(1, 'mail', 'dc=b,dc=com')], 'people' => [1 => ['entries' => [1 => $entryOf(2, 'kim', 'kim@a.com', 'pw', 'b')]]],
            'users' => $userOf(3, 'kim@a.com')
        ],
        'the linked server has another name attribute' => [
            'servers' => [1 => $mixed[1], 2 => $dcOf(0, 'uid', 'ou=x,dc=a,dc=com')], 'people' => [1 => ['entries' => [$entryOf(1, 'kim', 'kim@corp.com', 'pw')]]],
            'users' => $userOf(3, 'kim'), 'links' => [[1, $id('1'), 3]]
        ],
        'kim and kim@a.com, no bind account' => ['servers' => $alone, 'people' => $wholeName('kim'), 'users' => $userOf(3, 'kim') + $userOf(4, 'kim@a.com')],
        'kim and kim@a.com, no bind account, with links' => [
            'servers' => $alone, 'people' => $wholeName('kim'), 'users' => $userOf(3, 'kim') + $userOf(4, 'kim@a.com'), 'links' => [[1, $id('1'), 3], [1, $id('2'), 4]]
        ],
        'kim and kim@a.com, no bind account, no accounts' => ['servers' => $alone, 'people' => $wholeName('kim')],
        'jd and jd@a.com, no bind account' => ['servers' => $alone, 'people' => $wholeName('jd'), 'users' => $userOf(4, 'jd@a.com')],
        'jd and jd@a.com, no bind account, no accounts' => ['servers' => $alone, 'people' => $wholeName('jd')],
        'disabled, another name, linked at b, b is down' => ['servers' => $two, 'people' => $kim('pw', 'pw'), 'users' => $userOf(3, 'boss', '1'), 'links' => $atB, 'down' => ['dc2']],
        'disabled, another name, linked at b, a new password at a' => ['servers' => $two, 'people' => $kim('new', 'pw'), 'users' => $userOf(3, 'boss', '1'), 'links' => $atB],
        'disabled, another name, linked at b, beside a local kim' => ['servers' => $two, 'people' => $kim('pw', 'pw'), 'users' => $userOf(3, 'boss', '1') + $userOf(9, 'kim', '0', ''), 'links' => $atB],
        'disabled kim@b.com beside a local kim, b is down' => [
            'servers' => $two, 'people' => $kim('pw', 'pw'), 'users' => $userOf(3, 'kim@b.com', '1') + $userOf(9, 'kim', '0', ''), 'links' => $atB, 'down' => ['dc2']
        ],
        'linked at b, b gives no ID now' => [
            'servers' => [2 => ['hasIDs' => false] + $two[2]] + $two, 'people' => $kim('pw', 'pw'), 'users' => $userOf(3, 'kim'), 'links' => $atB
        ]
    ];
    $three = $two + [3 => $dcOf(2, 'uid', 'dc=c,dc=com')];
    $found['an enabled kim with only a past link at a, and the kim of b'] = [
        'servers' => $two, 'people' => [2 => ['entries' => [1 => $entryOf(2, 'kim', 'kim@b.com', 'other', 'b')]]] + $twoKims,
        'users' => $userOf(3, 'kim'), 'pasts' => [[3, $id('1'), 1]]
    ];
    foreach (['disabled' => '1', 'enabled' => '0'] as $state => $disabled) {
        $found["$state, another name, a past link at a, linked at c"] = [
            'servers' => $three, 'people' => $kim('pw', 'pw') + [2 => ['entries' => [2 => $entryOf(3, 'lee', 'lee@c.com', 'pw3', 'c')]]],
            'users' => $userOf(3, 'boss', $disabled), 'links' => [[3, $id('3'), 3]], 'pasts' => [[3, $id('1'), 1]]
        ];
        $found["two past links to one entry at a, the first $state"] = [
            'servers' => $two, 'people' => $kim('pw', 'pw') + [2 => ['entries' => [$entryOf(3, 'lee', 'lee@a.com', 'pw3')]]],
            'users' => $userOf(3, 'boss', $disabled) + $userOf(4, 'old'), 'pasts' => [[3, $id('1'), 1], [4, $id('1'), 1]]
        ];
        foreach (['pw', 'new'] as $password) {
            $found["$state, another name, only a past link at b, $password at a"] = [
                'servers' => $two, 'people' => $kim($password, 'pw'), 'users' => $userOf(3, 'boss', $disabled), 'pasts' => [[3, $id('2'), 2]]
            ];
        }
        $found["$state kim@b.com, b has the whole address, beside a local kim"] = [
            'servers' => [2 => $dcOf(1, 'userPrincipalName', 'dc=b,dc=com')] + $two, 'people' => $kim('pw', 'pw'),
            'users' => $userOf(3, 'kim@b.com', $disabled) + $userOf(9, 'kim', '0', ''), 'links' => $atB
        ];
    }

    // The world as it is before each sign-in.
    $start = static function (array $world, $domains) use ($server) {
        // The logs of the stand-ins would fill the memory.
        foreach (['searched', 'binds', 'connected', 'granted', 'groupFilters', 'rootReads', 'savedRows'] as $log) {
            $GLOBALS[$log] = [];
        }
        FOG\Audit\Audit::$rows = [];
        $GLOBALS['down'] = [];
        $GLOBALS['servers'] = $GLOBALS['mapped'] = $GLOBALS['roleRowsOf'] = [];
        foreach ($world['servers'] as $number => $one) {
            $of = $server;
            $of['row'] = [
                'name' => 'server' . $number, 'address' => 'dc' . $number, 'domain' => null,
                'searchDN' => $one['base'], 'userNamAttr' => $one['attribute'], 'allowapi' => $one['api'],
                'bindDN' => $one['bind'] ? 'cn=svc' : '', 'bindPwd' => $one['bind'] ? 'svc' : '',
                'useGroupMatch' => $one['groups'] ? '1' : '0', 'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn',
                'grpMemberAttr' => 'member', 'nestedGroups' => 'off'
            ] + $of['row'];
            $of['passwords'] = ['cn=svc' => 'svc'];
            $of['anonymous'] = 50;
            $members = ['uid=nobody'];
            foreach ($world['people'] as $person) {
                $entry = $person['entries'][$one['directory']] ?? null;
                if (!$entry) {
                    continue;
                }
                $name = 'uid' === $one['attribute'] ? $entry['uid'] : $entry['mail'];
                $of['names'][$name] = [$entry['dn']];
                $of['ids'][$entry['dn']] = !$one['hasIDs'] || '' === $entry['id'] ? [] : ['entryuuid' => ['count' => 1, substr($entry['id'], 5)]];
                // Without a bind account the server takes the name itself.
                foreach ([$entry['dn'], strtolower($one['attribute']) . '=' . $name . ',' . $one['base']] as $dn) {
                    $of['passwords'][$dn] = $entry['password'];
                }
                if ($entry['inGroup']) {
                    $members[] = $entry['dn'];
                }
            }
            $of['groups'] = ['cn=staff,dc=x' => ['cn' => ['staff'], 'member' => $members]];
            $GLOBALS['servers'][$number] = $of;
            $GLOBALS['mapped'][$number] = ['staff'];
            $GLOBALS['roleRowsOf'][$number] = [['target' => (string)$number]];
        }
        newRequest();
        if ($domains) {
            LDAP::setDomains();
            newRequest();
        }
        $of = LDAP::domains();
        TableUser::$rows = $world['users'];
        TableDb::$links = TableDb::$pasts = TableDb::$grants = [];
        foreach ($world['links'] as $row) {
            TableDb::link(...$row);
        }
        foreach ($world['pasts'] as list($user, $external, $domain)) {
            // The domain that the server gets, also while it has none.
            TableDb::past($user, $external, is_int($domain) ? $world['domains'][$domain] ?? null : $domain);
        }
        // What an earlier sign-in gave: the roles of the servers with a link.
        foreach ($world['links'] as list($number, , $user)) {
            if ($world['servers'][$number]['groups']) {
                TableUser::$rows[$user]['roles'][] = (string)$number;
                TableDb::$grants[$user][] = ['role', (string)$number];
            }
        }
        $GLOBALS['down'] = $world['down'];
        return $of;
    };
    $enter = static function ($name, $password, $chosen) {
        $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = $GLOBALS['calls'] = [];
        $user = $authenticated = null;
        (new LDAPPluginHook())->checkAddUser(
            ['username' => $name, 'password' => $password, 'user' => &$user, 'authenticated' => &$authenticated, 'domain' => $chosen]
        );
        $told = [];
        foreach ($GLOBALS['calls'] as $call) {
            if ('bind' === $call[1] && $password === ($call[2][1] ?? '')) {
                $told[$call[0]] = $call[0];
            }
        }
        $id = $authenticated ? (int)$user->get('id') : 0;
        return [
            'id' => $id,
            'name' => $id ? TableUser::$rows[$id]['name'] : '',
            'told' => array_values($told),
            'users' => TableUser::$rows,
            'core' => !$authenticated && null === $user,
            'log' => $GLOBALS['errorLog'],
            // The links of each account after the sign-in.
            'links' => TableDb::$links
        ];
    };
    // Whether a server accepts the person for one of the names.
    $accepts = static function ($number, array $names, $password) {
        foreach (array_unique($names) as $name) {
            if (false !== (new LDAP($number))->authLDAP($name, $password)) {
                return true;
            }
        }
        return false;
    };
    // The links as rows of $world['links']: some are of TableDb.
    $linkOf = static function (array $rows) {
        return array_map(static function ($row) {
            return isset($row['server']) ? [$row['server'], $row['external'], $row['user']] : $row;
        }, $rows);
    };
    // A sign-in as text, without what is random.
    $asText = static function (array $result) use ($linkOf) {
        foreach ($result['users'] as &$row) {
            unset($row['password'], $row['disabled'], $row['apiOffBy']);
            ksort($row);
        }
        unset($row);
        return json_encode([$result['id'], $result['told'], $result['core'], $result['users'], $linkOf($result['links'])]);
    };
    $rights = static function (array $row) {
        $roles = array_filter(array_map('strval', $row['roles'] ?? []), 'strlen');
        sort($roles);
        return [array_values(array_unique($roles)), (int)$row['api']];
    };

    $fails = [];
    $cases = ['in before' => 0, 'refused before' => 0, 'in with a domain' => 0, 'a new account in place of a refusal' => 0, 'refused beside a past link' => 0, 'no choice, refused beside a disabled one' => 0, 'API access off by an administrator' => 0, 'as recorded' => 0];
    $n = 0;
    $fixture = __DIR__ . '/fixtures/ldap-domains-reference.txt';
    $expected = [];
    foreach ($record ? [] : file($fixture, FILE_IGNORE_NEW_LINES) as $line) {
        list($hash, $seed) = explode(' ', $line, 2);
        $expected[$seed] = $hash;
    }
    foreach (array_merge(array_keys($found), range($first, $first + $worlds - 1)) as $seed) {
        $world = is_int($seed) ? $make($seed) : $found[$seed] + ['users' => [], 'links' => [], 'pasts' => [], 'down' => []];
        // Who turned API access off. The recorded worlds are of a FOG where each
        // sign-in could turn it on, as it still can after an off by a sign-in.
        // In each second world after them an administrator did it.
        $byAdmin = is_int($seed) && $seed > 300 && $seed % 2;
        foreach ($world['users'] as &$row) {
            $row['apiOffBy'] = $byAdmin || $row['api'] ? '' : 'signin';
        }
        unset($row);
        $domains = $world['domains'] = $record ? [] : $start($world, true);
        // Whose entry an ID is. A remade entry had the other one before.
        $personOf = [];
        foreach ($world['people'] as $person => $who) {
            foreach (array_filter(array_column($who['entries'], 'id')) as $external) {
                $personOf[$external] = $personOf[substr_replace($external, '9', 5, 1)] = $person;
            }
        }
        $text = '';
        foreach ($world['people'] as $person => $who) {
            $names = $passwords = [];
            foreach ($who['entries'] as $entry) {
                $names[] = $entry['uid'];
                $names[] = $entry['mail'];
                $names[] = strstr($entry['mail'], '@', true);
                $passwords[] = $entry['password'];
            }
            $names[] = $world['users'][2 + $person]['name'] ?? 'kim';
            $recorded = $names;
            foreach ($domains as $domain) {
                $names[] = strstr($names[1], '@', true) . '@' . $domain;
            }
            // Core refuses every other name before it asks a plugin.
            $names = array_values(array_filter(array_unique($names), static function ($name) {
                return 1 === preg_match(FOG\Items\User::PATTERN, $name);
            }));
            foreach (array_unique($passwords) as $password) {
                $reference = [];
                $start($world, false);
                $begin = TableUser::$rows;
                foreach ($names as $name) {
                    $start($world, false);
                    $reference[$name] = $enter($name, $password, '');
                    $text .= in_array($name, $recorded, true) ? $name . $asText($reference[$name]) : '';
                }
                foreach ($record ? [] : $names as $name) {
                    $was = $reference[$name];
                    $cases[$was['id'] ? 'in before' : 'refused before']++;
                    foreach (array_merge([''], array_values($domains)) as $chosen) {
                        $start($world, true);
                        $now = $enter($name, $password, $chosen);
                        // The same sign-in again.
                        $again = $enter($name, $password, $chosen);
                        $n++;
                        $cases['in with a domain'] += $now['id'] && '' !== $chosen;
                        $bad = static function ($rule, $text) use (&$fails, &$kindOf, $seed, $world, $domains, $person, $name, $chosen, $was, $now) {
                            unset($was['users'], $now['users'], $was['links'], $now['links']);
                            $one = json_encode(compact('text', 'seed', 'domains', 'person', 'name', 'chosen', 'was', 'now', 'world'), JSON_UNESCAPED_SLASHES);
                            $kind = "rule $rule: " . strtok($text, ':') . $kindOf;
                            // The smallest world says the most.
                            $fails[$kind] = [
                                1 + ($fails[$kind][0] ?? 0),
                                isset($fails[$kind]) && strlen($fails[$kind][1]) <= strlen($one) ? $fails[$kind][1] : $one
                            ];
                        };

                        // The server of the domain, and what it knows as the name.
                        $user = null;
                        foreach ($world['users'] as $row) {
                            $user = $row['name'] === $name ? $row : $user;
                        }
                        $suffix = substr((string)strrchr($name, '@'), 1);
                        $server = array_search($chosen ?: $suffix, $domains, true);
                        $isLocal = $user && 'ldap' !== $user['authsource'];
                        if ('' === $chosen && $isLocal) {
                            // A local account wins over a typed domain.
                            $server = false;
                        }
                        $knows = false;
                        $known = $taken = [$name];
                        if ($server) {
                            $end = '@' . $domains[$server];
                            $short = substr($name, -strlen($end)) === $end ? substr($name, 0, -strlen($end)) : $name;
                            $known = [$name, $short, (new LDAP($server))->nameInDomain($short, $domains[$server])];
                            // A server that has the whole name knows no short one.
                            $isWhole = $known[2] === $short && $accepts($server, [$name], $password);
                            $taken = $isWhole ? [$name, $name . $end] : [$name, $short, $short . $end];
                            $knows = $accepts($server, $known, $password);
                        }
                        $theirs = 2 + $person;
                        // A past link of this entry and this domain gives the
                        // account back. The reference has no domains to see it.
                        $isBack = false;
                        foreach ($world['pasts'] as list($id, $external, $domain)) {
                            foreach ($linkOf($now['links']) as $link) {
                                $isBack = $isBack || ([$link[1], $link[2]] === [$external, $id] && $id === $now['id']
                                    && $domains[$link[0]] === ($domains[$domain] ?? $domain));
                            }
                        }
                        // For the report: how the world is.
                        $kindOf = ', ' . ('' !== $chosen ? 'chosen' : ($server ? 'typed' : 'no domain'));
                        $account = isset($world['users'][$theirs]) ? 'unlinked' : 'no account';
                        foreach ($world['pasts'] as $row) {
                            $account = $row[0] === $theirs ? (null === $row[2] ? 'past link without a domain' : 'past link') : $account;
                        }
                        foreach ($world['links'] as $row) {
                            $account = $row[2] !== $theirs || 'linked here' === $account ? $account : ($row[0] === $server ? 'linked here' : 'linked elsewhere');
                        }
                        $kindOf .= ", $account";

                        // The entries that another server shows for the typed name,
                        // or for the short one in its own domain, and the past
                        // links of these entries.
                        $beside = $pastsBeside = [];
                        foreach ($world['servers'] as $number => $one) {
                            $isUp = $number !== $server && !in_array('dc' . $number, $world['down'], true);
                            $inDomain = $server ? (new LDAP($number))->nameInDomain($isWhole ? $name : $known[1], $domains[$number]) : $name;
                            foreach ($isUp ? $world['people'] : [] as $other) {
                                $entry = $other['entries'][$one['directory']] ?? null;
                                $has = $entry ? $entry['uid' === $one['attribute'] ? 'uid' : 'mail'] : null;
                                $fits = $has === $name && $password === $entry['password'];
                                // Who proves the typed name there is not the short one.
                                $isAsked = $has === $name || ($has === $inDomain && !$accepts($number, [$name], $password));
                                if (!$fits && (!$one['bind'] || !$isAsked)) {
                                    // No such entry, or the server does not say it.
                                    continue;
                                }
                                $external = $one['hasIDs'] ? $entry['id'] : '';
                                $beside[] = $external;
                                foreach ('' === $external ? [] : $world['pasts'] as list($id, $old, $domain)) {
                                    if ($old === $external && ($domains[$domain] ?? $domain) === $domains[$number]) {
                                        $isLinked = in_array($id, array_column($world['links'], 2), true);
                                        // Without a group there the server does not
                                        // count, so it gives no account back.
                                        $counts = !$one['groups'] || $entry['inGroup'];
                                        $pastsBeside[] = ['external' => $external, 'fits' => $fits, 'counts' => $counts, 'linked' => $isLinked, 'disabled' => $world['users'][$id]['disabled']];
                                    }
                                }
                            }
                        }
                        // A disabled account that one of them was linked to, or
                        // the same entry at a server that does not answer.
                        $isReserved = false;
                        $mine = '';
                        foreach ($server ? $pastsBeside : [] as $past) {
                            $isReserved = $isReserved || ($past['fits'] && $past['disabled']);
                        }
                        foreach ($server ? $world['people'] : [] as $other) {
                            $of = $world['servers'][$server];
                            $entry = $other['entries'][$of['directory']] ?? null;
                            if (!$entry || !$of['hasIDs'] || $password !== $entry['password'] || !in_array($entry['uid' === $of['attribute'] ? 'uid' : 'mail'], $isWhole ? [$name] : $known, true)) {
                                continue;
                            }
                            $mine = $entry['id'];
                            foreach ($world['pasts'] as list($id, $old, $domain)) {
                                $isReserved = $isReserved || ('' !== $old && $old === $mine && $world['users'][$id]['disabled']
                                    && in_array($domains[$domain] ?? $domain, $domains, true));
                            }
                        }

                        // A disabled account that has, or had, an entry which
                        // accepts the typed name and the password.
                        $isEnded = $wasEnded = false;
                        foreach (array_keys($world['servers']) as $number) {
                            $LDAP = new LDAP($number);
                            $external = false !== $LDAP->authLDAP($name, $password) ? $LDAP->signedInID() : '';
                            foreach ('' === $external ? [] : $world['pasts'] as list($id, $old, $domain)) {
                                $wasEnded = $wasEnded || ($old === $external && ($domains[$domain] ?? $domain) === $domains[$number] && $world['users'][$id]['disabled']);
                            }
                            foreach ('' === $external ? [] : $world['links'] as list(, $of, $id)) {
                                $isEnded = $isEnded || ($of === $external && $world['users'][$id]['disabled']);
                            }
                        }

                        // 1. The server of a chosen domain has to count for the
                        // account. When it did not in the reference, FOG refuses.
                        $counted = false === strpos(implode($was['log']), ": server$server: ");
                        $mustEnter = $was['id'] && ('' === $chosen || ($counted && $accepts($server, [$name], $password)));
                        $wasNew = $was['id'] && !isset($world['users'][$was['id']]);
                        $isNew = $now['id'] && !isset($world['users'][$now['id']]);
                        // Two accounts had the entry, and the reference has no
                        // domains to see it.
                        $isDouble = false;
                        foreach ($world['pasts'] as $i => $row) {
                            foreach (array_slice($world['pasts'], $i + 1) as $next) {
                                $isDouble = $isDouble || ($row[0] !== $next[0] && array_slice($row, 1) === array_slice($next, 1));
                            }
                        }
                        if ($mustEnter && !$now['id'] && ($isDouble || ($isReserved && '' !== $chosen))) {
                            $cases['refused beside a past link']++;
                        } elseif ($mustEnter && !$now['id'] && '' === $chosen && $wasNew && $wasEnded) {
                            $cases['no choice, refused beside a disabled one']++;
                        } elseif ($mustEnter && !$now['id']) {
                            $bad(1, 'refused now');
                        } elseif ($mustEnter && !$wasNew && $now['id'] !== $was['id'] && !$isBack) {
                            $bad(1, 'another account now');
                        } elseif ($wasNew && '' === $chosen && $now['name'] !== $was['name'] && !$isBack) {
                            $bad(1, 'another new account now');
                        }
                        // 2.
                        foreach ($known as $each) {
                            if (!isset($reference[$each]) && 1 === preg_match(FOG\Items\User::PATTERN, $each)) {
                                $start($world, false);
                                $reference[$each] = $enter($each, $password, '');
                            }
                        }
                        $given = array_intersect_key($reference, array_flip($known));
                        // With the password of another person, their entry.
                        $isOwner = $isBack;
                        foreach ($linkOf($now['links']) as $link) {
                            $isOwner = $isOwner || ($link[2] === $now['id'] && $link[0] === $server && $personOf[$link[1]] === $now['id'] - 2);
                        }
                        if ($now['id'] && !$isNew && $now['id'] !== $theirs && !$isOwner && !in_array($now['id'], array_column($given, 'id'), true)) {
                            $bad(2, 'the account of another person');
                        }
                        if ($isNew) {
                            $cases['a new account in place of a refusal'] += !$was['id'];
                            if (array_diff($rights($now['users'][$now['id']])[0], array_keys($domains))) {
                                $bad(2, 'rights of another account');
                            }
                        }
                        foreach ($isNew && !$wasNew ? $world['users'] : [] as $row) {
                            if (!in_array($row['name'], $taken, true)) {
                                continue;
                            }
                            if ($row['disabled']) {
                                $bad(2, 'a new account beside a disabled one');
                            }
                            foreach ($world['links'] as $link) {
                                if ($link[2] === $row['id'] && in_array('dc' . $link[0], $world['down'], true)) {
                                    $bad(2, 'a new account while a server of the other one is down');
                                } elseif ($link[2] === $row['id'] && $link[0] === $server) {
                                    $bad(2, 'a new account beside one with a link at the server');
                                }
                            }
                        }
                        // Every other server answered, and these entries are known,
                        // and of nobody who has an account that is disabled.
                        if ($isNew && !$wasNew) {
                            foreach (array_keys($world['servers']) as $number) {
                                if ($number !== $server && in_array('dc' . $number, $world['down'], true)) {
                                    $bad(2, 'a new account while another server is down');
                                }
                            }
                            foreach ($beside as $external) {
                                if ('' === $external) {
                                    $bad(2, 'a new account beside an entry without an ID');
                                }
                                foreach ($world['links'] as $link) {
                                    if ($link[1] === $external && $world['users'][$link[2]]['disabled']) {
                                        $bad(2, 'a new account beside the entry of a disabled one');
                                    }
                                }
                            }
                        }
                        if ($isNew && $isReserved && ('' !== $chosen || !$wasNew)) {
                            $bad(2, 'a new account for a person who is disabled');
                        }
                        if ($isNew && ($isEnded || $wasEnded)) {
                            $bad(2, 'a new account beside a disabled one with the same entry');
                        }
                        // Nor a past link, also when the person got in before.
                        foreach ($isNew ? $pastsBeside : [] as $past) {
                            if (!$wasNew || ('' !== $chosen && $past['fits'])) {
                                if ($past['disabled']) {
                                    $bad(2, 'a new account beside a past link of a disabled one');
                                } elseif (!$past['linked'] && (!$wasNew || $past['counts']) && (($past['fits'] && !$isLocal) || $past['external'] === $mine)) {
                                    // Another password there is another person. It is
                                    // not asked when a local account has the name.
                                    $bad(2, 'a new account beside a past link');
                                }
                            }
                        }
                        if ($now['id'] && $again['id'] !== $now['id']) {
                            $bad(2, 'not the same account the second time');
                        }
                        if ('' !== $chosen && $now['core']) {
                            $bad(2, 'core compares the password');
                        }
                        // 3.
                        if ($now['id'] && $server && !$knows && ('' !== $chosen || (!$was['id'] && !$isBack))) {
                            $bad(3, 'the server of the domain refuses');
                        }
                        // 4. A copy that the account is linked to had it before.
                        $may = ['dc' . $server];
                        $linkedNow = [];
                        foreach ($now['links'] as $row) {
                            if ($now['id'] && $row['user'] === $now['id']) {
                                $linkedNow[] = $row['server'];
                                $may[] = 'dc' . $row['server'];
                            }
                        }
                        if (array_diff($now['told'], $was['told'], $may)
                            || ('' !== $chosen && !$knows && array_diff($now['told'], ['dc' . $server]))
                        ) {
                            $bad(4, 'the password went to ' . implode(', ', $now['told']));
                        }
                        // 5.
                        foreach ($world['users'] as $id => $row) {
                            $is = $rights($now['users'][$id]);
                            if ($byAdmin && !$row['api']) {
                                $cases['API access off by an administrator'] += $id === $now['id'];
                                if ($is[1]) {
                                    $bad(5, "a sign-in turned on what an administrator turned off: $id");
                                }
                            }
                            if ($id !== $now['id']) {
                                $may = [$rights($begin[$id]), $rights($was['users'][$id])];
                                foreach ($given as $one) {
                                    $may[] = $rights($one['users'][$id]);
                                }
                                // They end when each server that the account is linked to
                                // proved the person and maps no group.
                                $ended = '' === implode(array_diff($is[0], ['50', '60'])) && !$is[1];
                                foreach ($now['links'] as $link) {
                                    if ($link['user'] === $id) {
                                        $LDAP = new LDAP($link['server']);
                                        $none = false;
                                        foreach ($known as $each) {
                                            $LDAP->authLDAP($each, $password);
                                            $none = $none || $LDAP->inNoMappedGroup();
                                        }
                                        $ended = $ended && $none;
                                    }
                                }
                                if (!$ended && !in_array($is, $may, true)) {
                                    $bad(5, "rights of an account that nobody signed in to: $id " . json_encode([$may, $is]));
                                }
                                continue;
                            }
                            if ($id !== $was['id']) {
                                continue;
                            }
                            $then = $rights($was['users'][$id]);
                            foreach (array_diff($is[0], $then[0]) as $role) {
                                if (!$accepts((int)$role, $known, $password)) {
                                    $bad(5, "a role that no server gave: $id " . json_encode([$then, $is]));
                                }
                            }
                            if (array_diff($then[0], $is[0])) {
                                $bad(5, "a role is gone: $id " . json_encode([$then, $is]));
                            }
                            // The first server that the account is linked to.
                            $api = $then[1];
                            foreach (array_keys($world['servers']) as $number) {
                                if (in_array($number, $linkedNow, true) && in_array('dc' . $number, $now['told'], true)
                                    && $accepts($number, $known, $password)
                                ) {
                                    $api = (int)$world['servers'][$number]['api'];
                                    break;
                                }
                            }
                            // Without a definite answer before it, access stays off.
                            if (!in_array($is[1], [$api, $then[1]], true) && ($is[1] || false === strpos(implode($now['log']), 'no definite answer'))) {
                                $bad(5, "API access: $id " . json_encode([$then, $is, $api]));
                            }
                        }
                        // 6.
                        $had = [];
                        foreach (array_merge([$world['links']], array_column($given, 'links')) as $rows) {
                            foreach ($linkOf($rows) as list(, $external, $id)) {
                                $had[] = [$external, $id];
                            }
                        }
                        $owners = [];
                        foreach ($linkOf($now['links']) as $row) {
                            list(, $external, $id) = $row;
                            $owners[$id] = $owners[$id] ?? (isset($world['users'][$id]) ? $id - 2 : $personOf[$external]);
                            // The reference can know the entry at a copy only.
                            if (!in_array([$external, $id], $had, true) && $owners[$id] !== $personOf[$external]) {
                                $bad(6, "a link to an entry of another person: $id " . json_encode($row));
                            }
                        }
                    }
                }
            }
        }
        if (in_array(true, array_map('is_int', array_column($world['pasts'], 2)), true)) {
            // It needs the domains of the servers, and the reference has none.
            continue;
        }
        $hash = substr(md5($text), 0, 12);
        if ($record) {
            echo "$hash $seed\n";
        } elseif (isset($expected[$seed])) {
            $cases['as recorded']++;
            if ($hash !== $expected[$seed]) {
                $fails["the reference is not as recorded, world $seed"] = [1, $text];
            }
        }
    }
    if ($record) {
        exit(0);
    }

    if (!isset($argv[1]) && count($expected) !== $cases['as recorded']) {
        $fails['a recorded world is missing'] = [count($expected) - $cases['as recorded'], $fixture];
    }
    ksort($fails);
    foreach ($fails as $kind => list($count, $one)) {
        echo "FAIL: $kind, $count times. The smallest: $one\n";
    }
    foreach ($cases as $label => $count) {
        if (!$count && $worlds > 100) {
            $fails[$label] = true;
            echo "FAIL: no case: $label\n";
        }
    }
    echo ($fails ? 'failed' : 'ok') . "  $worlds worlds, $n sign-ins with domains " . json_encode($cases) . "\n";
    exit($fails ? 1 : 0);
}
