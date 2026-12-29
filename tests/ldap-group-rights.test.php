<?php
/**
 * Which directory groups a mapped name names, and when the rights that LDAP
 * gave end.
 *
 * Runs the real LDAP and LDAPPluginHook on the stand-ins of
 * tests/stubs/ldap-sign-in.php, on the current core and on FOG 1.6:
 *
 *   - a mapped name is the whole name of a group: the value of its name
 *     attribute, its first RDN (the value or attribute=value), or its DN;
 *   - direct, expand and chain, with a password and with Kerberos;
 *   - a person who is in no mapped group any more loses what LDAP gave, and
 *     the API access, tokens and remembered sign-ins of the account;
 *   - each case in which nothing may be taken.
 *
 * The web page, the REST API with a password and the iPXE menu all sign in
 * through the USER_LOGGING_IN hook, checkAddUser(), which is the password case.
 *
 * Usage: php tests/ldap-group-rights.test.php
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    require __DIR__ . '/stubs/ldap-sign-in.php';

    use FOG\Audit\Audit;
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

    /*
     * Which group a name names.
     */
    $isNamed = new ReflectionMethod(LDAP::class, 'kerberosLookup');
    $class = $isNamed->getDeclaringClass();
    $isNamed = $class->hasMethod('_isNamed') ? $class->getMethod('_isNamed') : null;
    $check('one function decides whether a name names a group', null !== $isNamed);
    if ($isNamed) {
        $isNamed->setAccessible(true);
        foreach (
            [
                ['CN=Techs\, Chicago,OU=G,DC=x', 'Techs, Chicago', true],
                ['CN=Techs\2C Chicago,DC=x', 'techs, chicago', true],
                ['CN=Techs\, Chicago,DC=x', 'CN=Techs\2c Chicago , dc=X', true],
                ['CN=Techs\, Chicago,DC=x', 'cn=Techs\, Chicago', true],
                ['CN=Techs\, Chicago,DC=x', 'cn=Techs, Chicago', true],
                ['CN=Techs\, Chicago,DC=x', 'Chicago', false],
                ['CN=Techs\+Chicago,DC=x', 'Techs+Chicago', true],
                ['cn=fog-admins+ou=a,dc=x', 'fog-admins', true],
                ['cn=fog-admins+ou=a,dc=x', 'cn=fog-admins', true],
                ['cn=fog-admins+ou=a,dc=x', 'ou=A + CN=fog-admins', true],
                ['cn=fog-admins+ou=a,dc=x', 'ou=a+cn=fog-admins, dc=x', true],
                ['cn=fog-admins+ou=a,dc=x', 'cn=fog-admins,dc=x', false],
                ['cn=a\+cn=fog-admins,dc=x', 'fog-admins', false],
                ['cn=a\+cn=fog-admins,dc=x', 'cn=fog-admins', false],
                ['cn=x\,cn=fog-admins,dc=x', 'fog-admins', false],
                ['cn=x\,cn=fog-admins,dc=x', 'cn=fog-admins', false],
                ['cn=x\,cn=fog-admins,dc=x', 'cn=x,cn=fog-admins,dc=x', false],
                ['cn=cn\=fog-admins\,dc\=x,dc=x', 'cn=fog-admins,dc=x', false],
                ["cn=\u{C9}quipe,dc=x", "\u{E9}quipe", true],
                ['cn=\C3\89quipe,dc=x', "\u{E9}quipe", true],
                ["cn=\u{C9}quipe,dc=x", 'CN=\c3\a9quipe,DC=x', true],
                ["cn=\u{C9}quipe,dc=x", 'equipe', false],
                ['cn=a=b,dc=x', 'a=b', true],
                ['cn=back\\\\slash,dc=x', 'back\\slash', true],
                ['cn=printers,ou=fog-admins,dc=x', 'fog-admins', false],
                ['cn=printers,ou=fog-admins,dc=x', 'ou=fog-admins', false],
                ['cn=fog-admins,ou=g,dc=x', 'dc=x', false],
                ['cn=fog-admins,ou=g,dc=x', 'cn=fog-admins,ou=g', false],
                ['cn=fog-admins,ou=g,dc=x', 'ou=g,dc=x', false],
                ['cn=fog-admins,ou=g,dc=x', 'ou=fog-admins', false],
                ['cn=fog-admins,ou=g,dc=x', ' CN = FOG-Admins , OU=g,  dc=x ', true],
                ['CN=Fog Admins,DC=x', 'fog admins', true],
                ['CN=Fog Admins,DC=x', 'fog', false],
                ['cn=ends\20,dc=x', 'cn=ends\ ,dc=x', true],
                ["cn=\xff,dc=x", 'x', false],
                ["cn=x,dc=x", "\xff", false],
                ['cn=x,dc=x', '', false],
                ['', 'fog-admins', false]
            ] as list($dn, $name, $want)
        ) {
            $check("$dn " . ($want ? 'is' : 'is not') . " $name", $want === $isNamed->invoke(null, $name, [], $dn));
        }
        $check('the name attribute can say it', $isNamed->invoke(null, 'fog-admins', ['Other', 'FOG-Admins'], 'cn=1,dc=x'));
        $check('a part of the name attribute does not', !$isNamed->invoke(null, 'fog-admins', ['not-fog-admins'], 'cn=1,dc=x'));
        $check('a name attribute that looks like the DN of another group does not', !$isNamed->invoke(null, 'cn=fog-admins,dc=x', ['cn=fog-admins,dc=x'], 'cn=1,dc=x'));
        $check(
            'the pieces of a DN that was split are reported',
            ['ou=groups', 'DC=x', 'dc=org'] === LDAP::deadMappings(['cn=fog-admins', 'ou=groups', 'DC=x', 'dc=org', 'staff'])
        );
        $check('a whole DN and a name are not', [] === LDAP::deadMappings(['cn=a,ou=b,dc=x', 'ou=b', 'staff']));
    }

    /*
     * The same through a sign-in.
     */
    $people = ['exact', 'not', 'under', 'old', 'nested', 'nobody', "comma", 'utf'];
    $user = static function ($name) {
        return "uid=$name,ou=people,dc=x";
    };
    $group = static function ($cn, ...$members) {
        return ['cn' => (array)$cn, 'member' => $members];
    };
    $directory = $server;
    $directory['row'] = [
        'name' => 'dc', 'bindDN' => 'cn=svc', 'bindPwd' => 'svc', 'useGroupMatch' => '1', 'allowapi' => '1',
        'grpSearchDN' => 'dc=x', 'grpNamAttr' => 'cn', 'grpMemberAttr' => 'member', 'nestedGroups' => 'off'
    ] + $directory['row'];
    $directory['passwords'] = ['cn=svc' => 'svc'];
    foreach ($people as $name) {
        $directory['passwords'][$user($name)] = 'secret';
        $directory['names'][$name] = [$user($name)];
    }
    $directory['groups'] = [
        'cn=fog-admins,ou=groups,dc=x' => $group('fog-admins', $user('exact'), 'cn=team,ou=groups,dc=x'),
        'cn=not-fog-admins,ou=groups,dc=x' => $group('not-fog-admins', $user('not')),
        'cn=FOG-Admins-old,ou=groups,dc=x' => $group('FOG-Admins-old', $user('old')),
        'cn=printers,ou=fog-admins,ou=groups,dc=x' => $group('printers', $user('under')),
        'cn=team,ou=groups,dc=x' => $group('team', $user('nested')),
        'cn=Techs\, Chicago,ou=groups,dc=x' => $group('Techs, Chicago', $user('comma')),
        "cn=\u{C9}quipe,ou=groups,dc=x" => $group("\u{C9}quipe", $user('utf'))
    ];
    $in = static function ($name, $kerberos = false, $password = 'secret') {
        $GLOBALS['errorLog'] = $GLOBALS['serverLog'] = Audit::$rows = [];
        if ($kerberos) {
            $foreign = false;
            $account = LDAPPluginHook::provisionFromDirectory($name, static function ($LDAP) use ($name) {
                if (!empty($GLOBALS['servers'][$LDAP->get('id')]['row']['noRealm'])) {
                    return null;
                }
                return [
                    'matched' => $LDAP->kerberosLookup($name),
                    'display' => static function () {
                        return '';
                    },
                    'refusal' => [$LDAP, 'otherNameRefusal'],
                    'lists' => [$LDAP, 'listsController']
                ];
            }, $foreign);
            return $account ? (int)$account->get('id') : 0;
        }
        $account = $authenticated = null;
        (new LDAPPluginHook())->checkAddUser(
            ['username' => $name, 'password' => $password, 'user' => &$account, 'authenticated' => &$authenticated]
        );
        return $authenticated ? (int)$account->get('id') : 0;
    };
    $admins = [2];
    $groupCodes = [];
    $mappings = [
        'fog-admins' => ['exact'],
        'FOG-ADMINS' => ['exact'],
        'cn=fog-admins' => ['exact'],
        'CN=fog-admins, OU=groups, DC=x' => ['exact'],
        'admins' => [],
        'ou=fog-admins' => [],
        'ou=groups' => [],
        'dc=x' => [],
        'Techs, Chicago' => ['comma'],
        'cn=Techs\2C Chicago,ou=groups,dc=x' => ['comma'],
        'Chicago' => [],
        "\u{E9}quipe" => ['utf'],
        "cn=\u{C9}quipe" => ['utf']
    ];
    foreach (['off', 'expand', 'chain'] as $nested) {
        foreach (['cn', 'name'] as $attribute) {
            foreach ($mappings as $name => $who) {
                $servers = [1 => $directory];
                $servers[1]['row']['nestedGroups'] = $nested;
                $servers[1]['row']['grpNamAttr'] = $attribute;
                $mapped = [1 => [$name]];
                if (['exact'] === $who && 'off' !== $nested) {
                    $who[] = 'nested';
                }
                foreach (['password' => false, 'Kerberos' => true] as $how => $kerberos) {
                    foreach (['a whole' => false, 'a partial' => true] as $list => $range) {
                        $servers[1]['range'] = $range;
                        TableUser::$rows = [];
                        $got = array_values(array_filter($people, static function ($person) use ($in, $kerberos) {
                            return $in($person, $kerberos) > 0;
                        }));
                        $check("$how, $nested, $attribute, $list member list: $name gives " . implode(',', $got), $who === $got);
                    }
                }
            }
        }
    }
    // A name next to a DN: each of them counts.
    $servers = [1 => $directory];
    $servers[1]['groups']['cn=fog-admins,ou=groups,dc=x']['member'][] = $user('not');
    $lookup = static function ($name) {
        $matched = (new LDAP(1))->kerberosLookup($name);
        sort($matched);
        return $matched;
    };
    $mapped = [1 => ['not-fog-admins', 'cn=fog-admins,ou=groups,dc=x']];
    $check('a name and a DN both match', ['cn=fog-admins,ou=groups,dc=x', 'not-fog-admins'] === $lookup('not'));
    // The direct search by DN takes a member DN only, not a bare username.
    $servers[1]['groups']['cn=fog-admins,ou=groups,dc=x']['member'][] = 'under';
    $mapped = [1 => ['cn=fog-admins,ou=groups,dc=x']];
    $check('a bare username is no member DN', false === (new LDAP(1))->kerberosLookup('under'));

    // A server without the chain rule still finds a direct member.
    $servers = [1 => $directory];
    $servers[1]['noChain'] = true;
    $servers[1]['row']['nestedGroups'] = 'chain';
    $mapped = [1 => ['cn=fog-admins']];
    $check('chain also finds a direct member by the plain rule', ['cn=fog-admins'] === $lookup('exact'));

    /*
     * The end of the rights. The account 3 has role 1 and user group 7 of
     * LDAP, and role 5 and user group 8 by hand.
     */
    $start = static function (array $change = []) use ($directory) {
        $GLOBALS['servers'] = [1 => $directory];
        $GLOBALS['mapped'] = [1 => ['fog-admins']];
        $GLOBALS['admins'] = [2];
        $GLOBALS['settings'] = $GLOBALS['groupCodes'] = $GLOBALS['down'] = [];
        $GLOBALS['noMapping'] = $GLOBALS['broken'] = $GLOBALS['stuck'] = false;
        unset($GLOBALS['adminRole']);
        TableUser::$rows = [
            3 => $change + [
                'id' => 3, 'name' => 'nobody', 'authsource' => 'ldap', 'password' => 'x', 'display' => '',
                'api' => '1', 'roles' => ['1', '5'], 'usergroups' => ['7', '8']
            ],
            4 => ['id' => 4, 'name' => 'somebody', 'authsource' => 'ldap', 'api' => '1', 'roles' => ['1'], 'usergroups' => []]
        ];
        TableDb::$links = [];
        TableDb::$grants = [3 => [['role', '1'], ['usergroup', '7']], 4 => [['role', '1']]];
        TableDb::$credentials = [
            'apiTokens' => [30 => 3, 40 => 4], 'oauthClients' => [31 => 3, 41 => 4], 'userAuths' => [32 => 3, 33 => 3, 42 => 4]
        ];
    };
    $state = static function () {
        return [TableUser::$rows, TableDb::$links, TableDb::$grants, TableDb::$credentials];
    };
    $ended = static function (array $roles = ['5'], array $groups = ['8']) {
        $row = TableUser::$rows[3];
        return $roles === array_values($row['roles']) && $groups === array_values($row['usergroups']);
    };
    $stopped = static function () {
        return !TableUser::$rows[3]['api']
            && ['apiTokens' => [40 => 4], 'oauthClients' => [41 => 4], 'userAuths' => [42 => 4]] === TableDb::$credentials;
    };
    foreach (['password' => false, 'Kerberos' => true] as $how => $kerberos) {
        $is = static function ($label, $ok) use ($check, $how) {
            $check("$how: $label", $ok);
        };
        $start();
        $other = TableUser::$rows[4];
        $is('a person in no mapped group gets no sign-in', 0 === $in('nobody', $kerberos));
        $is('what LDAP gave ends, what an administrator gave stays', $ended());
        $is('the API access, tokens, clients and remembered sign-ins stop', $stopped());
        $is('the record is empty', !isset(TableDb::$grants[3]));
        $is('another account keeps all', $other === TableUser::$rows[4] && isset(TableDb::$grants[4]));
        $row = Audit::$rows[0] ?? [];
        $is('one audit row says it', 1 === count(Audit::$rows) && 'ldap.rights.ended' === $row['type']);
        $text = json_decode($row['text'] ?? '', true);
        $is('with what ended', [[1], [7], true, [30], [31], 2] === [
            $text['roles'] ?? 0, $text['usergroups'] ?? 0, $text['api'] ?? 0,
            $text['tokens'] ?? 0, $text['clients'] ?? 0, $text['remembered'] ?? 0
        ]);
        $in('nobody', $kerberos);
        $is('the next try has nothing to do', [] === Audit::$rows);

        // Back in the group.
        $servers[1]['groups']['cn=fog-admins,ou=groups,dc=x']['member'][] = $user('nobody');
        $roleRows = [['target' => '1']];
        $is('a sign-in took the API access', $old || 'signin' === TableUser::$rows[3]['apiOffBy']);
        $is('back in the group, the person signs in', 3 === $in('nobody', $kerberos));
        $is('and has the role and the API access', $ended(['5', '1']) && '1' === TableUser::$rows[3]['api']);
        $roleRows = [];
        // The same, and an administrator had turned API access off before.
        $start(['api' => '0', 'apiOffBy' => '']);
        $is('API access is off already: the rest ends', 0 === $in('nobody', $kerberos) && $ended() && $stopped());
        $is('and the off stays the one of an administrator', '' === TableUser::$rows[3]['apiOffBy']);
        $servers[1]['groups']['cn=fog-admins,ou=groups,dc=x']['member'][] = $user('nobody');
        $roleRows = [['target' => '1']];
        $is(
            'back in the group, the person has the role, and API access stays off',
            3 === $in('nobody', $kerberos) && $ended(['5', '1']) && ($old ? '1' : '0') === TableUser::$rows[3]['api']
        );
        $roleRows = [];

        /*
         * Nothing may be taken.
         */
        $two = static function (array $row = [], $has = true) use ($directory) {
            $GLOBALS['servers'][2] = $directory;
            $GLOBALS['servers'][2]['row'] = $row + ['address' => 'dc2', 'name' => 'two'] + $directory['row'];
            $GLOBALS['mapped'][2] = ['fog-admins'];
            if (!$has) {
                $GLOBALS['servers'][2]['names'] = [];
            }
        };
        $cases = [
            'the server is down' => static function () {
                $GLOBALS['down'] = ['dc1'];
            },
            'the group search failed' => static function () {
                $GLOBALS['groupCodes'] = [1, 1];
            },
            'the second group search failed' => static function () {
                $GLOBALS['groupCodes'] = [0, 1];
            },
            'the search was cut off' => static function () {
                $GLOBALS['groupCodes'] = [0, 4];
            },
            'the first search was cut off' => static function () {
                $GLOBALS['groupCodes'] = [3, 0];
            },
            'the nested search was cut off' => static function () {
                $GLOBALS['servers'][1]['row']['nestedGroups'] = 'expand';
                $GLOBALS['groupCodes'] = [4];
            },
            'the depth of the nested walk was too small' => static function () use ($user) {
                $GLOBALS['servers'][1]['row']['nestedGroups'] = 'expand';
                $GLOBALS['settings']['FOG_PLUGIN_LDAP_NESTED_DEPTH'] = '1';
                $GLOBALS['servers'][1]['row']['nestedDepth'] = '1';
                for ($i = 0; $i < 30; $i++) {
                    $GLOBALS['servers'][1]['groups']["cn=g$i,dc=x"] = [
                        'cn' => ["g$i"], 'member' => [$i ? 'cn=g' . ($i - 1) . ',dc=x' : $user('nobody')]
                    ];
                }
            },
            'the server hides its groups' => static function () {
                $GLOBALS['servers'][1]['groups'] = [];
            },
            'nothing is mapped' => static function () {
                $GLOBALS['mapped'][1] = [];
            },
            'only a part of a name is mapped' => static function () {
                $GLOBALS['mapped'][1] = ['admins'];
            },
            'only a part of a DN is mapped' => static function () {
                $GLOBALS['mapped'][1] = ['dc=x'];
            },
            'only the name of a container is mapped' => static function () {
                $GLOBALS['servers'][1]['groups']['ou=staff,dc=x'] = ['ou' => ['staff'], 'objectclass' => ['organizationalUnit']];
                $GLOBALS['mapped'][1] = ['staff', 'ou=staff'];
            },
            'only parts of a DN are mapped, and a group has the name of one' => static function () use ($user) {
                $GLOBALS['servers'][1]['groups']['ou=staff,dc=x'] = ['ou' => ['staff'], 'member' => [$user('exact')]];
                $GLOBALS['mapped'][1] = ['ou=staff', 'dc=x'];
            },
            'only the old DN of a group that moved is mapped' => static function () {
                $GLOBALS['mapped'][1] = ['cn=fog-admins,ou=old,dc=x'];
            },
            'the search for the mapped groups failed' => static function () {
                $GLOBALS['groupCodes'] = [0, 0, 0, 1];
            },
            'the check of a member failed' => static function () use ($user) {
                $GLOBALS['mapped'][1] = ['cn=fog-admins'];
                $GLOBALS['servers'][1]['groups']['cn=fog-admins,ou=groups,dc=x']['member'][] = $user('nobody');
                $GLOBALS['groupCodes'] = [0, 0, 1];
            },
            'the group lists the person by the bare username' => static function () {
                $GLOBALS['mapped'][1] = ['cn=fog-admins'];
                $GLOBALS['servers'][1]['groups']['cn=fog-admins,ou=groups,dc=x']['member'][] = 'nobody';
            },
            'the mappings could not be read' => static function () {
                $GLOBALS['noMapping'] = true;
            },
            'another server is down' => static function () use ($two) {
                $two([], false);
                $GLOBALS['down'] = ['dc2'];
            },
            'the group search of another server failed' => static function () use ($two) {
                $two();
                $GLOBALS['groupCodes'] = [0, 0, 0, 0, 1, 1];
            },
            'another server has the username and did not take the password' => static function () use ($two, $user) {
                $two(['noRealm' => true]);
                $GLOBALS['servers'][2]['passwords'][$user('nobody')] = 'different';
            },
            'the account belongs to a local user' => static function () {
                TableUser::$rows[3]['authsource'] = '';
            },
            'the account belongs to another provider' => static function () {
                TableUser::$rows[3]['authsource'] = 'oidc';
            },
            'the account is linked to another entry' => static function () {
                TableDb::link(1, 'uuid:22222222-0000-4000-8000-000000000000', 3);
            },
            'the account is linked to an entry with another name too' => static function () use ($two, $user) {
                $two([], false);
                $id = '11111111-0000-4000-8000-000000000000';
                $GLOBALS['servers'][1]['ids'][$user('nobody')] = ['entryuuid' => ['count' => 1, $id]];
                TableDb::link(1, 'uuid:' . $id, 3);
                TableDb::link(2, 'uuid:22222222-0000-4000-8000-000000000000', 3);
            }
        ];
        $cutOff = static function () {
            return (bool)preg_grep('/cut off a group search .*only the groups that came back were used/', $GLOBALS['serverLog']);
        };
        foreach ($cases as $label => $prepare) {
            $start();
            $prepare();
            $before = $state();
            $is("nothing ends when $label", 0 === $in('nobody', $kerberos) && $before === $state());
            $is("the log says a cut off search when $label", $cutOff() === (false !== strpos($label, 'was cut off')));
        }
        // A part of the groups still signs in, and the log says so.
        foreach (['size' => 4, 'time' => 3, 'administrative' => 11] as $limit => $code) {
            $start();
            $GLOBALS['groupCodes'] = [$code];
            $is("a search cut off by the $limit limit signs in with what came back", 0 !== $in('exact', $kerberos));
            $is("the log says the $limit limit cut it off", $cutOff());
        }
        $start();
        $in('exact', $kerberos);
        $is('a whole search logs no cut off', !$cutOff());
        // A real group that is mapped by its DN, or that has no member left.
        foreach (['off', 'expand', 'chain'] as $nested) {
            foreach (['fog-admins', 'cn=fog-admins', 'cn=fog-admins,ou=groups,dc=x'] as $name) {
                $start();
                $servers[1]['row']['nestedGroups'] = $nested;
                $servers[1]['range'] = true;
                $mapped[1] = ['gone', $name];
                $in('nobody', $kerberos);
                $is("$nested: the rights end with $name", $ended() && $stopped());
            }
        }
        $start();
        $servers[1]['groups']['cn=fog-admins,ou=groups,dc=x'] = ['cn' => ['fog-admins'], 'objectclass' => ['group']];
        $in('nobody', $kerberos);
        $is('the rights end when the group has no member left', $ended() && $stopped());
        $start();
        $mapped[1] = ['admins'];
        $in('nobody', $kerberos);
        $is('the log says that no mapped name is a group', 1 === count(preg_grep('/dc: no mapped name is a group/', $serverLog)));
        // Another server gives rights, or has no groups to check.
        $start();
        $two();
        $servers[2]['groups']['cn=fog-admins,ou=groups,dc=x']['member'][] = $user('nobody');
        $roleRows = [['target' => '1']];
        $is('another server still gives the rights', 3 === $in('nobody', $kerberos) && isset(TableDb::$credentials['apiTokens'][30]));
        $roleRows = [];
        $start();
        $two(['useGroupMatch' => '0']);
        $settings['FOG_PLUGIN_LDAP_NOMATCH_ROLE'] = '1';
        $is('the no-match role applies', 3 === $in('nobody', $kerberos) && in_array('1', TableUser::$rows[3]['roles'], true)
            && isset(TableDb::$credentials['apiTokens'][30]));
        $start();
        $servers[1]['row']['useGroupMatch'] = '0';
        $is('group matching is off', 3 === $in('nobody', $kerberos) && isset(TableDb::$credentials['apiTokens'][30]));
        // Another server that has nobody with the name does not hold it up.
        $start();
        $two([], false);
        $in('nobody', $kerberos);
        $is('a second server without the person: the rights end', $ended() && $stopped());
        $start();
        $two();
        $in('nobody', $kerberos);
        $is('two servers that both say no: the rights end', $ended() && $stopped());

        // The link says whose account it is.
        $start(['name' => 'renamed']);
        $servers[1]['ids'][$user('nobody')] = ['entryuuid' => ['count' => 1, '11111111-0000-4000-8000-000000000000']];
        TableDb::link(1, 'uuid:11111111-0000-4000-8000-000000000000', 3);
        $in('nobody', $kerberos);
        $is('a linked account with another name', $ended() && $stopped());

        // The last administrator.
        $start();
        $admins = [3];
        $adminRole = '1';
        $in('nobody', $kerberos);
        $is('the last administrator keeps that role only', $ended(['5', '1']) && [['role', '1']] === TableDb::$grants[3]);
        $is('and the credentials', '1' === TableUser::$rows[3]['api'] && isset(TableDb::$credentials['apiTokens'][30]));
        $is('and the log says so', 1 === count(preg_grep('/keeps role 1, .*no other administrator/', $errorLog)));
        $check('no sign-in for the last administrator either', 0 === $in('nobody', $kerberos));

        // All or nothing.
        $start();
        $stuck = true;
        $before = $state();
        $in('nobody', $kerberos);
        $is('a credential that stays on undoes the change', $before === $state()
            && 1 === count(preg_grep('/rights of FOG account 3 stay/', $errorLog)));
        // An account that nobody made is not made here.
        $start();
        TableUser::$rows = [];
        $is('no account is made', 0 === $in('nobody', $kerberos) && [] === TableUser::$rows && [] === Audit::$rows);
    }
    $start();
    $before = $state();
    $check('a wrong password changes nothing', 0 === $in('nobody', false, 'wrong') && $before === $state());

    // A DN that an update split at its commas.
    $start();
    $mapped[1] = ['cn=gone', 'ou=groups', 'dc=x'];
    $in('nobody');
    $check(
        'the log names the mappings that match no group',
        1 === count(preg_grep('/match no group: ou=groups; dc=x/', $serverLog))
    );

    if (!$old) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
        $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);
    }
    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
