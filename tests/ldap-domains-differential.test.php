<?php
/**
 * A sign-in with domains against the same sign-in without them.
 *
 * Builds small worlds from a seed: servers, directories, people, accounts and
 * links. Every person signs in twice from the same start: while no server has
 * a domain (the reference), and after FOG set the domains.
 *
 *   1. Who got in still gets in, to the same account, when the server of the
 *      domain accepts the person.
 *   2. Who gets in has the account that they had, or a new one. Nobody gets
 *      the account of another person, unless the reference gives it too.
 *   3. Nobody gets in when the server of the domain refuses them.
 *   4. No server gets a password that it did not get before, except the
 *      server of the domain.
 *   5. API access and rights are as before. A refusal ends no right that the
 *      reference keeps.
 *
 * Usage: php tests/ldap-domains-differential.test.php [worlds [first seed]]
 * Exit status 0 = pass, 1 = fail.
 */

namespace {
    define('FOG_STUB_LIST', true);
    require __DIR__ . '/stubs/ldap-sign-in.php';

    use FOG\Plugins\LDAP\Hooks\LDAPPluginHook;
    use FOG\Plugins\LDAP\Items\LDAP;

    $worlds = (int)($argv[1] ?? 1500);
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
                    'password' => 'pw' . $person . ($same ? '' : 'd' . $of),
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
                'api' => $chance(50) ? '1' : '0', 'roles' => ['50'], 'usergroups' => [], 'disabled' => $chance(10) ? '1' : '0'
            ];
            $links = $pick(['none', 'one', 'some', 'all', 'past']);
            $linked = [];
            foreach ($world['servers'] as $number => $one) {
                $external = $one['hasIDs'] ? $entries[$one['directory']]['id'] ?? '' : '';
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
                'api' => '1', 'roles' => ['60'], 'usergroups' => [], 'disabled' => '0'
            ];
        }
        return $world;
    };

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
    // Whether a server says nothing certain: it is down, or maps no group.
    $undecided = static function ($number, $name, $password) {
        $LDAP = new LDAP($number);
        $LDAP->authLDAP($name, $password);
        return !$LDAP->answered() || $LDAP->inNoMappedGroup();
    };
    $rights = static function (array $row) {
        $roles = array_filter(array_map('strval', $row['roles'] ?? []), 'strlen');
        sort($roles);
        return [array_values(array_unique($roles)), (int)$row['api']];
    };

    $fails = [];
    $cases = ['in before' => 0, 'refused before' => 0, 'in with a domain' => 0, 'a new account in place of a refusal' => 0];
    $n = 0;
    for ($seed = $first; $seed < $first + $worlds; $seed++) {
        $world = $make($seed);
        $domains = $world['domains'] = $start($world, true);
        foreach ($world['people'] as $person => $who) {
            $names = $passwords = [];
            foreach ($who['entries'] as $entry) {
                $names[] = $entry['uid'];
                $names[] = $entry['mail'];
                $names[] = strstr($entry['mail'], '@', true);
                $passwords[] = $entry['password'];
            }
            $names[] = $world['users'][2 + $person]['name'] ?? 'kim';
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
                }
                foreach ($names as $name) {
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
                        $linkedTo = [];
                        foreach ($world['links'] as $row) {
                            if ($user && $row[2] === $user['id']) {
                                $linkedTo[] = $row[0];
                            }
                        }
                        $suffix = substr((string)strrchr($name, '@'), 1);
                        $server = array_search($chosen ?: $suffix, $domains, true);
                        $byLink = '' === $chosen && $linkedTo && ($server || count($domains) > 1) && 'ldap' === $user['authsource'];
                        if ($byLink && !in_array($server, $linkedTo, true)) {
                            $server = 1 === count($linkedTo) ? $linkedTo[0] : false;
                        }
                        if ('' === $chosen && $user && 'ldap' !== $user['authsource']) {
                            // A local account wins over a typed domain.
                            $server = false;
                        }
                        $knows = false;
                        $known = [$name];
                        if ($server) {
                            $end = '@' . $domains[$server];
                            $short = substr($name, -strlen($end)) === $end ? substr($name, 0, -strlen($end)) : $name;
                            $known = [$name, $short, (new LDAP($server))->nameInDomain($short, $domains[$server])];
                            $knows = $accepts($server, $known, $password);
                        }
                        $theirs = 2 + $person;
                        // A past link with a domain gives the account back.
                        $pasts = array_filter($world['pasts'], static function ($row) use ($theirs) {
                            return $row[0] === $theirs && null !== $row[2];
                        });
                        // For the report: how the world is.
                        $kindOf = ', ' . ('' !== $chosen ? 'chosen' : ($byLink ? 'by link' : ($server ? 'typed' : 'no domain')));
                        $account = isset($world['users'][$theirs]) ? 'unlinked' : 'no account';
                        foreach ($world['pasts'] as $row) {
                            $account = $row[0] === $theirs ? (null === $row[2] ? 'past link without a domain' : 'past link') : $account;
                        }
                        foreach ($world['links'] as $row) {
                            $account = $row[2] !== $theirs || 'linked here' === $account ? $account : ($row[0] === $server ? 'linked here' : 'linked elsewhere');
                        }
                        $kindOf .= ", $account";

                        // 1. When the reference let the person in although this
                        // server did not count for the account, FOG refuses now.
                        $counted = false === strpos(implode($was['log']), ": server$server: ");
                        $mustEnter = $was['id'] && $counted && ($server
                            ? $accepts($server, [$name], $password) || ($byLink && !(new LDAP($server))->authLDAP($name, $password) && $undecided($server, $name, $password))
                            : true);
                        $wasNew = $was['id'] && !isset($world['users'][$was['id']]);
                        $isNew = $now['id'] && !isset($world['users'][$now['id']]);
                        if ($mustEnter && !$now['id']) {
                            $bad(1, 'refused now');
                        } elseif ($mustEnter && !$wasNew && $now['id'] !== $was['id'] && !($now['id'] === $theirs && $pasts)) {
                            $bad(1, 'another account now');
                        }
                        // 2.
                        $given = array_intersect_key($reference, array_flip($known));
                        if ($now['id'] && !$isNew && $now['id'] !== $theirs && !in_array($now['id'], array_column($given, 'id'), true)) {
                            $bad(2, 'the account of another person');
                        }
                        if ($isNew) {
                            $cases['a new account in place of a refusal'] += !$was['id'];
                            if (array_diff($rights($now['users'][$now['id']])[0], array_keys($domains))) {
                                $bad(2, 'rights of another account');
                            }
                        }
                        if ($now['id'] && $again['id'] !== $now['id']) {
                            $bad(2, 'not the same account the second time');
                        }
                        if ('' !== $chosen && $now['core']) {
                            $bad(2, 'core compares the password');
                        }
                        // 3.
                        if ($now['id'] && $server && !$byLink && !$knows) {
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
                            || ($server && !$byLink && !$knows && array_diff($now['told'], ['dc' . $server]))
                        ) {
                            $bad(4, 'the password went to ' . implode(', ', $now['told']));
                        }
                        // 5.
                        foreach ($world['users'] as $id => $row) {
                            $is = $rights($now['users'][$id]);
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
                    }
                }
            }
        }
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
