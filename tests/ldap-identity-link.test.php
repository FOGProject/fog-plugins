<?php
/**
 * The external ID of a directory entry says who a FOG account belongs to.
 *
 * Runs the real LDAPPluginHook, LDAP and LDAPIdentity on the stand-ins of
 * tests/stubs/ldap-sign-in.php, on the current core and on FOG 1.6:
 *
 *   - which attribute gives the ID on each kind of server, and its one
 *     spelling;
 *   - each rule for a linked, a linked elsewhere and a new account, with one
 *     and with two servers, with a password and with Kerberos;
 *   - a first sign-in when another server has the username;
 *   - a username that two entries of one server have;
 *   - a search that fails, or stops before its end;
 *   - a server that FOG cannot ask because of its own settings;
 *   - the last administrator keeps a link;
 *   - a refusal changes nothing, and gives one log line and one audit row;
 *   - two sign-ins at once;
 *   - the link goes with its server and its account.
 *
 * Usage: php tests/ldap-identity-link.test.php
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
    $id = static function ($digit) {
        return 'uuid:' . str_repeat($digit, 8) . '-0000-4000-8000-000000000000';
    };
    list($one, $two, $three) = [$id('1'), $id('2'), $id('3')];
    $text = static function ($name, ...$values) {
        return [strtolower($name) => ['count' => count($values)] + $values];
    };
    // A server where each username has one entry, with this ID or with none.
    $with = static function (array $people, array $row = []) use ($server, $text) {
        $of = $server;
        $of['row'] = $row + ['name' => 'dc', 'bindDN' => 'cn=svc', 'bindPwd' => 'svc'] + $of['row'];
        $of['passwords'] = ['cn=svc' => 'svc'];
        $i = 0;
        foreach ($people as $name => $external) {
            $dn = 'uid=' . $name . ',dc=x';
            $of['passwords'][$dn] = 'secret';
            $of['names'][$name] = [$dn];
            $of['ids'][$dn] = '' === $external ? [] : $text('entryUUID', substr($external, 5));
        }
        return $of;
    };
    // The accounts as name => auth source, from id 3 on.
    $accounts = static function (array $names) {
        TableUser::$rows = [];
        $i = 3;
        foreach ($names as $name => $source) {
            TableUser::$rows[$i] = ['id' => $i, 'name' => (string)$name, 'authsource' => $source, 'password' => 'x', 'display' => ''];
            $i++;
        }
    };
    // The links as [server, external, user].
    $linked = static function (array ...$rows) {
        TableDb::$links = [];
        foreach ($rows as $row) {
            TableDb::link(...$row);
        }
    };
    $links = static function () {
        $rows = array_map(static function ($row) {
            return [$row['server'], $row['external'], $row['user']];
        }, TableDb::$links);
        sort($rows);
        return $rows;
    };
    $foreign = false;
    $signIn = static function ($name, $kerberos = false) use (&$foreign) {
        $GLOBALS['errorLog'] = Audit::$rows = $GLOBALS['granted'] = [];
        if ($kerberos) {
            $user = LDAPPluginHook::provisionFromDirectory($name, static function ($LDAP) use ($name) {
                if (!empty($GLOBALS['servers'][$LDAP->get('id')]['row']['noRealm'])) {
                    return null;
                }
                $matched = $LDAP->kerberosLookup($name);
                // From here on the server grants groups.
                $LDAP->set('useGroupMatch', '1');
                return [
                    'matched' => false === $matched ? false : ['g'],
                    'display' => static function () use ($LDAP) {
                        return 'from ' . $LDAP->get('id');
                    },
                    'refusal' => [$LDAP, 'otherNameRefusal'],
                    'lists' => [$LDAP, 'listsController']
                ];
            }, $foreign);
        } else {
            $user = $authenticated = null;
            (new LDAPPluginHook())->checkAddUser(
                ['username' => $name, 'password' => 'secret', 'user' => &$user, 'authenticated' => &$authenticated]
            );
            $user = $authenticated ? $user : null;
        }
        return $user ? (int)$user->get('id') : 0;
    };
    // Whether the last sign-in was refused for this reason, and changed nothing.
    $refused = static function ($reason, $before) use ($links) {
        $row = Audit::$rows[0] ?? [];
        return ['FOG LDAP: a directory user was refused: ' . $reason] === $GLOBALS['errorLog']
            && 1 === count(Audit::$rows)
            && 'ldap.signin.refused' === $row['type'] && Audit::DENIED === $row['outcome']
            && $reason === json_decode($row['text'], true)['reason']
            && $before === [TableUser::$rows, $links()];
    };
    $state = static function () use ($links) {
        return [TableUser::$rows, $links()];
    };
    $two2 = static function ($first, $second, $name = 'kim') {
        return "the username $name is one person at $first and another person at $second";
    };
    $several = static function ($server) {
        return "$server: the directory has more than one entry for the name kim";
    };
    $other = 'the account is linked to another entry of this server';
    $none = 'the account has links, and none for this server';
    $taken = static function ($theirs, $named) {
        return "the person has FOG account $theirs, and the username is the name of FOG account $named. Rename one of them, or update FOG";
    };
    $noId = 'the server gives no external ID, and the account has a link';

    /*
     * The external ID.
     */
    $raw = hex2bin('00112233445566778899aabbccddeeff');
    $upper = '6BA7B810-9DAD-11D1-80B4-00C04FD430C8';
    $uuid = substr($one, 5);
    $ad = $text('supportedCapabilities', '1.2.840.113556.1.4.1670', '1.2.840.113556.1.4.800');
    $lds = $text('supportedCapabilities', '1.2.840.113556.1.4.1851');
    $edir = $text('vendorVersion', 'LDAP Agent for NetIQ eDirectory 9.2');
    $ds = $text('vendorVersion', '389-Directory/3.1.1 B2024.220.0000');
    $rhds = $text('vendorVersion', 'Red Hat-Directory/9.0.0 B2013.1.1');
    $plain = $text('vendorName', 'somebody');
    // Every attribute that some server protects. A user can write the ones
    // of the other kinds.
    $all = $text('objectGUID', $raw) + $text('GUID', $raw) + $text('nsUniqueId', '66446001-1dd211b2-66225011-2ee211db')
        + $text('ipaUniqueID', $upper) + $text('entryUUID', $uuid);
    foreach (
        [
            'Active Directory' => [$ad, $all, 'ad:33221100-5544-7766-8899-aabbccddeeff'],
            'AD LDS' => [$lds, $all, 'ad:33221100-5544-7766-8899-aabbccddeeff'],
            'eDirectory' => [$edir, $all, 'edir:00112233-4455-6677-8899-aabbccddeeff'],
            '389 Directory Server' => [$ds, $all, 'ds:66446001-1dd211b2-66225011-2ee211db'],
            'Red Hat Directory Server' => [$rhds, $all, 'ds:66446001-1dd211b2-66225011-2ee211db'],
            'another server' => [$plain, $all, $one],
            'no root entry' => [[], $all, $one],
            'no protected attribute' => [$plain, array_diff_key($all, ['entryuuid' => 0]), ''],
            'Active Directory without objectGUID' => [$ad, array_diff_key($all, ['objectguid' => 0]), ''],
            'a text in lower case' => [$plain, $text('entryUUID', $upper), 'uuid:' . strtolower($upper)],
            'two values' => [$plain, $text('entryUUID', $uuid, $uuid), ''],
            'a value that is no ID' => [$plain, $text('entryUUID', 'autogenerate'), ''],
            'all zeros' => [$plain, $text('entryUUID', '00000000-0000-0000-0000-000000000000'), ''],
            'a line break at the end' => [$plain, $text('entryUUID', $uuid . "\n"), ''],
            'a short objectGUID' => [$ad, $text('objectGUID', 'short'), ''],
            'none' => [$plain, [], '']
        ] as $label => list($root, $entry, $want)
    ) {
        foreach (['the bind account' => ['useGroupMatch' => '0'], 'no bind account' => ['bindDN' => '']] as $how => $row) {
            $servers = [1 => $with(['kim' => ''], $row) + ['root' => $root]];
            $servers[1]['ids']['uid=kim,dc=x'] = $entry;
            $LDAP = new LDAP(1);
            $LDAP->authLDAP('kim', 'secret');
            $check("the ID with $how: $label", $want === $LDAP->signedInID());
            if ('' === ($row['bindDN'] ?? 'svc')) {
                continue;
            }
            $LDAP->kerberosLookup('kim');
            $check("the ID with Kerberos: $label", $want === $LDAP->signedInID());
            $LDAP->authLDAP('kim', 'wrong');
            $check("no ID after a wrong password: $label", '' === $LDAP->signedInID());
        }
    }

    foreach (['password' => false, 'Kerberos' => true] as $how => $kerberos) {
        $is = static function ($label, $ok) use ($check, $how) {
            $check("$how: $label", $ok);
        };
        $in = static function ($name) use ($signIn, $kerberos) {
            return $signIn($name, $kerberos);
        };
        /*
         * One server.
         */
        $servers = [1 => $with(['kim' => $one])];
        $accounts([]);
        $linked();
        $new = $in('kim');
        $is('a new account is linked', $new > 0 && [[1, $one, $new]] === $links() && 'kim' === TableDb::$links[0]['name']);
        $is('and signs in again', $new === $in('kim') && 1 === count($links()) && [] === Audit::$rows);
        $accounts(['Kim' => 'ldap']);
        $linked();
        $is('an account from before is linked at its next sign-in', 3 === $in('kim') && [[1, $one, 3]] === $links());

        // The directory renamed the person.
        $servers = [1 => $with(['kim2' => $one])];
        $accounts(['kim' => 'ldap']);
        $linked([1, $one, 3]);
        $is('another username is the same account', 3 === $in('kim2') && 1 === count(TableUser::$rows) && [[1, $one, 3]] === $links());
        $is('which keeps its FOG name', 'kim' === TableUser::$rows[3]['name']);
        $accounts(['kim' => 'ldap', 'kim2' => 'ldap']);
        $before = $state();
        // A FOG without SIGN_IN_KEEPS_ACCOUNT looks for the typed name again.
        $is('also when the username belongs to another account', $old
            ? 0 === $in('kim2') && $refused($taken(3, 4), $before)
            : 3 === $in('kim2') && [[1, $one, 3]] === $links() && ['kim', 'kim2'] === array_column(TableUser::$rows, 'name'));
        $linked([1, $one, 3], [1, $two, 4]);
        $servers = [1 => $with(['kim2' => $one, 'kim' => $two])];
        $before = $state();
        $is('two people who swap names keep their accounts', $old
            ? 0 === $in('kim2') && $refused($taken(3, 4), $before) && 0 === $in('kim') && $refused($taken(4, 3), $before)
            : 3 === $in('kim2') && 4 === $in('kim') && ['kim', 'kim2'] === array_column(TableUser::$rows, 'name'));
        $servers = [1 => $with(['kim2' => $one])];
        $linked([1, $one, 3]);
        foreach (['', 'oidc'] as $source) {
            $accounts(['kim' => 'ldap', 'kim2' => $source]);
            $before = $state();
            $is("not when the username belongs to an account of '$source'", 0 === $in('kim2') && $before === $state());
        }
        $accounts(['kim' => '']);
        $before = $state();
        $is('nor when the linked account is local by now', 0 === $in('kim2') && $refused('the directory entry is linked to FOG account 3, which LDAP does not own', $before));

        // Somebody else has the username now.
        $servers = [1 => $with(['kim' => $two])];
        $accounts(['kim' => 'ldap']);
        $linked([1, $one, 3]);
        $before = $state();
        $is('another entry with the username is refused', 0 === $in('kim') && $refused("dc: $other", $before) && (!$kerberos || $foreign));
        $linked();
        $is('until the link is removed', 3 === $in('kim') && [[1, $two, 3]] === $links());
        TableUser::$rows = [];
        $is('or the account is deleted', 0 < $in('kim') && 1 === count($links()) && $links()[0][1] === $two && isset(TableUser::$rows[$links()[0][2]]));

        // No ID.
        $servers = [1 => $with(['kim' => ''])];
        $accounts([]);
        $linked();
        $is('without an ID the name decides, as before', 0 < ($new = $in('kim')) && $new === $in('kim') && [] === $links());
        $accounts(['kim' => 'ldap']);
        $linked([1, $one, 3]);
        $before = $state();
        $is('but not for an account that has a link', 0 === $in('kim') && $refused('dc: ' . LDAPPluginHook::OTHER_KIND, $before));

        // Accounts of others.
        foreach (['', 'oidc'] as $source) {
            $servers = [1 => $with(['kim' => $one])];
            $accounts(['kim' => $source]);
            $linked();
            $before = $state();
            $is("an account of '$source' is left alone", 0 === $in('kim') && $before === $state());
        }
        $accounts(['kim' => 'ldap']);
        TableUser::$rows[3]['apiOnly'] = true;
        $in('kim');
        $is('an API-only account gets no link', [] === $links());

        // The column finds the account in a loose way.
        $servers = [1 => $with(['rene' => $one])];
        $accounts(["ren\u{E9}" => 'ldap']);
        $linked([1, $one, 3]);
        $is('an accent: the link decides', 3 === $in('rene') && "ren\u{E9}" === TableUser::$rows[3]['name'] && [] === $GLOBALS['errorLog']);
        $linked([1, $two, 3]);
        $before = $state();
        $is('an accent: another entry', 0 === $in('rene') && $refused('the directory has no entry for the name of the FOG account', $before));
        $servers = [1 => $with(['rene' => $one, "ren\u{E9}" => $one])];
        $servers[1]['names']["ren\u{E9}"] = $servers[1]['names']['rene'];
        $is('an accent: one entry with both names, and another link', 0 === $in('rene') && $refused("dc: $other", $before));
        $linked();
        $is('an accent: one entry with both names', 3 === $in('rene') && [[1, $one, 3]] === $links());
        $servers = [1 => $with(['KIM' => $one])];
        $accounts(['kim' => 'ldap']);
        $linked([1, $one, 3]);
        $is('another case is the same name', 3 === $in('KIM') && 'KIM' === TableUser::$rows[3]['name']);

        /*
         * Two servers.
         */
        $servers = [1 => $with(['kim' => $one]), 2 => $with(['kim' => $one])];
        $accounts(['kim' => 'ldap']);
        $linked();
        $is('two servers of one domain are both linked', 3 === $in('kim') && [[1, $one, 3], [2, $one, 3]] === $links());
        $linked([1, $one, 3]);
        unset($servers[1]);
        $is('the second one alone, with the same ID', 3 === $in('kim') && [[1, $one, 3], [2, $one, 3]] === $links());
        $linked([1, $one, 3]);
        $servers = [2 => $with(['kim2' => $one])];
        $is('and with another username', 3 === $in('kim2') && [[1, $one, 3], [2, $one, 3]] === $links() && 'kim' === TableUser::$rows[3]['name']);
        $linked([1, $one, 3], [2, $two, 3]);
        $servers = [2 => $with(['kim' => $one])];
        $before = $state();
        $is('an equal ID does not replace a link', 0 === $in('kim') && $refused("dc: $other", $before));

        $both = [1 => $with(['kim' => $one]), 2 => $with(['kim' => $two])];
        $servers = $both;
        $linked();
        $before = $state();
        $is('two directories, first use', $kerberos
            ? 0 === $in('kim') && $refused($two2('dc', 'dc'), $before)
            : 3 === $in('kim') && [[1, $one, 3], [2, $two, 3]] === $links());
        $linked([1, $one, 3]);
        $is('the linked one confirms the other, with a password only', 3 === $in('kim')
            && ($kerberos ? [[1, $one, 3]] : [[1, $one, 3], [2, $two, 3]]) === $links()
            && ($kerberos ? ["FOG LDAP: a server does not count for FOG account 3: dc: $none"] : []) === $GLOBALS['errorLog']);
        $linked([1, $one, 3]);
        $servers = [2 => $both[2]];
        $before = $state();
        $is('the other one alone is refused', 0 === $in('kim') && $refused("dc: $none", $before));
        $servers = [1 => $both[1], 2 => $with(['kim' => ''])];
        $is('a server without IDs counts when the linked one confirms, with a password only', 3 === $in('kim') && [[1, $one, 3]] === $links()
            && ($kerberos ? ["FOG LDAP: a server does not count for FOG account 3: dc: $noId"] : []) === $GLOBALS['errorLog']);

        // One of them points at somebody else.
        $accounts(['kim' => 'ldap', 'lee' => 'ldap']);
        $linked([1, $one, 3], [2, $three, 3]);
        $servers = $both;
        $is('a server with another entry does not count', 3 === $in('kim') && [[1, $one, 3], [2, $three, 3]] === $links()
            && ["FOG LDAP: a server does not count for FOG account 3: dc: $other"] === $GLOBALS['errorLog'] && [] === Audit::$rows);
        $is('nor do its groups', !$kerberos || [1] === array_values(array_unique($GLOBALS['granted'])));
        $servers = [1 => $both[2], 2 => $both[1]];
        $linked([2, $one, 3], [1, $three, 3]);
        $is('nor its display name', 3 === $in('kim') && (!$kerberos || 'from 2' === TableUser::$rows[3]['display']));
        $servers = $both;
        $linked([2, $two, 4]);
        $before = $state();
        $is('a server knows the person as another account', $old
            ? 0 === $in('kim') && $refused($taken(4, 3), $before)
            : 4 === $in('kim') && 'lee' === TableUser::$rows[4]['name'] && !in_array(3, array_column($links(), 2), true));
        // The password proves both entries, so both accounts are theirs.
        $linked([1, $one, 3], [2, $two, 4]);
        $before = $state();
        $is('two accounts, and one has the username', $kerberos
            ? 0 === $in('kim') && $refused('the directory entries are linked to different FOG accounts: 3, 4', $before)
            : 3 === $in('kim') && ["FOG LDAP: a server does not count for FOG account 3: dc: the directory entry is linked to FOG account 4"] === $GLOBALS['errorLog']);
        $linked([1, $one, 3], [2, $two, 4]);
        $servers = [1 => $with(['new' => $one]), 2 => $with(['new' => $two])];
        $before = $state();
        $is('two entries of two accounts are refused', 0 === $in('new') && $refused('the directory entries are linked to different FOG accounts: 3, 4', $before));
        // Two accounts of one person, one for each server.
        $linked([1, $one, 3], [2, $one, 4]);
        $servers = [1 => $with(['kim' => $one])];
        $is('the link of the server itself comes first', 3 === $in('kim'));
        $servers = [1 => $with(['new' => $one])];
        $is('also for another username', 3 === $in('new'));

        /*
         * Another server has the username, at a first sign-in.
         */
        $pair = static function ($external, array $second = []) use ($with, $one) {
            $of = [
                1 => $with(['kim' => $one], ['name' => 'here', 'address' => 'dc1', 'searchDN' => 'dc=x']),
                2 => $with(null === $external ? [] : ['kim' => $external], $second + ['name' => 'there', 'address' => 'dc2', 'searchDN' => 'dc=x', 'noRealm' => '1'])
            ];
            foreach ($of[2]['passwords'] as $dn => $pass) {
                $of[2]['passwords'][$dn] = 'cn=svc' === $dn ? $pass : 'different';
            }
            return $of;
        };
        foreach ([['kim' => 'ldap'], []] as $names) {
            foreach (['first', 'second'] as $order) {
                $servers = $pair($two);
                if ('second' === $order) {
                    $servers = [2 => $servers[1], 1 => $servers[2]];
                    ksort($servers);
                }
                $accounts($names);
                $linked();
                $before = $state();
                $is("another person has the username, $order " . count($names), 0 === $in('kim') && $refused($two2('here', 'there'), $before));
            }
        }
        $servers = $pair($two);
        $accounts(['kim' => 'ldap']);
        $linked([1, $one, 3]);
        // With a password, the sign-in itself searches there once.
        $asked = static function () use ($kerberos) {
            return ($kerberos ? 0 : 1) !== count(array_filter($GLOBALS['searched'], static function ($row) {
                return 2 === $row[0];
            }));
        };
        $GLOBALS['searched'] = [];
        $is('not asked for a person who has a link', 3 === $in('kim') && [[1, $one, 3]] === $links() && !$asked());
        $linked([1, $three, 3]);
        $GLOBALS['searched'] = [];
        $before = $state();
        $is('nor when the account belongs to somebody else', 0 === $in('kim') && $refused("here: $other", $before) && !$asked());
        foreach (
            [
                'the same person' => [$pair($one), true],
                'nobody there' => [$pair(null), true],
                'no ID there, the same DN' => [$pair(''), true],
                'groups refused the person there' => [[2 => $with(['kim' => $two], ['name' => 'there', 'address' => 'dc2', 'noRealm' => '1', 'useGroupMatch' => '1'])] + $pair($two), !$kerberos]
            ] as $label => list($of, $works)
        ) {
            ksort($of);
            $servers = $of;
            $accounts([]);
            $linked();
            $is("$label: $works", $works === (0 < $in('kim')) && ($works ? 1 : 0) === count($links()));
        }
        $servers = $pair('');
        $servers[2]['names']['kim'] = ['uid=other,dc=x'];
        $accounts([]);
        $linked();
        $before = $state();
        $is('no ID there, another DN', 0 === $in('kim') && $refused($two2('here', 'there'), $before));
        $servers = $pair($one);
        $servers[2]['names']['kim'][] = 'uid=other,dc=x';
        $is('two entries there', 0 === $in('kim') && $refused($several('there'), $before));

        /*
         * Two entries have the username. Nobody signs in with it, whoever has
         * the password. Only a link of the entry that another server accepts
         * says who the person is.
         */
        foreach (['kim first' => ['kim', 'mal'], 'mal first' => ['mal', 'kim']] as $order => $uids) {
            $dns = array_map(static function ($uid) {
                return "uid=$uid,dc=x";
            }, $uids);
            // $whose has the password that is typed.
            $both = static function ($whose, array $row) use ($with, $one, $two, $dns) {
                $of = $with(['kim' => $one, 'mal' => $two], $row);
                $of['names']['kim'] = $dns;
                $of['passwords'] = ["uid=$whose,dc=x" => 'secret', 'cn=svc' => 'svc'];
                return $of;
            };
            foreach (
                [
                    'an account with a link' => [['kim' => 'ldap'], [[1, $one, 3]]],
                    'with a link to the other entry' => [['kim' => 'ldap'], [[1, $two, 3]]],
                    'an account without a link' => [['kim' => 'ldap'], []],
                    'no account' => [[], []]
                ] as $which => list($names, $rows)
            ) {
                foreach (
                    [
                        'matching off' => [['useGroupMatch' => '0'], ['kim', 'mal']],
                        'matching on' => [['useGroupMatch' => '1'], ['kim', 'mal']],
                        'no bind account' => [['bindDN' => ''], $kerberos ? [] : ['kim']]
                    ] as $setup => list($row, $people)
                ) {
                    foreach ($people as $whose) {
                        $label = "two entries, $order, $which, $setup, the password of $whose";
                        $accounts($names);
                        $linked(...$rows);
                        $before = $state();
                        $servers = [1 => $both($whose, $row)];
                        $is($label, 0 === $in('kim') && $refused($several('dc'), $before));
                    }
                }
                // The other server has one entry, and accepts the person.
                foreach (['0' => [], '1' => ['noRealm' => '1']] as $matching => $realm) {
                    foreach ([[1, 2], [2, 1]] as list($good, $bad)) {
                        $accounts($names);
                        $linked(...array_map(static function ($link) use ($good) {
                            return [$good, $link[1], 3];
                        }, $rows));
                        $before = $state();
                        $servers = [
                            $good => $with(['kim' => $rows ? $rows[0][1] : $one], ['name' => 'here']),
                            $bad => $both('nobody', ['name' => 'there', 'useGroupMatch' => (string)$matching] + $realm)
                        ];
                        ksort($servers);
                        $is(
                            "two entries at server $bad, $order, $which, matching $matching",
                            $rows
                            ? 3 === $in('kim') && $before[1] === $links() && [] === Audit::$rows
                            : 0 === $in('kim') && $refused($several('there'), $before)
                        );
                    }
                }
            }
            $accounts(['kim' => '']);
            $linked();
            $before = $state();
            $servers = [1 => $both('kim', [])];
            $is("two entries, $order: a local account is not concerned", 0 === $in('kim') && $before === $state() && [] === $GLOBALS['errorLog']);
            // The search as the bind account, and as the person.
            foreach (['cn=svc', ''] as $bindDN) {
                $servers = [1 => $both('kim', ['bindDN' => $bindDN, 'displayNameOn' => '1', 'displayNameAttr' => 'cn'])];
                $servers[1]['ids'][$dns[0]] += $text('cn', 'First');
                $is("two entries, $order: no display name '$bindDN'", false === (new LDAP(1))->getDisplayName('kim', 'secret'));
                $servers[1]['names']['kim'] = [$dns[0]];
                $servers[1]['passwords'] = [$dns[0] => 'secret', 'uid=kim,dc=x' => 'secret', 'cn=svc' => 'svc'];
                $is("one entry, $order: the display name '$bindDN'", 'First' === (new LDAP(1))->getDisplayName('kim', 'secret'));
            }
        }
        $accounts([]);
        $linked();
        $before = $state();
        $servers = [1 => $with(['kim' => $one]) + ['errno' => 4]];
        $is('one entry and a size limit', 0 === $in('kim') && $refused($several('dc'), $before));

        // Only the link of the server and the ID that accept the person helps.
        foreach ([[1, 2], [2, 1]] as list($good, $bad)) {
            foreach (
                [
                    'a link at another server only' => [['kim' => 'ldap'], [9, $one, 3], $one, ['uid=kim,dc=x', 'uid=mal,dc=x'], $several('there')],
                    'a link at the server with two entries' => [['kim' => 'ldap'], [$bad, $one, 3], $one, ['uid=kim,dc=x', 'uid=mal,dc=x'], $several('there')],
                    'a link to another ID' => [['kim' => 'ldap'], [$good, $two, 3], $one, ['uid=kim,dc=x', 'uid=mal,dc=x'], $several('there')],
                    'a link of a deleted account' => [[], [$good, $one, 3], $one, ['uid=kim,dc=x', 'uid=mal,dc=x'], $several('there')],
                    'no ID' => [['kim' => 'ldap'], [$good, $one, 3], '', ['uid=kim,dc=x', 'uid=mal,dc=x'], $several('there')],
                    'a local account has the link' => [['lee' => ''], [$good, $one, 3], $one, ['uid=kim,dc=x', 'uid=mal,dc=x'], 'the directory entry is linked to FOG account 3, which LDAP does not own'],
                    'one entry there' => [['kim' => 'ldap'], [$good, $one, 3], $one, ['uid=kim,dc=x'], '']
                ] as $label => list($names, $link, $external, $dns, $reason)
            ) {
                $accounts($names);
                $linked($link);
                $before = $state();
                $servers = [
                    $good => $with(['kim' => $external], ['name' => 'here']),
                    $bad => $with(['kim' => $one, 'mal' => $two], ['name' => 'there'])
                ];
                ksort($servers);
                $servers[$bad]['names']['kim'] = $dns;
                $is("two entries at server $bad: $label", '' === $reason ? 3 === $in('kim') : 0 === $in('kim') && $refused($reason, $before));
            }
            // The link goes after FOG read it. Then the name decides again.
            $accounts(['kim' => 'ldap']);
            $linked([$good, $one, 3]);
            $servers[$bad]['names']['kim'] = ['uid=kim,dc=x', 'uid=mal,dc=x'];
            $stay = TableUser::$rows;
            $GLOBALS['before'] = ['SELECT `liID`' => static function () {
                $GLOBALS['before'] = ['SELECT `liID`' => static function () {
                    TableDb::$links = [];
                }];
            }];
            $is("two entries at server $bad: the link goes meanwhile", 0 === $in('kim') && $refused($several('there'), [$stay, []]));
            // Also when it goes before a deadlock makes FOG try again.
            $accounts(['kim' => 'ldap']);
            $linked([$good, $one, 3]);
            $stay = TableUser::$rows;
            $servers[3] = $with(['kim' => $one], ['name' => 'third']);
            $GLOBALS['deadlocks'] = 1;
            $GLOBALS['before'] = ['ROLLBACK' => static function () {
                TableDb::$links = [];
            }];
            $is("two entries at server $bad: the link goes at a deadlock", 0 === $in('kim') && $refused($several('there'), [$stay, []]));
            $GLOBALS['before'] = [];
        }

        /*
         * The search of the person fails, or stops before its end. The server
         * is then like one that is down.
         */
        foreach ([3, 9, 10, 11, 51, 'fails'] as $code) {
            $stops = static function ($external, array $row = []) use ($with, $code) {
                $of = $with(['kim' => $external], $row);
                if ('fails' === $code) {
                    $of['names']['kim'] = false;
                } else {
                    $of['codes'] = ['kim' => $code];
                }
                return $of;
            };
            foreach (['0', '1'] as $matching) {
                $accounts(['kim' => 'ldap']);
                $linked([1, $one, 3]);
                $before = $state();
                $servers = [1 => $stops($one, ['useGroupMatch' => $matching])];
                $is("one entry, $code, matching $matching", 0 === $in('kim') && $before === $state() && [] === $GLOBALS['errorLog']);
                foreach ([[1, 2], [2, 1]] as list($good, $bad)) {
                    $servers = [
                        $good => $with(['kim' => $one], ['name' => 'here']),
                        $bad => $stops($two, ['name' => 'there', 'useGroupMatch' => $matching])
                    ];
                    ksort($servers);
                    $accounts(['kim' => 'ldap']);
                    $linked([$good, $one, 3]);
                    $before = $state();
                    $is("server $bad $code, matching $matching: a link at the other one", 3 === $in('kim') && $before[1] === $links());
                    $accounts([]);
                    $linked();
                    $before = $state();
                    $is("server $bad $code, matching $matching: a first sign-in", 0 === $in('kim')
                        && $refused('could not check there: the search failed with LDAP error ' . (int)$code, $before));
                }
            }
        }

        // A server that FOG cannot ask because of its own settings.
        foreach (
            [
                'a port that is not in the setting' => [['port' => '1389'], [], 'the server is down', 'there: the port 1389 is not in the setting FOG_PLUGIN_LDAP_PORTS'],
                'no port' => [['port' => ''], ['ports' => ''], 'the server is down', ''],
                'a port that is no number' => [['port' => 'abc'], ['ports' => '389,abc'], 'the server is down', ''],
                'no address' => [['address' => ''], ['down' => ['']], 'the server is down', ''],
                'a bind password that is not readable' => [['bindPwd' => "s\0c"], [], 'the bind account cannot be read', 'Cannot bind to the LDAP server'],
                'a bind name with a null byte' => [['bindDN' => "cn=\0svc"], [], 'the bind account cannot be read', 'Cannot bind to the LDAP server']
            ] as $label => list($row, $set, $reason, $line)
        ) {
            foreach (['0', '1'] as $matching) {
                foreach ([[1, 2], [2, 1]] as list($good, $bad)) {
                    $label2 = "server $bad has $label, matching $matching";
                    $servers = [
                        $good => $with(['kim' => $one], ['name' => 'here', 'address' => 'dc1']),
                        $bad => $with(['kim' => $one], $row + ['name' => 'there', 'address' => 'dc2', 'useGroupMatch' => $matching])
                    ];
                    ksort($servers);
                    foreach ($set as $key => $value) {
                        $GLOBALS[$key] = 'ports' === $key && '' === $value ? ',389' : $value;
                    }
                    $accounts(['kim' => 'ldap']);
                    $linked([$good, $one, 3]);
                    $before = $state();
                    $GLOBALS['serverLog'] = [];
                    $is("$label2: a link at the other one", 3 === $in('kim') && $before[1] === $links()
                        && ('' === $line || false !== strpos(implode("\n", $GLOBALS['serverLog']), $line)));
                    // No server is a replica here, so a first sign-in is refused.
                    $servers[$bad]['row']['searchDN'] = 'dc=y';
                    $accounts([]);
                    $linked();
                    $before = $state();
                    $is("$label2: a first sign-in", 0 === $in('kim') && $refused("could not check there: $reason", $before));
                    unset($servers[$good]);
                    $is("$label2: alone", 0 === $in('kim') && $before === $state() && [] === $GLOBALS['errorLog']);
                    unset($GLOBALS['ports'], $GLOBALS['down']);
                }
            }
        }

        // A server without a bind account.
        foreach (['no name' => ['bindDN' => ''], 'no password' => ['bindPwd' => '']] as $label => $row) {
            $servers = $pair($two, $row);
            $before = $state();
            $is("anonymous, $label: another person", 0 === $in('kim') && $refused($two2('here', 'there'), $before));
        }
        foreach ([1, 8, 32, 48, 49, 50, 53] as $code) {
            $servers = $pair($two, ['bindDN' => '']);
            $servers[2]['anonymous'] = $code;
            $accounts([]);
            $linked();
            $is("anonymous is not permitted: $code", 0 < $in('kim') && 1 === count($GLOBALS['errorLog'])
                && false !== strpos($GLOBALS['errorLog'][0], 'there has no bind account'));
        }
        $servers = $pair(null, ['bindDN' => '']);
        $accounts([]);
        $linked();
        $is('anonymous finds nobody', 0 < $in('kim') && 1 === count($GLOBALS['errorLog']));

        // A server that does not answer.
        $accounts([]);
        $linked();
        $before = $state();
        $servers = $pair(null, ['bindDN' => '']);
        $servers[2]['anonymous'] = 51;
        $is('a busy server', 0 === $in('kim') && $refused('could not check there: the search failed with LDAP error 51', $before));
        $servers = $pair(null);
        $servers[2]['errno'] = 4;
        $is('a search that stopped early', 0 === $in('kim') && $refused('could not check there: the search failed with LDAP error 4', $before));
        $servers = $pair(null);
        $servers[2]['passwords']['cn=svc'] = 'new';
        $is('a wrong bind account', 0 === $in('kim') && $refused('could not check there: the search failed with LDAP error 49', $before));
        $GLOBALS['down'] = ['dc2'];
        $unchecked = 'could not check there: ';
        $isDown = static function () use ($in, $before, $unchecked) {
            return 0 === $in('kim') && 1 === count(Audit::$rows)
                && 0 === strpos(json_decode(Audit::$rows[0]['text'], true)['reason'], $unchecked)
                && $before[1] === array_values(array_filter($before[1]));
        };
        $servers = $pair(null);
        $is('a server that is down', $isDown());
        $accounts(['lee' => 'ldap']);
        $linked([1, $two, 3], [2, $two, 3]);
        $is('a replica that is down: it had the same entry', 0 < $in('kim') && 3 === count($links()));
        $accounts(['lee' => 'ldap']);
        $linked([1, $two, 3], [2, $two, 3]);
        // The other server must find the same person for a name.
        foreach (
            [
                'another domain' => [['searchDN' => 'dc=y'], [], false],
                'a wider base' => [[], ['searchDN' => 'ou=p,dc=x'], false],
                'another scope' => [['searchScope' => '1'], [], false],
                'another name attribute' => [['userNamAttr' => 'mail'], [], false],
                'no base' => [['searchDN' => ''], ['searchDN' => ''], false],
                'an escaped comma is no separator' => [['searchDN' => 'o=a\\, b'], ['searchDN' => 'o=a\\,b'], false],
                'another spelling of the base' => [['searchDN' => 'OU=P, DC = X'], ['searchDN' => 'ou=p,dc=x'], true],
                'a base without a domain' => [['searchDN' => 'O=Corp'], ['searchDN' => 'o=corp'], true]
            ] as $label => list($there, $here, $works)
        ) {
            $accounts(['lee' => 'ldap']);
            $linked([1, $two, 3], [2, $two, 3]);
            $servers = $pair(null, $there);
            $servers[1]['row'] = $here + $servers[1]['row'];
            $servers[1]['passwords']['uid=kim,' . $servers[1]['row']['searchDN']] = 'secret';
            $is("a replica that is down, $label", $works ? 0 < $in('kim') : $isDown());
        }
        $accounts(['lee' => 'ldap']);
        $linked([1, $two, 3], [2, $two, 3]);
        $servers = $pair(null);
        $linked([1, $two, 3], [2, $three, 3]);
        $is('two entries of one account prove no replica', $isDown());
        $servers = $pair(null);
                $servers[1] = ['root' => $ad, 'controllers' => ['dc2']] + $servers[1];
        $servers[1]['ids']['uid=kim,dc=x'] = $text('objectGUID', $raw);
        $accounts([]);
        $linked();
        $is('a domain controller that is down: the domain lists it', 0 < $in('kim') && 1 === count($links()));
        $accounts([]);
        $linked();
        $servers[1]['controllers'] = ['dc9'];
        $is('a controller that the domain does not list', $isDown());
        $servers[1]['controllers'] = ['dc2'];
        // The domain keeps sAMAccountName unique, and no other name.
        foreach (['sAMAccountName' => true, 'userPrincipalName' => false] as $attribute => $works) {
            foreach (['ou=p,dc=x' => $works, 'ou=p,dc=y' => false] as $base => $counts) {
                $accounts([]);
                $linked();
                $domain = $servers;
                $servers[1]['row'] = ['userNamAttr' => $attribute] + $servers[1]['row'];
                $servers[1]['passwords'][strtolower($attribute) . '=kim,dc=x'] = 'secret';
                $servers[2]['row'] = ['userNamAttr' => strtolower($attribute), 'searchDN' => $base] + $servers[2]['row'];
                $is("a controller that is down, $attribute, $base", $counts ? 0 < $in('kim') : $isDown());
                $servers = $domain;
            }
        }
        // A global catalog also has the people of other domains. The ports are
        // of the server that accepts and of the one that is down.
        foreach (
            [
                [389, 636, true, true], [389, 3268, false, false], [636, 3269, false, false],
                [3268, 389, false, false], [3269, 636, false, false], [3268, 3269, true, false], [3268, 3268, true, false]
            ] as list($here, $there, $sameBase, $otherBase)
        ) {
            foreach (['sAMAccountName', 'mail'] as $attribute) {
                foreach (['dc=x' => $sameBase, 'ou=p,dc=x' => $otherBase && 'mail' !== $attribute] as $base => $works) {
                    $accounts([]);
                    $linked();
                    $domain = $servers;
                    $servers[1]['row'] = ['userNamAttr' => $attribute, 'port' => (string)$here] + $servers[1]['row'];
                    $servers[1]['passwords'][strtolower($attribute) . '=kim,dc=x'] = 'secret';
                    $servers[2]['row'] = ['userNamAttr' => $attribute, 'port' => (string)$there, 'searchDN' => $base] + $servers[2]['row'];
                    $is("ports $here and $there, $attribute, $base", $works ? 0 < $in('kim') : $isDown());
                    $servers = $domain;
                }
            }
        }
        $accounts([]);
        $linked();
        unset($servers[1]['root']);
        $is('the list counts in Active Directory only', $isDown());

        // Where no server gives an ID, there is never a link.
        $servers = $pair(null);
        $servers[1] = $with(['kim' => ''], ['name' => 'here']);
        $accounts([]);
        $is('no IDs and a server that is down: a new account is refused', $isDown());
        $accounts(['kim' => 'ldap']);
        $is('an account that is there signs in', 3 === $in('kim')
            && ['FOG LDAP: could not check there: the server is down'] === $GLOBALS['errorLog'] && [] === Audit::$rows);
        $servers = $pair($one);
        $before = $state();
        $is('not when the server that accepts gives an ID', 0 === $in('kim') && $refused('could not check there: the server is down', $before));
        $GLOBALS['down'] = [];
        $servers = $pair($two);
        $servers[1] = $with(['kim' => ''], ['name' => 'here']);
        $servers[2]['names']['kim'] = ['uid=other,dc=x'];
        $is('nor when the server has another person', 0 === $in('kim') && $refused($two2('here', 'there'), $before));

        // The other server is asked for the stored name too.
        foreach (['KIM' => 'kim', 'rene' => "ren\u{E9}"] as $typed => $name) {
            foreach ([$typed, $name] as $there) {
                $servers = [
                    1 => $with([$typed => $one, $name => $one], ['name' => 'here']),
                    2 => $with([$there => $two], ['name' => 'there'])
                ];
                $servers[1]['names'][$name] = $servers[1]['names'][$typed];
                $servers[2]['passwords']["uid=$there,dc=x"] = 'other';
                $servers[2]['row']['noRealm'] = '1';
                $accounts([$name => 'ldap']);
                $linked();
                $before = $state();
                $is("$typed is typed, $name is stored, $there is another person", 0 === $in($typed) && $refused($two2('here', 'there', $typed), $before));
            }
        }

        // The server gives another attribute than before.
        $servers = [1 => ['root' => $text('vendorName', 'x')] + $with(['kim' => $one, 'new' => $three])];
        $accounts(['kim' => 'ldap']);
        $linked([1, 'ad:33221100-5544-7766-8899-aabbccddeeff', 3]);
        $before = $state();
        $is('another kind of ID', 0 === $in('kim') && $refused('dc: ' . LDAPPluginHook::OTHER_KIND, $before));
        $is('another kind of ID, for a new username', 0 === $in('new') && $refused('dc: ' . LDAPPluginHook::OTHER_KIND, $before));
        // An entry without an ID, at a server that gives others one.
        $servers = [1 => $with(['new' => '', 'lee' => ''])];
        $accounts(['kim' => 'ldap', 'new' => 'ldap']);
        $linked([1, $one, 3]);
        $is('no ID, and the account has no link', 4 === $in('new') && [[1, $one, 3]] === $links());
        $is('no ID, and there is no account', 0 < $in('lee') && 3 === count(TableUser::$rows));

        // The root entry says which attribute has the ID.
        $servers = [1 => ['root' => $ad] + $with(['kim' => ''])];
        $servers[1]['ids']['uid=kim,dc=x'] = $text('objectGUID', $raw);
        $servers[1]['passwords']['uid=new,dc=x'] = 'secret';
        $accounts(['kim' => 'ldap']);
        $linked();
        $GLOBALS['rootFails'] = 1;
        $is('the root entry is read a second time', 3 === $in('kim') && 1 === count($links()) && 'ad' === strstr($links()[0][1], ':', true));
        foreach (['kim' => 'an account with a link', 'new' => 'an account without one'] as $name => $label) {
            $servers[1]['names'][$name] = ['uid=kim,dc=x'];
            $accounts(['kim' => 'ldap', 'new' => 'ldap']);
            $before = $state();
            $GLOBALS['rootFails'] = 2;
            $is("the root entry cannot be read, $label", 0 === $in($name) && $refused('dc: ' . LDAPPluginHook::NO_ROOT, $before));
        }
        $GLOBALS['rootFails'] = 0;
        unset($servers[1]['root']);
        $servers[1]['ids']['uid=kim,dc=x'] = [];
        $linked([1, $two, 3]);
        $is('a server that never gives it, and no ID', 4 === $in('new'));

        /*
         * Another request in the middle of the sign-in.
         */
        $servers = [1 => $with(['kim' => $one])];
        $accounts([]);
        $linked();
        $GLOBALS['before'] = ['START TRANSACTION' => static function () {
            $GLOBALS['servers'] = [];
        }];
        $is('the server is deleted', 0 === $in('kim') && $refused('an LDAP server was deleted during this sign-in', [[], []]));
        $servers = [1 => $with(['kim' => $one])];
        $insert = $old ? 'INSERT INTO `users`' : 'START TRANSACTION';
        $other3 = static function ($source, ...$rows) use ($accounts) {
            return static function () use ($source, $rows, $accounts) {
                $accounts(['kim' => $source]);
                foreach ($rows as $row) {
                    TableDb::link(...$row);
                }
            };
        };
        $accounts([]);
        $linked();
        $GLOBALS['before'] = [$insert => $other3('ldap', [1, $one, 3])];
        $is('the same person twice at once', 3 === $in('kim') && [[1, $one, 3]] === $links() && [] === $GLOBALS['errorLog']);
        foreach (['another entry' => ['ldap', [1, $two, 3]], 'the same ID at another server' => ['ldap', [2, $one, 3]], 'an account with no link' => ['ldap'], 'a local account' => ['']] as $label => $args) {
            if ($old || 'the same ID at another server' !== $label) {
                $accounts([]);
                $linked();
                $GLOBALS['before'] = [$insert => $other3(...$args)];
                $is("$label took the name", 0 === $in('kim') && 1 === count(TableUser::$rows) && 1 === count(Audit::$rows));
            }
        }
        $accounts(['kim' => 'ldap']);
        $linked();
        $GLOBALS['before'] = ['INSERT INTO `ldapIdentity`' => static function () use ($one) {
            TableUser::$rows[4] = ['id' => 4, 'name' => 'lee'] + TableUser::$rows[3];
            TableDb::link(1, $one, 4);
        }];
        $is('another account took the link: the ID decides', ($old ? 0 : 4) === $in('kim') && [[1, $one, 4]] === $links() && ($old ? 1 : 0) === count(Audit::$rows));
        $linked();
        $accounts(['kim' => 'ldap']);
        $GLOBALS['before'] = ['SELECT `uId` FROM `users`' => static function () {
            TableUser::$rows[3]['authsource'] = '';
        }];
        $is('the account became local', 0 === $in('kim') && [] === $links() && '' === TableUser::$rows[3]['authsource']);
        $servers = [1 => $with(['kim2' => $one])];
        $linked([1, $one, 3]);
        $accounts(['kim' => 'ldap']);
        $GLOBALS['before'] = ['SELECT `uId` FROM `users`' => static function () {
            TableDb::$links = [];
        }];
        $is('the only link was removed', 0 === $in('kim2') && [] === $links() && 1 === count(TableUser::$rows));
        $servers = [1 => $with(['kim' => $one])];
        foreach ([2 => true, 3 => false] as $times => $works) {
            $accounts([]);
            $linked();
            $GLOBALS['deadlocks'] = $times;
            $is("$times deadlocks", $works === (0 < $in('kim')) && (int)$works === count($links()) && (int)$works === count(TableUser::$rows));
        }
        $GLOBALS['before'] = [];
        $GLOBALS['deadlocks'] = 0;
    }

    /*
     * The link goes with its server and its account. Core runs the entries.
     */
    require dirname(__DIR__) . '/ldap/src/Hooks/LDAPDeleteMassItems.php';
    $delete = (new ReflectionClass('FOG\Plugins\LDAP\Hooks\LDAPDeleteMassItems'))->newInstanceWithoutConstructor();
    $installed = new ReflectionProperty('FOG\Plugins\LDAP\Items\LDAPIdentity', '_installed');
    $installed->setAccessible(true);
    foreach ([false, true] as $missing) {
        $noTable = $missing;
        $installed->setValue(null, null);
        foreach (['ldap' => 'serverID', 'user' => 'userID'] as $class => $key) {
            $items = [];
            $delete->deletemassitems(['classname' => $class, 'itemIDs' => [7, 8], 'removeItems' => &$items]);
            $check("deleting $class deletes its links", ($missing ? null : [$key => [7, 8]]) === ($items['ldapidentity'] ?? null));
        }
    }

    // The last administrator. Account 3 has one link, 4 has two and 5 none.
    $noTable = false;
    $installed->setValue(null, null);
    $accounts(['kim' => 'ldap', 'lee' => 'ldap', 'max' => 'ldap']);
    $servers = [1 => $server, 2 => $server];
    $linked([1, $one, 3], [1, $two, 4], [2, $two, 4]);
    list($first, $second, $third) = array_column(TableDb::$links, 'id');
    $judged = new ReflectionProperty('FOG\Plugins\LDAP\Items\LDAPIdentity', '_judged');
    $judged->setAccessible(true);
    foreach (
        [
            'the last link' => ['ldapidentity', [$first], [3], true],
            'one of two links' => ['ldapidentity', [$second], [4], true],
            'both links' => ['ldapidentity', [$second, $third], [4], true],
            'another administrator stays' => ['ldapidentity', [$first], [3, 9], false],
            'no administrator' => ['ldapidentity', [$first], [9], false],
            'nobody can sign in anyway' => ['ldapidentity', [$first], [], false],
            'the server' => ['ldap', [1], [3], true],
            'one of two servers' => ['ldap', [2], [4], false],
            'both servers' => ['ldap', [1, 2], [4], true],
            'both servers, no account has a link' => ['ldap', [1, 2], [5], true],
            'one server, and the account has no link' => ['ldap', [2], [5], true],
            'both servers, and a local administrator' => ['ldap', [1, 2], [4, 5, 9], false],
            'a link, and an account without one' => ['ldapidentity', [$first], [3, 5], false],
            'the account' => ['user', [3], [3], true],
            'an account without a link' => ['user', [5], [5], false]
        ] as $label => list($class, $ids, $admins, $refuses)
    ) {
        foreach ([true, false] as $signedIn) {
            FOG\Base\FOGBase::$FOGUser = new TableUser($signedIn ? 3 : 0);
            $code = 0;
            $items = [];
            try {
                $delete->deletemassitems(['classname' => $class, 'itemIDs' => $ids, 'removeItems' => &$items]);
            } catch (Exception $e) {
                $code = $e->getCode();
            }
            $check("the last administrator: $label " . (int)$signedIn, ($refuses && $signedIn ? 409 : 0) === $code);
            $judged->setValue(null, []);
        }
    }
    FOG\Base\FOGBase::$FOGUser = new TableUser(3);
    // Core deletes the links of a server through the same hook.
    $admins = [4];
    $code = 0;
    try {
        foreach (['ldap' => [2], 'ldapidentity' => [$third]] as $class => $ids) {
            $delete->deletemassitems(['classname' => $class, 'itemIDs' => $ids, 'removeItems' => &$items]);
        }
    } catch (Exception $e) {
        $code = $e->getCode();
    }
    $check('one of two servers goes with its links', 0 === $code);
    // The next request deletes the other server.
    $judged->setValue(null, []);
    unset($servers[2]);
    TableDb::$links = array_slice(TableDb::$links, 0, 2);
    foreach ([[4], [5]] as $admins) {
        $code = 0;
        try {
            $delete->deletemassitems(['classname' => 'ldap', 'itemIDs' => [1], 'removeItems' => &$items]);
        } catch (Exception $e) {
            $code = $e->getCode();
        }
        $check('the last server stays for account ' . $admins[0], 409 === $code);
    }
    // Without a server no account of LDAP is a way in.
    $servers = [];
    foreach (['the last local administrator stays' => [[4, 9], 409], 'there is nothing left to protect' => [[4], 0]] as $label => list($admins, $wanted)) {
        $code = 0;
        try {
            $delete->deletemassitems(['classname' => 'user', 'itemIDs' => [9], 'removeItems' => &$items]);
        } catch (Exception $e) {
            $code = $e->getCode();
        }
        $check("without a server $label", $wanted === $code);
    }
    $servers = [1 => $server];
    $judged->setValue(null, []);
    $admins = [3];
    $code = 0;
    try {
        (new FOG\Plugins\LDAP\Items\LDAPIdentity($first))->removeLink();
    } catch (Exception $e) {
        $code = $e->getCode();
    }
    $check('Remove keeps the last link of the last administrator', 409 === $code && 2 === count($links()));
    FOG\Base\FOGBase::$FOGUser = null;

    foreach (['OU=p, DC=X,dc=org' => 'dc=x,dc=org', 'o=x' => '', 'dc=x,o=y' => ''] as $base => $domain) {
        $servers[1]['row']['searchDN'] = $base;
        $check("the domain part of $base", $domain === (new LDAP(1))->domain());
    }

    // Core takes a field that ends in ID for a number, unless the model says so.
    $check('the external ID is a text', ['externalID'] === ((new ReflectionClass('FOG\Plugins\LDAP\Items\LDAPIdentity'))->getDefaultProperties()['databaseFieldsNotInt'] ?? null));

    // The new files are there, and the update of the plugin did not run yet.
    $noTable = true;
    $installed->setValue(null, null);
    $servers = [1 => $with(['kim' => $one])];
    $linked();
    $accounts(['kim' => 'ldap']);
    $check('without the table the name decides', 3 === $signIn('kim') && [] === $links() && [] === $GLOBALS['errorLog']);
    $accounts([]);
    $check('also for a new account', 0 < $signIn('kim') && 1 === count(TableUser::$rows));

    if (!$old) {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' old-core 2>&1', $out, $status);
        $check('the same on FOG 1.6: ' . implode("\n", $out), 0 === $status);
    }
    echo $fails ? "$fails of $n checks failed\n" : "ok  $n checks passed\n";
    exit($fails ? 1 : 0);
}
